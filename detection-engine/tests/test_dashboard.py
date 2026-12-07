"""The read-only SOC dashboard (Phase 12).

Acceptance (project plan, Phase 12): the data functions are unit-tested; the app starts and
shows public-dataset results; it is bound to localhost.
"""

import ast
import json
import os
import tomllib  # reads TOML files (standard library since Python 3.11)
from pathlib import Path

import pytest
from scenario6_dataset import POWERSHELL
from streamlit.testing.v1 import AppTest

import soc_engine.dashboard.__main__ as launcher
from soc_engine.dashboard import data
from soc_engine.datasets import MANIFEST
from soc_engine.parser import parse_file
from soc_engine.rules import run_rules

ENGINE_DIR = Path(__file__).resolve().parents[1]
APP_PATH = ENGINE_DIR / "soc_engine" / "dashboard" / "app.py"
CONFIG_PATH = ENGINE_DIR / ".streamlit" / "config.toml"
SCENARIO6, REVIEW_DAY, _INJECTION = data.SAMPLES
ATTACK_ID, CAROL_ID = "INC-20260112-bf6c1137", "INC-20260112-9d86472f"
SCANNER_ID = "INC-20261109-25bf7948"
MARKUP = "<b>bold</b> **stars** [link](http://203.0.113.9/)"  # what a hostile log value could carry
CHART_LOGON_FILE = "CA_4624_4625_LogonType2_LogonProc_chrome.evtx"


@pytest.fixture(scope="module")
def scenario6():
    return data.analyse(SCENARIO6)


@pytest.fixture(scope="module")
def review_day():
    return data.analyse(REVIEW_DAY)


def run_app() -> AppTest:
    """Run app.py the way Streamlit would, without a browser."""
    app = AppTest.from_file(str(APP_PATH), default_timeout=120)
    app.run()
    assert not app.exception, [item.value for item in app.exception]
    return app


# ---------------------------------------------------------------- data functions


def test_the_samples_public_datasets_and_command_line_files_are_offered(monkeypatch, tmp_path):
    monkeypatch.delenv(data.FILES_VARIABLE, raising=False)
    labels = [dataset.label for dataset in data.available_datasets()]
    downloaded = [f"Public dataset: {item.local_path.name}" for item in MANIFEST if item.local_path.is_file()]
    assert labels == [dataset.label for dataset in data.SAMPLES] + downloaded
    assert all(path.is_file() for dataset in data.SAMPLES for path in dataset.files + dataset.baseline)

    first, second = tmp_path / "lab.jsonl", tmp_path / "security.evtx"
    monkeypatch.setenv(data.FILES_VARIABLE, os.pathsep.join([str(first), str(second)]))
    assert data.command_line_files() == (first, second)
    assert data.available_datasets()[-1] == data.Dataset("Your files: lab.jsonl, security.evtx", (first, second))


def test_overview_counts_for_scenario6(scenario6):
    assert data.overview(scenario6) == {"events": 27, "alerts": 7, "incidents": 2, "urgent": 2}
    assert data.overview(scenario6)["alerts"] == len(run_rules(list(parse_file(SCENARIO6.files[0]))))
    assert scenario6.events_by_source == ({"log source": "sysmon", "events": 17},
                                          {"log source": "security", "events": 10})
    assert data.alerts_by_severity(scenario6.reports) == [
        {"severity": "critical", "alerts": 0}, {"severity": "high", "alerts": 3},
        {"severity": "medium", "alerts": 4}, {"severity": "low", "alerts": 0}]
    assert data.incidents_by_priority(scenario6.reports) == [
        {"priority": "P1", "incidents": 1}, {"priority": "P2", "incidents": 1},
        {"priority": "P3", "incidents": 0}, {"priority": "P4", "incidents": 0}]


def test_failed_logons_are_grouped_by_account_source_and_reason(scenario6, review_day):
    assert scenario6.failed_logons == ({
        "account": "LAB\\bob", "source address": "203.0.113.50", "source workstation": "DESKTOP-7Q2X",
        "reason (SubStatus)": "wrong password (0xc000006a)", "failures": 6, "logon types": "3",
        "logged on": "WS01.lab.local", "first seen": "2026-01-12T09:00:00Z", "last seen": "2026-01-12T09:01:40Z",
    },)
    assert [(row["account"], row["source address"], row["failures"]) for row in review_day.failed_logons] == [
        ("LAB\\frank", "10.10.40.13", 6)]


def test_the_account_chart_folds_the_tail_into_one_bar():
    rows = [{"account": f"LAB\\user{number:02d}", "failures": number} for number in range(1, 13)]
    rows.append({"account": "LAB\\user12", "failures": 5})  # a second source for the same account: added up
    chart = data.failures_by_account(rows)
    assert chart[0] == {"account": "LAB\\user12", "failures": 17}
    assert [row["failures"] for row in chart] == [17, 11, 10, 9, 8, 7, 6, 5, 4, 3, 3]
    assert chart[-1] == {"account": "Other accounts (2)", "failures": 3}  # user02 (2) + user01 (1)
    assert data.failures_by_account(rows, top=20)[-1] == {"account": "LAB\\user01", "failures": 1}


def test_alert_tables_keep_the_right_rules_oldest_first(scenario6):
    every = data.alert_rows(scenario6.reports)
    assert len(every) == 7
    assert [row["first seen"] for row in every] == sorted(row["first seen"] for row in every)
    process = data.alert_rows(scenario6.reports, data.PROCESS_RULES)
    assert sorted(row["rule"] for row in process) == ["PY-PERS-001", "PY-PERS-002", "PY-PS-001"]
    assert sorted(row["rule"] for row in data.alert_rows(scenario6.reports, data.NETWORK_RULES)) == [
        "PY-NET-001", "PY-NET-002"]
    assert sorted(row["rule"] for row in data.alert_rows(scenario6.reports, data.AUTHENTICATION_RULES)) == [
        "PY-AUTH-001", "PY-AUTH-003"]

    shell = next(row for row in process if row["rule"] == "PY-PS-001")
    assert (shell["incident"], shell["host"], shell["user"], shell["process"]) == (
        ATTACK_ID, "WS01.lab.local", "LAB\\bob", POWERSHELL)
    assert "process_id: 5400" in shell["details"]
    assert shell["reasons"].startswith("-EncodedCommand used; decoded: Write-Output scenario-6-stage-3")


def test_incident_views_show_the_scores_reasons_and_evidence(scenario6):
    rows = data.incident_rows(scenario6.reports)
    assert [(row["incident"], row["priority"], row["severity"], row["confidence"], row["false-positive review"],
             row["alerts"]) for row in rows] == [
        (ATTACK_ID, "P1", "critical (90)", "high (100)", "kept", 6),
        (CAROL_ID, "P2", "high (55)", "low (20)", "kept", 1)]

    report = data.find_report(scenario6.reports, ATTACK_ID)
    text = data.incident_text(report)
    assert text.splitlines()[:2] == [report["title"], "Priority P1: " + report["priority_meaning"]]
    assert "- Full attack chain (scenario 6) (A1, A2, A3, A4, A6): every stage" in text
    assert "Attack sequence: " not in text  # the short summary lines are replaced by the section with meanings
    assert "Engine suggestion (for the analyst to confirm or reject): Likely malicious" in text

    timeline = data.timeline_rows(report)
    assert len(timeline) == len(report["events"])
    assert timeline[0] == {
        "time": "2026-01-12T09:00:00Z", "host": "WS01.lab.local", "event": "Security 4625",
        "description": "Failed logon for LAB\\bob from 203.0.113.50 (logon type 3)",
        "rules": "PY-AUTH-001, PY-AUTH-003", "tactics": "Credential Access, Initial Access",
        "role": "evidence", "source": "scenario6_multi_stage.jsonl#line=6"}
    severity = [row for row in data.score_rows(report) if row["score"] == "severity"]
    assert sum(row["points"] for row in severity) == 90  # the factors add up to the score
    assert severity[0] == {"score": "severity", "factor": "base severity", "points": 55,
                           "reason": "PY-AUTH-003 is high (the highest of the alerts)"}
    assert data.review_rows(report)[0] == {"alert": "A1", "rule": "PY-AUTH-001", "decision": "keep",
                                           "reasons": "", "notes": ""}
    assert [(row["indicator"], row["verdict"]) for row in data.intel_rows(report)] == [
        ("cdn.example[.]net", "malicious"), ("203.0.113[.]80", "malicious"), ("203.0.113[.]50", "context only")]
    with pytest.raises(KeyError):
        data.find_report(scenario6.reports, "INC-20990101-00000000")


def test_techniques_are_listed_with_their_evidence(scenario6):
    rows = {(row["technique"], row["tactic"]): row for row in data.technique_rows(scenario6.reports)}
    assert len(rows) == 8
    assert rows[("T1078.002", "Initial Access")] == {
        "technique": "T1078.002", "name": "Valid Accounts: Domain Accounts", "tactic": "Initial Access",
        "incidents": ATTACK_ID, "alerts": 1, "rules": "PY-AUTH-003", "evidence events": 7,
        "why (first rationale)": rows[("T1078.002", "Initial Access")]["why (first rationale)"]}
    assert rows[("T1078.002", "Initial Access")]["why (first rationale)"].startswith("A successful logon (4624)")
    assert rows[("T1059.001", "Execution")]["evidence events"] == 9


def test_the_review_day_shows_each_false_positive_decision(review_day):
    assert data.overview(review_day) == {"events": 34, "alerts": 10, "incidents": 6, "urgent": 3}
    outcomes = {row["incident"]: row["false-positive review"] for row in data.incident_rows(review_day.reports)}
    assert sorted(outcomes.values()) == ["downscored"] * 4 + ["kept", "suppressed"]
    assert outcomes[SCANNER_ID] == "suppressed"  # still listed: a suppressed incident is not hidden


@pytest.mark.parametrize("file_name", [item.local_path.name for item in MANIFEST])
def test_every_public_dataset_gives_plain_table_rows(dataset_file, file_name):
    path = dataset_file(file_name)
    results = data.analyse(data.Dataset(file_name, (path,)))
    events = list(parse_file(path))
    assert results.event_count == len(events) > 0
    assert data.overview(results)["alerts"] == len(run_rules(events))
    if file_name == CHART_LOGON_FILE:
        assert results.failed_logons

    tables = [results.events_by_source, results.failed_logons, data.alert_rows(results.reports),
              data.incident_rows(results.reports), data.technique_rows(results.reports)]
    for report in results.reports:
        tables += [data.timeline_rows(report), data.score_rows(report), data.review_rows(report),
                   data.intel_rows(report)]
    for rows in tables:
        for row in rows:
            for value in row.values():
                # Only text and whole numbers: one type per column, so every table displays cleanly.
                assert type(value) in (str, int), (file_name, row)


# ---------------------------------------------------------------- the app (run without a browser)


def test_the_app_starts_and_shows_the_engine_results(monkeypatch):
    monkeypatch.delenv(data.FILES_VARIABLE, raising=False)
    app = run_app()
    assert [(metric.label, metric.value) for metric in app.metric] == [
        ("Events", "27"), ("Alerts", "7"), ("Incidents", "2"), ("P1 and P2 incidents", "2")]
    assert [tab.label for tab in app.tabs] == ["Overview", "Authentication", "Processes", "Network", "Incidents",
                                              "ATT&CK"]
    assert app.selectbox(key="incident").options == [ATTACK_ID, CAROL_ID]
    assert app.text[0].value.startswith("Multi-stage attack on WS01.lab.local")

    charts = app.get("vega_lite_chart")
    assert len(charts) == 4  # events by source, alerts by severity, incidents by priority, failed logons
    spec = json.loads(charts[1].proto.spec)
    assert spec["mark"] == {"type": "bar", "cornerRadiusEnd": 4, "size": 20}
    assert "color" not in spec["encoding"]  # the theme's validated colours apply, in light and dark mode
    assert charts[1].proto.theme == "streamlit"


def test_choosing_a_dataset_and_an_incident(monkeypatch):
    monkeypatch.delenv(data.FILES_VARIABLE, raising=False)
    app = run_app()
    app.selectbox(key="dataset").select(REVIEW_DAY.label).run()
    assert not app.exception
    assert [metric.value for metric in app.metric] == ["34", "10", "6", "3"]
    app.selectbox(key="incident").select(SCANNER_ID).run()
    assert not app.exception
    assert "False-positive review: suppressed." in app.text[0].value


def test_the_app_shows_public_dataset_results(monkeypatch, dataset_file):
    path = dataset_file(CHART_LOGON_FILE)
    monkeypatch.delenv(data.FILES_VARIABLE, raising=False)
    app = run_app()
    app.selectbox(key="dataset").select(f"Public dataset: {path.name}").run()
    assert not app.exception
    assert app.metric[0].value == f"{len(list(parse_file(path))):,}"
    assert len(app.get("vega_lite_chart")) == 4  # including the failed-logon chart


def test_log_values_are_shown_as_text_never_as_markup(monkeypatch, tmp_path):
    hostile = tmp_path / "hostile.jsonl"
    text = SCENARIO6.files[0].read_text(encoding="utf-8")
    text = text.replace('"Hostname":"WS01.lab.local"', f'"Hostname":"WS01 {MARKUP}"')
    text = text.replace('"WorkstationName":"DESKTOP-7Q2X"', f'"WorkstationName":"DESKTOP {MARKUP}"')
    hostile.write_text(text, encoding="utf-8")
    monkeypatch.setenv(data.FILES_VARIABLE, str(hostile))

    app = run_app()
    app.selectbox(key="dataset").select("Your files: hostile.jsonl").run()
    assert not app.exception

    # Elements that render Markdown or HTML must never contain the log's markup ...
    rendered = []
    for kind in ("title", "header", "subheader", "caption", "markdown", "info", "warning", "error", "success"):
        rendered += [element.value for element in getattr(app, kind)]
    rendered += [metric.label for metric in app.metric] + [tab.label for tab in app.tabs]
    rendered += [box.label for box in app.selectbox] + [option for box in app.selectbox for option in box.options]
    assert not [value for value in rendered if "<b>" in value or "**stars**" in value or "](http" in value]

    # ... while plain text and tables show it exactly as it was logged.
    assert MARKUP in app.text[0].value  # the incident's title
    cells = []
    for frame in app.dataframe:
        for column in frame.value.columns:
            cells += [str(cell) for cell in frame.value[column]]
    assert f"DESKTOP {MARKUP}" in cells  # the failed-logon table's source workstation
    assert f"WS01 {MARKUP}" in cells


# ---------------------------------------------------------------- read-only, text-only, localhost

# Streamlit calls whose text is rendered as Markdown: they may only be given fixed text.
MARKDOWN_CALLS = {"title", "header", "subheader", "caption", "markdown", "metric", "tabs", "expander", "selectbox",
                  "multiselect", "radio", "info", "warning", "error", "success", "toast", "spinner", "set_page_config"}
# Calls that could act, accept input or render raw HTML: none may appear in the app.
FORBIDDEN_CALLS = {"button", "form", "form_submit_button", "file_uploader", "download_button", "link_button",
                   "data_editor", "text_input", "text_area", "chat_input", "camera_input", "audio_input", "html",
                   "write", "write_stream", "iframe", "components"}


def is_fixed_text(node: ast.AST) -> bool:
    """A string literal, or a list of them (st.tabs)."""
    if isinstance(node, ast.Constant):
        return isinstance(node.value, str)
    if isinstance(node, (ast.List, ast.Tuple)):
        return all(is_fixed_text(item) for item in node.elts)
    return False


def test_the_app_is_read_only_and_gives_markdown_only_fixed_text():
    tree = ast.parse(APP_PATH.read_text(encoding="utf-8"))
    checked = 0
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
            continue
        name = node.func.attr
        assert name not in FORBIDDEN_CALLS, f"app.py line {node.lineno} calls {name}"
        assert all(keyword.arg != "unsafe_allow_html" for keyword in node.keywords), f"app.py line {node.lineno}"
        if name in MARKDOWN_CALLS:
            text = node.args[0] if node.args else None
            for keyword in node.keywords:
                if keyword.arg in ("label", "body", "page_title"):
                    text = keyword.value
            assert text is not None and is_fixed_text(text), f"app.py line {node.lineno}: {name} needs fixed text"
            checked += 1
    assert checked > 20  # the check really looked at the page's headings, captions and labels


def test_the_dashboard_package_cannot_act_connect_or_write():
    forbidden_modules = ("subprocess", "socket", "shutil", "urllib", "http", "requests", "ctypes", "winreg",
                         "smtplib", "ftplib", "webbrowser", "soc_engine.response")
    forbidden_calls = {"open", "write_text", "write_bytes", "unlink", "rmdir", "remove", "rename", "system",
                       "popen", "kill", "eval", "exec", "__import__"}
    for path in sorted(APP_PATH.parent.glob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            else:
                names = []
            for name in names:
                assert not name.startswith(forbidden_modules), f"{path.name} imports {name}"
            if isinstance(node, ast.Call):
                called = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
                assert called not in forbidden_calls, f"{path.name} calls {called}"


def test_the_streamlit_config_keeps_the_dashboard_on_this_computer():
    config = tomllib.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    assert config["server"]["address"] == "localhost"
    assert (config["server"]["headless"], config["server"]["showEmailPrompt"]) == (True, False)
    assert config["browser"]["gatherUsageStats"] is False
    assert (config["client"]["toolbarMode"], config["runner"]["magicEnabled"]) == ("viewer", False)
    assert config["theme"]["light"]["chartCategoricalColors"][0] == "#257de0"
    assert config["theme"]["dark"]["chartCategoricalColors"][0] == "#338ced"
    # The launcher passes the same settings on the command line, so they hold from any folder.
    for name, value in launcher.SAFE_SETTINGS.items():
        section, option = name.split(".")
        assert str(config[section][option]).lower() == value, name


def test_the_launcher_starts_streamlit_with_the_safe_settings(monkeypatch, tmp_path, capsys):
    calls = []

    def fake_streamlit(arguments, prog_name):  # stands in for Streamlit: no server is started
        calls.append((arguments, prog_name))
        return 0

    monkeypatch.setattr(launcher.streamlit_cli, "main", fake_streamlit)
    monkeypatch.setenv(data.FILES_VARIABLE, "")
    log = tmp_path / "lab.jsonl"
    log.write_text("", encoding="utf-8")

    assert launcher.main([str(log)]) == 0
    arguments, prog_name = calls[0]
    assert (arguments[:2], prog_name) == (["run", str(launcher.APP)], "streamlit")
    # arguments[2::2] takes every second item from index 2: the option names; [3::2] their values.
    assert dict(zip(arguments[2::2], arguments[3::2])) == {
        "--server.address": "localhost", "--server.headless": "true", "--server.showEmailPrompt": "false",
        "--browser.gatherUsageStats": "false", "--client.toolbarMode": "viewer", "--runner.magicEnabled": "false"}
    assert os.environ[data.FILES_VARIABLE] == str(log.resolve())
    assert "http://localhost:8501" in capsys.readouterr().out

    assert launcher.main([str(tmp_path / "missing.evtx")]) == 1
    assert "no such file" in capsys.readouterr().err
    assert len(calls) == 1  # nothing was started for the missing file
