"""Item 5, the live feed: Wazuh alerts -> Windows events -> engine -> state file -> dashboard.

No test opens a network connection: the indexer is replaced by a fake opener.
"""

import base64
import dataclasses
import json
import os
import ssl
import urllib.error
from datetime import datetime, timedelta, timezone

import pytest
from builders import ATTACKER_IP, POWERSHELL, T0, failed_logon, logon, process
from scenario6_dataset import DATASET_PATH
from streamlit.testing.v1 import AppTest

import soc_engine.dashboard.__main__ as launcher
import soc_engine.live.sources as sources
from soc_engine.dashboard import data
from soc_engine.live import (
    Credentials,
    FileSource,
    IndexerSource,
    LiveFeed,
    SourceError,
    alert_row,
    alert_to_raw,
    load_credentials,
    unescape,
    write_state,
)
from soc_engine.live.__main__ import main as feed_main
from soc_engine.parser import normalise, parse_file
from soc_engine.rules import run_rules
from test_dashboard import APP_PATH

NOW = datetime(2026, 12, 16, 12, 0, tzinfo=timezone.utc)
PASSWORD = "s3cret-Pa55"  # a fake password: tests check that it never leaks
_alert_ids = iter(range(1, 1_000_000))


def wazuh_escape(value: str) -> str:
    """What Wazuh does to a value: escape it as inside a JSON string (C:\\ -> C:\\\\, " -> \\")."""
    return json.dumps(value, ensure_ascii=False)[1:-1]


def as_wazuh_alert(event, rule_id="60122", level=5, agent="WS01", received=None) -> dict:
    """A Wazuh alert carrying `event`, laid out as the lab's own alerts are (Wazuh 4.14)."""
    received = received or event.timestamp_utc
    return {
        "timestamp": received.strftime("%Y-%m-%dT%H:%M:%S.") + f"{received.microsecond // 1000:03d}+0000",
        "rule": {"id": rule_id, "level": level, "description": "Test rule: C:\\\\Windows", "groups": ["test"],
                 "mitre": {"id": ["T1110"]}},
        "agent": {"id": "001", "name": agent, "ip": "10.10.10.20"},
        "manager": {"name": "soc-server"},
        "id": f"1797388796.{next(_alert_ids)}",
        "decoder": {"name": "windows_eventchannel"},
        "data": {"win": {
            "system": {
                "providerName": event.provider, "eventID": str(event.event_id),
                "systemTime": event.timestamp_utc.strftime("%Y-%m-%dT%H:%M:%S.%f") + "0Z",
                "eventRecordID": str(event.record_id), "channel": event.channel, "computer": event.host,
            },
            "eventdata": {name[:1].lower() + name[1:]: wazuh_escape(value) for name, value in event.event_data.items()},
        }},
        "location": "EventChannel",
    }


def manager_alert() -> dict:
    """A Wazuh alert about Wazuh itself: no Windows event inside."""
    return {"timestamp": "2026-12-16T11:00:00.000+0000", "id": f"1.{next(_alert_ids)}",
            "rule": {"id": "502", "level": 3, "description": "Wazuh server started."}, "agent": {"name": "soc-server"}}


def brute_force_then_success(start=0.0):
    """Six failed logons for bob from one address, then his successful logon: PY-AUTH-001 and -003."""
    failures = [failed_logon(start + 10 * n) for n in range(6)]
    return failures, logon(start + 70)


# ---------------------------------------------------------------- Wazuh alert -> Windows event


def test_a_lab_alert_gives_back_the_original_field_names_and_values():
    event = process(0, POWERSHELL, f'"{POWERSHELL}" -NoProfile -Command "Get-Date"')
    raw = alert_to_raw(as_wazuh_alert(event, agent="win11-ep01"))

    assert raw.event_data == event.event_data  # CommandLine, Image, ParentImage ... as Windows wrote them
    assert raw.event_data["CommandLine"].startswith('"C:\\Windows\\System32\\')  # one backslash, real quotes
    assert (raw.timestamp_utc, raw.host, raw.channel, raw.provider, raw.event_id, raw.record_id) == (
        event.timestamp_utc, event.host, event.channel, event.provider, event.event_id, event.record_id)
    assert raw.raw_ref == f"wazuh:win11-ep01/Microsoft-Windows-Sysmon/Operational#EventRecordID={event.record_id}"


def test_unescape_undoes_wazuh_escaping_and_keeps_plain_text():
    assert unescape("C:\\\\Windows\\\\System32") == "C:\\Windows\\System32"
    assert unescape('Select-String \\"Lockout\\"') == 'Select-String "Lockout"'
    assert unescape("10.10.10.10") == "10.10.10.10"
    assert unescape("C:\\x") == "C:\\x"  # not a valid escape: Wazuh did not escape it, keep it


@pytest.mark.parametrize("alert", [
    manager_alert(),
    {"data": {"win": {"system": {"eventID": "4625"}}}},  # no time
    {"data": {"win": {"system": {"eventID": "x", "systemTime": "2026-12-16T11:00:00Z"}}}},
    {"data": {"win": {"system": {"eventID": "4625", "systemTime": "yesterday"}}}},
    {"data": "not a dict"},
])
def test_alerts_without_a_readable_windows_event_give_none(alert):
    assert alert_to_raw(alert) is None


def test_every_scenario6_event_survives_the_trip_through_wazuh():
    """Same events, same alerts: through Wazuh the engine finds exactly what it finds in the file."""
    original = list(parse_file(DATASET_PATH))
    converted = [normalise(alert_to_raw(as_wazuh_alert(event))) for event in original]

    for before, after in zip(original, converted):
        assert dataclasses.replace(after, raw_ref=before.raw_ref) == before
    rules_before = [(alert.rule_id, len(alert.evidence)) for alert in run_rules(original)]
    assert [(alert.rule_id, len(alert.evidence)) for alert in run_rules(converted)] == rules_before
    assert len(rules_before) == 7


def test_the_wazuh_table_row_is_plain_text():
    event = failed_logon(0)
    row = alert_row(as_wazuh_alert(event, rule_id="100100", level=10))
    assert row == {"time (UTC)": event.timestamp_utc.strftime("%Y-%m-%d %H:%M:%S"), "agent": "WS01",
                   "rule": "100100", "level": 10, "description": "Test rule: C:\\Windows",
                   "event": "Security 4625", "ATT&CK": "T1110"}
    assert alert_row(manager_alert())["event"] == ""


# ---------------------------------------------------------------- file source


def test_the_file_source_reads_new_complete_lines_like_tail(tmp_path):
    path = tmp_path / "alerts.json"
    first, second, third = (json.dumps(as_wazuh_alert(failed_logon(n))) for n in range(3))
    path.write_text(f"{first}\n{second}\n{third[:20]}", encoding="utf-8")  # the third line is half written
    source = FileSource(path)

    assert len(source.fetch()) == 2
    with path.open("a", encoding="utf-8") as handle:
        handle.write(third[20:] + "\n" + "{not json\n" + "[1, 2]\n")
    assert len(source.fetch()) == 1  # the completed third line
    assert source.bad_lines == 2
    assert source.fetch() == []  # nothing new

    path.write_text(first + "\n", encoding="utf-8")  # rotated: shorter than what was read
    assert len(source.fetch()) == 1
    assert source.label == "Wazuh alerts file alerts.json"


def test_a_missing_file_is_a_source_error(tmp_path):
    with pytest.raises(SourceError, match="cannot read gone.json"):
        FileSource(tmp_path / "gone.json").fetch()


# ---------------------------------------------------------------- indexer source


class FakeResponse:
    def __init__(self, body: bytes):
        self.body = body

    def read(self) -> bytes:
        return self.body

    def __enter__(self):  # makes it usable in a with block, like a real response
        return self

    def __exit__(self, *details):
        return False


class FakeIndexer:
    """Stands in for urllib: records each request and answers with the next prepared page."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.requests = []

    def __call__(self, request, timeout):
        self.requests.append(request)
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return FakeResponse(answer if isinstance(answer, bytes) else json.dumps(answer).encode())

    def body(self, number: int) -> dict:
        return json.loads(self.requests[number].data)


def page(*alerts) -> dict:
    return {"hits": {"hits": [{"_id": alert["id"], "_source": alert, "sort": [alert["timestamp"], alert["id"]]}
                              for alert in alerts]}}


def indexer(fake, since=NOW - timedelta(hours=1)) -> IndexerSource:
    return IndexerSource("https://10.10.10.10:9200/", Credentials("soc-feed", PASSWORD), None, since=since,
                         opener=fake, context=ssl.create_default_context())


def test_the_indexer_is_searched_oldest_first_with_a_read_only_account():
    one = as_wazuh_alert(failed_logon(0), received=NOW)
    fake = FakeIndexer(page(one))
    source = indexer(fake)

    assert source.fetch() == [one]
    request = fake.requests[0]
    assert (request.full_url, request.get_method()) == ("https://10.10.10.10:9200/wazuh-alerts-*/_search", "POST")
    assert request.get_header("Authorization") == "Basic " + base64.b64encode(f"soc-feed:{PASSWORD}".encode()).decode()
    assert fake.body(0) == {"size": 500, "sort": [{"timestamp": "asc"}, {"id": "asc"}],
                            "query": {"range": {"timestamp": {"gte": "2026-12-16T11:00:00.000Z"}}}}


def test_later_fetches_overlap_and_skip_alerts_already_read():
    one = as_wazuh_alert(failed_logon(0), received=NOW)
    late = as_wazuh_alert(failed_logon(1), received=NOW - timedelta(seconds=30))  # indexed late, older time
    fake = FakeIndexer(page(one), page(late, one))
    source = indexer(fake)
    source.fetch()

    assert source.fetch() == [late]  # the overlap found it; the repeat of `one` is dropped
    assert fake.body(1)["query"]["range"]["timestamp"]["gte"] == "2026-12-16T11:58:00.000Z"  # newest - 2 min


def test_pages_continue_after_the_last_alert(monkeypatch):
    monkeypatch.setattr(IndexerSource, "PAGE", 2)
    alerts = [as_wazuh_alert(failed_logon(n), received=NOW + timedelta(seconds=n)) for n in range(3)]
    fake = FakeIndexer(page(*alerts[:2]), page(alerts[2]))

    assert indexer(fake).fetch() == alerts
    assert fake.body(1)["search_after"] == [alerts[1]["timestamp"], alerts[1]["id"]]


@pytest.mark.parametrize(("failure", "message"), [
    (urllib.error.HTTPError("u", 401, "Unauthorized", {}, None), "HTTP 401 Unauthorized: check the credentials file"),
    (urllib.error.URLError("timed out"), "cannot reach the indexer at https://10.10.10.10:9200: timed out"),
    (ssl.SSLCertVerificationError("certificate verify failed"), "cannot reach the indexer"),
    (b"<html>not json</html>", "not JSON"),
])
def test_indexer_failures_are_source_errors_without_the_password(failure, message):
    with pytest.raises(SourceError, match=message) as caught:
        indexer(FakeIndexer(failure)).fetch()
    assert PASSWORD not in str(caught.value)


def test_tls_trusts_only_the_lab_ca_and_checks_the_host_name(monkeypatch, tmp_path):
    asked = []
    real = ssl.create_default_context  # kept before the patch below replaces it

    def fake_context(cafile=None):  # records what the source asks for; returns a real default context
        asked.append(cafile)
        return real()

    monkeypatch.setattr(sources.ssl, "create_default_context", fake_context)
    source = IndexerSource("https://10.10.10.10:9200", Credentials("soc-feed", PASSWORD), tmp_path / "root-ca.pem")
    assert asked == [str(tmp_path / "root-ca.pem")]
    assert source.context.verify_mode == ssl.CERT_REQUIRED and source.context.check_hostname
    assert not source.context.verify_flags & ssl.VERIFY_X509_STRICT  # Wazuh's CA has no keyUsage extension
    assert PASSWORD not in repr(source) and PASSWORD not in repr(source.credentials)
    with pytest.raises(ValueError, match="CA certificate"):
        IndexerSource("https://10.10.10.10:9200", Credentials("soc-feed", PASSWORD), None)


def test_credentials_come_from_a_file_and_errors_name_only_the_file(tmp_path):
    path = tmp_path / "soc-feed.txt"
    path.write_text(f"# read-only indexer account\nuser = soc-feed\npassword = {PASSWORD}\n", encoding="utf-8")
    assert load_credentials(path) == Credentials("soc-feed", PASSWORD)

    path.write_text(f"password={PASSWORD}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="soc-feed.txt: needs a user") as caught:
        load_credentials(path)
    assert PASSWORD not in str(caught.value)


# ---------------------------------------------------------------- the feed


class ScriptedSource:
    """Returns one prepared batch per fetch: a list of alerts, or an exception to raise."""

    label = "test alerts"

    def __init__(self, *batches):
        self.batches = list(batches)

    def fetch(self):
        batch = self.batches.pop(0) if self.batches else []
        if isinstance(batch, Exception):
            raise batch
        return batch


def counting(calls: list):
    """analyse_events, counting its calls."""
    def analyse(*arguments, **options):
        calls.append(len(arguments[0]))
        return data.analyse_events(*arguments, **options)
    return analyse


def test_incidents_grow_as_new_alerts_arrive():
    failures, success = brute_force_then_success()
    failure_alerts = [as_wazuh_alert(event) for event in failures]
    calls = []
    feed = LiveFeed(ScriptedSource(failure_alerts, [as_wazuh_alert(success)], failure_alerts),
                    analyse=counting(calls))

    first = feed.poll(NOW)
    assert [alert["rule_id"] for report in first["results"]["reports"] for alert in report["alerts"]] == ["PY-AUTH-001"]

    second = feed.poll(NOW + timedelta(seconds=5))
    (report,) = second["results"]["reports"]
    assert [alert["rule_id"] for alert in report["alerts"]] == ["PY-AUTH-001", "PY-AUTH-003"]
    assert report["priority"] in ("P1", "P2")

    third = feed.poll(NOW + timedelta(seconds=10))  # the same six alerts again
    assert third["events_in_window"] == 7 and third["alerts_read"] == 13
    assert calls == [6, 7]  # nothing changed: the engine did not run again
    assert [row["event"] for row in third["wazuh_alerts"][:2]] == ["Security 4625", "Security 4625"]


def test_a_failed_poll_keeps_the_last_good_results_and_says_why():
    failures, success = brute_force_then_success()
    feed = LiveFeed(ScriptedSource([as_wazuh_alert(event) for event in failures + [success]],
                                   SourceError("cannot reach the indexer at https://10.10.10.10:9200: timed out")))
    good = feed.poll(NOW)
    bad = feed.poll(NOW + timedelta(seconds=5))

    assert bad["error"].endswith("timed out") and good["error"] is None
    assert bad["results"] == good["results"]
    assert bad["last_success"] == good["last_success"] == "2026-12-16T12:00:00Z"
    assert feed.poll(NOW + timedelta(seconds=10))["error"] is None  # the next good poll clears it


def test_events_older_than_the_window_leave_and_alerts_without_events_are_counted():
    old, new = failed_logon(0), failed_logon(7200)  # two hours apart
    feed = LiveFeed(ScriptedSource([as_wazuh_alert(old), manager_alert(), as_wazuh_alert(new)]),
                    window=timedelta(hours=1))
    snapshot = feed.poll(NOW)

    assert snapshot["events_in_window"] == 1
    assert snapshot["alerts_read"] == 3 and snapshot["alerts_without_windows_event"] == 1
    assert len(snapshot["wazuh_alerts"]) == 3  # Wazuh's table still lists every alert read


def test_the_event_cap_keeps_the_newest():
    alerts = [as_wazuh_alert(failed_logon(n)) for n in range(5)]
    feed = LiveFeed(ScriptedSource(alerts), max_events=3)
    feed.poll(NOW)
    assert [event.timestamp_utc for event in feed.ordered_events()] == [T0 + timedelta(seconds=n) for n in (2, 3, 4)]


# ---------------------------------------------------------------- state file and dashboard


def write_lab_state(path, now=NOW):
    failures, success = brute_force_then_success()
    feed = LiveFeed(ScriptedSource([as_wazuh_alert(event) for event in failures + [success]] + [manager_alert()]))
    snapshot = feed.poll(now)
    write_state(path, snapshot)
    return snapshot


def test_the_dashboard_reads_back_what_the_feed_wrote(tmp_path):
    path = tmp_path / "live" / "state.json"
    snapshot = write_lab_state(path)

    assert not (tmp_path / "live" / "state.json.tmp").exists()  # swapped in, not left behind
    view = data.load_live(path, now=NOW + timedelta(seconds=3))
    assert view.results == data.Results(snapshot["results"]["event_count"],
                                        tuple(snapshot["results"]["events_by_source"]),
                                        tuple(snapshot["results"]["failed_logons"]),
                                        tuple(snapshot["results"]["reports"]))
    assert view.error is None and not view.stale
    assert {"what": "Wazuh alerts read", "value": "8"} in view.status
    assert view.wazuh_alerts[0]["rule"] == "502"  # newest first

    assert data.load_live(path, now=NOW + timedelta(seconds=31)).stale
    path.write_text("{half a fi", encoding="utf-8")
    assert data.load_live(path) is None
    assert data.load_live(tmp_path / "missing.json") is None


def test_the_live_choice_is_offered_only_when_asked_and_never_in_the_demo(monkeypatch, tmp_path):
    monkeypatch.delenv(data.FILES_VARIABLE, raising=False)
    monkeypatch.delenv(data.DEMO_VARIABLE, raising=False)
    monkeypatch.delenv(data.LIVE_VARIABLE, raising=False)
    assert all(dataset.live is None for dataset in data.available_datasets())

    monkeypatch.setenv(data.LIVE_VARIABLE, str(tmp_path / "state.json"))
    first = data.available_datasets()[0]
    assert (first.label, first.live) == ("Live lab feed: Wazuh alerts, refreshed every 5 s", tmp_path / "state.json")

    monkeypatch.setenv(data.DEMO_VARIABLE, "1")
    assert all(dataset.live is None for dataset in data.available_datasets())


def run_live_app(monkeypatch, state_path) -> AppTest:
    monkeypatch.delenv(data.DEMO_VARIABLE, raising=False)
    monkeypatch.setenv(data.LIVE_VARIABLE, str(state_path))
    app = AppTest.from_file(str(APP_PATH), default_timeout=120)
    app.run()
    assert not app.exception, [item.value for item in app.exception]
    return app


def test_the_live_page_shows_the_feed_results_and_wazuh_alerts(monkeypatch, tmp_path):
    path = tmp_path / "state.json"
    write_lab_state(path, now=datetime.now(timezone.utc))
    app = run_live_app(monkeypatch, path)

    assert app.selectbox(key="dataset").value.startswith("Live lab feed")
    assert [tab.label for tab in app.tabs][-1] == "Wazuh alerts"
    assert "Latest Wazuh alerts" in [item.value for item in app.subheader]
    assert app.selectbox(key="incident").value.startswith("INC-")
    assert not app.warning  # freshly written: not stale


def test_the_live_page_waits_politely_for_the_feed(monkeypatch, tmp_path):
    app = run_live_app(monkeypatch, tmp_path / "not-yet.json")
    assert any("Waiting for the live feed" in item.value for item in app.info)
    assert not app.tabs


def test_the_launcher_passes_the_live_state_file(monkeypatch, tmp_path):
    monkeypatch.setattr(launcher.streamlit_cli, "main", lambda arguments, prog_name: 0)
    # setenv (not delenv) first: monkeypatch then restores both variables after the test, even
    # though the launcher changes them. delenv on a missing variable records nothing to restore.
    monkeypatch.setenv(data.FILES_VARIABLE, "")
    monkeypatch.setenv(data.LIVE_VARIABLE, "")
    log = tmp_path / "lab.jsonl"
    log.write_text("", encoding="utf-8")

    assert launcher.main([str(log), "--live"]) == 0
    assert os.environ[data.LIVE_VARIABLE] == str(data.LIVE_STATE_PATH)
    assert os.environ[data.FILES_VARIABLE] == str(log.resolve())
    assert launcher.main([f"--live={tmp_path / 'mine.json'}"]) == 0
    assert os.environ[data.LIVE_VARIABLE] == str((tmp_path / "mine.json").resolve())
    assert launcher.main(["--live", str(tmp_path / "otrf-log.json")]) == 1  # a log file, not the state file


# ---------------------------------------------------------------- command line


def test_the_feed_command_reads_a_file_and_writes_the_state(tmp_path, capsys):
    failures, success = brute_force_then_success()
    alerts = tmp_path / "wazuh-alerts.jsonl"
    alerts.write_text("".join(json.dumps(as_wazuh_alert(event)) + "\n" for event in failures + [success]),
                      encoding="utf-8")
    state = tmp_path / "state.json"

    assert feed_main(["--file", str(alerts), "--polls", "1", "--state", str(state)]) == 0
    written = json.loads(state.read_text(encoding="utf-8"))
    assert written["source"] == "Wazuh alerts file wazuh-alerts.jsonl"
    assert [report["priority"] for report in written["results"]["reports"]] in (["P1"], ["P2"])
    assert "incidents 1 (P1/P2: 1)" in capsys.readouterr().out


def test_the_feed_command_checks_its_arguments(tmp_path, capsys):
    with pytest.raises(SystemExit):  # argparse exits on a usage error
        feed_main(["--indexer", "https://10.10.10.10:9200"])
    assert "--indexer needs --credentials and --ca" in capsys.readouterr().err
    with pytest.raises(SystemExit):
        feed_main(["--file", "a.jsonl", "--interval", "0.1"])

    missing = tmp_path / "no-such-credentials.txt"
    assert feed_main(["--indexer", "https://10.10.10.10:9200", "--credentials", str(missing),
                      "--ca", str(tmp_path / "ca.pem")]) == 1
    assert "no-such-credentials.txt" in capsys.readouterr().err


def test_the_attacker_address_survives_as_a_correlation_value():
    """A sanity check on real values: the address in the Wazuh alert is the one the rules see."""
    failures, success = brute_force_then_success()
    events = [normalise(alert_to_raw(as_wazuh_alert(event))) for event in failures + [success]]
    assert {event.src_ip for event in events} == {ATTACKER_IP}
