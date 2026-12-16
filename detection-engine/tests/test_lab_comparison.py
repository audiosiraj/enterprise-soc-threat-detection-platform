"""Item 7: the lab detection comparison (soc_engine.rulesets.lab).

The fixture tests build a tiny evidence folder in tmp_path. The last tests read the real lab
evidence (outside the repo) and are skipped on a computer that does not have it.
"""

import json
import shutil
from collections import Counter

import pytest

from soc_engine.datasets import sha256_of
from soc_engine.parser import parse_file
from soc_engine.rules.engine import run_rules
from soc_engine.rulesets import lab
from soc_engine.rulesets.wazuh import WazuhRule

# pytest puts this tests folder on sys.path, so a test module can reuse another one's helper.
from test_live import as_wazuh_alert

FIXTURE_LOG = "scenario6_multi_stage.jsonl"


@pytest.fixture(scope="module")
def rule_sets():
    try:
        return lab.load_rule_sets()
    except FileNotFoundError as error:  # the pinned Wazuh ruleset is not downloaded
        pytest.skip(str(error))


def write_evidence(folder, fixtures_dir, alerts):
    """A one-scenario evidence folder: the fixture log plus a Wazuh export with these alerts."""
    (folder / "fx").mkdir()
    log = folder / "fx" / FIXTURE_LOG
    shutil.copyfile(fixtures_dir / FIXTURE_LOG, log)
    export = folder / "fx" / "wazuh-alerts.jsonl"
    export.write_text("".join(json.dumps(alert) + "\n" for alert in alerts), encoding="utf-8")
    return lab.LabScenario(
        "FX", "Fixture", "../scenarios/multi-stage-attack/",
        (lab.EvidenceFile(f"fx/{FIXTURE_LOG}", sha256_of(log)),),
        lab.EvidenceFile("fx/wazuh-alerts.jsonl", sha256_of(export)),
    )


@pytest.fixture
def fixture_scenario(tmp_path, fixtures_dir):
    events = list(parse_file(fixtures_dir / FIXTURE_LOG))
    failures = [event for event in events if event.event_id == 4625]
    alerts = [
        as_wazuh_alert(failures[0], rule_id="60122", level=5),
        as_wazuh_alert(failures[4], rule_id="100100", level=10),
        as_wazuh_alert(failures[5], rule_id="100196", level=12),  # not in the rule file
    ]
    return write_evidence(tmp_path, fixtures_dir, alerts), events


# ---------------------------------------------------------------- evidence


def test_checked_path_refuses_missing_or_changed_evidence(tmp_path):
    item = lab.EvidenceFile("a/log.evtx", "0" * 64)
    with pytest.raises(FileNotFoundError, match="a/log.evtx"):
        lab.checked_path(tmp_path, item)
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "log.evtx").write_bytes(b"changed")
    with pytest.raises(ValueError, match="a/log.evtx.*does not match"):
        lab.checked_path(tmp_path, item)
    good = lab.EvidenceFile("a/log.evtx", sha256_of(tmp_path / "a" / "log.evtx"))
    assert lab.checked_path(tmp_path, good) == tmp_path / "a" / "log.evtx"


def test_evidence_root_follows_the_environment_variable(monkeypatch, tmp_path):
    monkeypatch.setenv(lab.EVIDENCE_VARIABLE, str(tmp_path))
    assert lab.evidence_root() == tmp_path
    monkeypatch.setenv(lab.EVIDENCE_VARIABLE, "")
    assert lab.evidence_root() == lab.DEFAULT_EVIDENCE_ROOT


def test_read_alerts_skips_blank_lines_and_rejects_other_json(tmp_path):
    export = tmp_path / "wazuh-alerts.jsonl"
    export.write_text('{"rule": {"id": "60122"}}\n\n{"rule": {"id": "100100"}}\n', encoding="utf-8")
    assert [alert["rule"]["id"] for alert in lab.read_alerts(export)] == ["60122", "100100"]
    export.write_text('{"rule": {"id": "60122"}}\n{"not": "an alert"}\n', encoding="utf-8")
    with pytest.raises(ValueError, match="line 2"):
        lab.read_alerts(export)


def test_python_ids_come_from_the_info_text_before_the_status():
    rule = WazuhRule(100131, 10, "x", "f.xml", info=("PY-PERS-004, PY-NET-001 | Pending lab validation",))
    assert lab.python_ids_of(rule) == ("PY-PERS-004", "PY-NET-001")
    assert lab.python_ids_of(WazuhRule(100199, 3, "x", "f.xml")) == ()


def test_every_custom_rule_names_a_python_rule(rule_sets):
    # The comparison is keyed by Python rule: a custom rule naming none would drop out of it.
    assert all(rule_sets.wazuh_python[rule_id] for rule_id in rule_sets.custom)


# ---------------------------------------------------------------- one scenario


def test_compare_scenario_counts_every_approach(fixture_scenario, tmp_path, rule_sets):
    scenario, events = fixture_scenario
    result = lab.compare_scenario(scenario, tmp_path, rule_sets)
    assert result.evtx_events == len(events)
    assert result.wazuh_events == 3  # one Windows event per alert
    assert result.python == Counter(alert.rule_id for alert in run_rules(events))
    assert result.live_custom == Counter({100100: 1, 100196: 1})
    assert result.native_max_level == 5 and result.native == ()  # 60122 is below level 10
    assert result.incidents and result.incidents[0].priority == "P1"  # the fixture is the P1 chain
    assert result.incidents[0].response.startswith("PB-001, PB-002, PB-003, PB-004:")  # multi-stage plan
    assert "PY-AUTH-001" in lab.detections(result, rule_sets)


def test_differences_are_unexplained_until_known(fixture_scenario, tmp_path, rule_sets, monkeypatch):
    scenario, _ = fixture_scenario
    result = lab.compare_scenario(scenario, tmp_path, rule_sets)
    unknown = [d for d in result.differences if d.kind == "not-in-rule-file"]
    assert [(d.detection, d.explanation) for d in unknown] == [("100196", None)]
    # PY-AUTH-001 fired in Python and its Wazuh rule 100100 fired live: no difference for that pair.
    assert not [d for d in result.differences if (d.detection, d.kind) == ("PY-AUTH-001", "python-vs-wazuh")]

    monkeypatch.setitem(lab.KNOWN_DIFFERENCES, ("FX", "100196", "not-in-rule-file"), "a test rule")
    result = lab.compare_scenario(scenario, tmp_path, rule_sets)
    assert [d.explanation for d in result.differences if d.kind == "not-in-rule-file"] == ["a test rule"]


def test_a_scenario_without_evtx_uses_the_forwarded_events(fixture_scenario, tmp_path, rule_sets):
    scenario, _ = fixture_scenario
    wazuh_only = lab.LabScenario("FX-R", "Fixture re-run", scenario.report, (), scenario.alerts)
    result = lab.compare_scenario(wazuh_only, tmp_path, rule_sets)
    assert result.evtx_events is None and result.python == Counter()
    assert result.python_via_wazuh == Counter(alert.rule_id for alert in run_rules(
        lab.events_from_alerts(lab.read_alerts(tmp_path / "fx" / "wazuh-alerts.jsonl"))))


def test_render_shows_results_differences_and_hashes(fixture_scenario, tmp_path, rule_sets):
    scenario, _ = fixture_scenario
    text = lab.render([lab.compare_scenario(scenario, tmp_path, rule_sets)], rule_sets)
    assert "| [FX: Fixture](../scenarios/multi-stage-attack/) |" in text
    assert "| FX | 100196 | 100196 fired live but is not in the committed rule file | **UNEXPLAINED** |" in text
    assert f"| `fx/{FIXTURE_LOG}` | `{scenario.logs[0].sha256}` |" in text
    assert "| PY-AUTH-001 |" in text and "100100 ×1" in text
    for limitation in lab.LIMITATIONS:
        assert limitation in text


def test_a_changed_export_stops_the_comparison(fixture_scenario, tmp_path, rule_sets):
    scenario, _ = fixture_scenario
    with (tmp_path / "fx" / "wazuh-alerts.jsonl").open("a", encoding="utf-8") as handle:
        handle.write("\n")  # one byte is enough
    with pytest.raises(ValueError, match="does not match"):
        lab.compare_scenario(scenario, tmp_path, rule_sets)


# ---------------------------------------------------------------- the real lab evidence


@pytest.fixture(scope="module")
def lab_results(rule_sets):
    root = lab.evidence_root()
    if not all((root / item.name).is_file() for s in lab.LAB_SCENARIOS for item in (*s.logs, s.alerts)):
        pytest.skip(f"the lab evidence is not on this computer ({root})")
    return [lab.compare_scenario(scenario, root, rule_sets) for scenario in lab.LAB_SCENARIOS]


def test_committed_comparison_matches_the_evidence(lab_results, rule_sets):
    assert lab.COMPARISON_PATH.read_text(encoding="utf-8") == lab.render(lab_results, rule_sets), (
        "run: python -m soc_engine.rulesets.lab")


def test_every_lab_difference_is_explained(lab_results):
    unexplained = [(d.scenario, d.detection, d.kind) for r in lab_results for d in r.differences
                   if d.explanation is None]
    assert not unexplained


def test_no_explanation_is_stale(lab_results):
    found = {(d.scenario, d.detection, d.kind) for r in lab_results for d in r.differences}
    assert set(lab.KNOWN_DIFFERENCES) <= found


def test_every_loud_native_alert_has_a_verdict_and_no_verdict_is_stale(lab_results):
    shown = {(r.scenario.key, rule.rule_id) for r in lab_results for rule in r.native}
    assert shown == set(lab.NATIVE_NOTES)
