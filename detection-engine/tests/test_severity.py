"""Severity and confidence engine (Phase 5): bands, factors, priority, environment file, CLI."""

import json
from itertools import product

import pytest
from builders import ATTACKER_IP, failed_logon, only, service_7045
from scenario6_dataset import DATASET_PATH

from soc_engine.correlation import correlate
from soc_engine.datasets import MANIFEST
from soc_engine.parser import parse_file
from soc_engine.rules import ALL_RULES, CONFIDENCES, SEVERITIES, run_rules
from soc_engine.severity import (
    DEFAULT_ENVIRONMENT_PATH,
    PRIORITY,
    Asset,
    Environment,
    assess_alert,
    assess_incident,
    load_environment,
)
from soc_engine.severity.__main__ import main
from soc_engine.severity.environment import same_host
from soc_engine.severity.scoring import CONFIDENCE_BANDS, SEVERITY_BANDS, Factor, band_for, make_score

LAB = Environment(
    assets=(Asset("DC01.lab.local", "critical", "domain controller"), Asset("WS01", "high", "finance PC")),
    privileged_accounts=("LAB\\Administrator",),
)

# (priority, severity band, confidence band) of each incident on each public file, scored with
# an empty environment. Files not listed: no incidents.
EXPECTED_ON_PUBLIC_DATASETS = {
    "Network_Service_Guest_added_to_admins_4732.evtx": [("P1", "critical", "medium")],
    "temp_scheduled_task_4698_4699.evtx": [("P2", "high", "medium")],
    "discovery_sysmon_3_Invoke_UserHunter_SourceMachine.evtx": [("P4", "low", "low")],
    "schtask_create.zip": [("P2", "high", "medium")],
    "cmd_userinitmprlogonscript_batch.zip": [("P2", "high", "low")],
}


def brute_force_alert(user="bob", host="WS01.lab.local", severity=None):
    """A PY-AUTH-001 alert built directly, optionally with another severity."""
    return ALL_RULES[0].make_alert(
        [failed_logon(at=10 * n, user=user, host=host) for n in range(5)], "brute force", [],
        {"user": f"LAB\\{user}", "src_ip": ATTACKER_IP}, severity=severity,
    )


def factors(score) -> dict[str, int]:
    return {factor.name: factor.points for factor in score.factors}


@pytest.fixture(scope="module")
def scenario():
    events = list(parse_file(DATASET_PATH))
    incidents = correlate(run_rules(events), events)
    environment = load_environment(DEFAULT_ENVIRONMENT_PATH)
    return [assess_incident(incident, environment) for incident in incidents]


# ---------------------------------------------------------------- bands and arithmetic


@pytest.mark.parametrize(
    ("points", "band"),
    [(0, "low"), (29, "low"), (30, "medium"), (54, "medium"), (55, "high"), (79, "high"), (80, "critical"), (100, "critical")],
)
def test_severity_band_thresholds(points, band):
    assert band_for(points, SEVERITY_BANDS) == band


@pytest.mark.parametrize(("points", "band"), [(0, "low"), (39, "low"), (40, "medium"), (69, "medium"), (70, "high")])
def test_confidence_band_thresholds(points, band):
    assert band_for(points, CONFIDENCE_BANDS) == band


def test_scores_add_their_factors_and_stay_between_0_and_100():
    assert make_score([Factor("a", 60, "x"), Factor("b", 70, "y")], SEVERITY_BANDS).points == 100
    assert make_score([Factor("a", 20, "x"), Factor("b", -50, "y")], CONFIDENCE_BANDS).points == 0
    assert make_score([Factor("a", 40, "x"), Factor("b", 15, "y")], SEVERITY_BANDS).points == 55


@pytest.mark.parametrize("level", SEVERITIES)
def test_base_severity_alone_keeps_its_own_band(level):
    assessment = assess_alert(brute_force_alert(severity=level))

    assert assessment.severity.band == level
    assert all(points == 0 for name, points in factors(assessment.severity).items() if name != "base severity")


def test_severity_never_drops_below_the_base_severity(scenario):
    events = list(parse_file(DATASET_PATH))
    for alert in run_rules(events):
        band = assess_alert(alert, LAB).severity.band
        assert SEVERITIES.index(band) >= SEVERITIES.index(alert.base_severity), alert.rule_id


# ---------------------------------------------------------------- scenario 6


def test_scenario6_attack_is_p1_and_every_point_is_explained(scenario):
    attack = scenario[0]

    assert (attack.priority, attack.severity.band, attack.confidence.band) == ("P1", "critical", "high")
    assert factors(attack.severity) == {
        "base severity": 55, "attack stage reached": 20, "success": 15,
        "privileged account": 0, "asset criticality": 0, "scope": 0,
    }
    assert factors(attack.confidence) == {
        "signal specificity": 40, "independent log sources": 10, "agreeing detections": 15,
        "attack sequence": 20, "threat intelligence": 0, "known benign activity": 0, "data completeness": 0,
    }
    assert (attack.severity.points, attack.confidence.points) == (90, 85)
    assert attack.severity.explain()[0] == " +55  base severity: PY-AUTH-003 is high (the highest of the alerts)"
    assert all(factor.reason for factor in (*attack.severity.factors, *attack.confidence.factors))


def test_lone_run_key_is_serious_if_true_but_unconfirmed(scenario):
    run_key = scenario[1]

    assert (run_key.priority, run_key.severity.band, run_key.confidence.band) == ("P2", "high", "low")
    assert "don't escalate blindly" in run_key.priority_meaning


# ---------------------------------------------------------------- individual factors


def test_asset_criticality_and_privileged_accounts_raise_severity():
    on_dc = brute_force_alert(user="Administrator", host="DC01.lab.local")

    plain = assess_alert(on_dc)
    in_lab = assess_alert(on_dc, LAB)

    assert (plain.severity.points, plain.severity.band) == (30, "medium")
    assert factors(in_lab.severity)["privileged account"] == 15
    assert factors(in_lab.severity)["asset criticality"] == 20
    assert (in_lab.severity.points, in_lab.severity.band) == (65, "high")
    # "WS01" in the inventory matches the full name WS01.lab.local.
    assert factors(assess_alert(brute_force_alert(), LAB).severity)["asset criticality"] == 10


def test_threat_intel_and_allowlist_hooks_change_confidence_only():
    alert = brute_force_alert()

    base = assess_alert(alert)
    intel = assess_alert(alert, intel_matches=["203.0.113.50 is on the TEST indicator list"])
    benign = assess_alert(alert, known_benign=["allowlist AL-1: password-change script"])

    assert (base.confidence.points, intel.confidence.points, benign.confidence.points) == (40, 60, 10)
    assert "TEST indicator list" in factors_reason(intel.confidence, "threat intelligence")
    assert intel.severity == base.severity == benign.severity  # severity is a separate question


def factors_reason(score, name) -> str:
    return next(factor.reason for factor in score.factors if factor.name == name)


def test_missing_context_lowers_confidence():
    service = only(run_rules([service_7045(0, "Updater", "cmd.exe /c C:\\Users\\Public\\u.bat")]))

    assessment = assess_alert(service)

    assert factors(assessment.confidence)["data completeness"] == -5
    assert "no account and no source address, process or logon session" in factors_reason(
        assessment.confidence, "data completeness"
    )


def test_priority_matrix_is_complete_and_never_inverts():
    urgency = {"P1": 4, "P2": 3, "P3": 2, "P4": 1}
    assert set(PRIORITY) == set(product(SEVERITIES, CONFIDENCES))
    for (severity, confidence), priority in PRIORITY.items():
        for higher in SEVERITIES[SEVERITIES.index(severity) + 1:]:  # more severe: never less urgent
            assert urgency[PRIORITY[(higher, confidence)]] >= urgency[priority]
        for higher in CONFIDENCES[CONFIDENCES.index(confidence) + 1:]:  # more certain: never less urgent
            assert urgency[PRIORITY[(severity, higher)]] >= urgency[priority]
    assert PRIORITY[("high", "low")] == "P2"  # the plan's example: investigate promptly, verify first


# ---------------------------------------------------------------- environment file


def test_sample_environment_file_loads():
    environment = load_environment(DEFAULT_ENVIRONMENT_PATH)

    assert environment.asset("dc01.LAB.local").criticality == "critical"
    assert environment.asset("WS09.lab.local") is None
    assert environment.is_privileged("OTHERDOMAIN\\administrator")  # names match, domains are ignored
    assert not environment.is_privileged("LAB\\bob")


@pytest.mark.parametrize(
    ("content", "problem"),
    [
        ("assets:\n  - host: DC01\n    criticality: extreme\n", "criticality must be one of"),
        ("asets: []\n", "unknown setting"),
        ("assets:\n  - criticality: high\n", "must have a host"),
        ("privileged_accounts: LAB\\admin\n", "must be a list"),
        ("assets: [\n", "not valid YAML"),
    ],
)
def test_invalid_environment_files_are_refused(tmp_path, content, problem):
    path = tmp_path / "environment.yml"
    path.write_text(content, encoding="utf-8")

    with pytest.raises(ValueError, match=problem):
        load_environment(path)


def test_environment_file_cannot_run_code(tmp_path, capsys):
    path = tmp_path / "environment.yml"
    path.write_text('assets: !!python/object/apply:builtins.print ["code ran"]\n', encoding="utf-8")

    with pytest.raises(ValueError, match="not valid YAML"):
        load_environment(path)
    assert "code ran" not in capsys.readouterr().out  # safe_load refused to build the object


def test_host_name_matching():
    assert same_host("WS01", "ws01.lab.local")
    assert same_host("WS01.lab.local", "WS01.LAB.LOCAL")
    assert not same_host("WS01.lab.local", "WS01.other.local")
    assert not same_host("WS01", "WS010")


# ---------------------------------------------------------------- command line and public data


def test_cli_prints_the_queue_most_urgent_first(capsys):
    assert main([str(DATASET_PATH)]) == 0

    lines = capsys.readouterr().out.splitlines()
    assert lines[0].startswith("P1  severity critical (90), confidence high (85)  INC-20260112-")
    assert any(line.startswith("P2  severity high (55), confidence low (20)") for line in lines)


def test_cli_json_and_bad_environment(capsys, tmp_path):
    assert main([str(DATASET_PATH), "--json"]) == 0
    queue = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert [item["priority"] for item in queue] == ["P1", "P2"]
    assert queue[0]["severity"]["factors"][0]["name"] == "base severity"

    assert main([str(DATASET_PATH), "--environment", str(tmp_path / "missing.yml")]) == 1
    assert "error:" in capsys.readouterr().err


@pytest.mark.parametrize("file_name", [item.local_path.name for item in MANIFEST])
def test_scores_on_public_datasets(dataset_file, file_name):
    events = list(parse_file(dataset_file(file_name)))

    scored = [assess_incident(incident) for incident in correlate(run_rules(events), events)]

    actual = [(a.priority, a.severity.band, a.confidence.band) for a in scored]
    assert actual == EXPECTED_ON_PUBLIC_DATASETS.get(file_name, [])
