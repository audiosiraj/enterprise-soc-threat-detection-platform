"""The rule framework, the register fields of every rule, and the scenario 6 attack chain."""

import json
import re
from pathlib import Path

import pytest
from builders import (
    BOB_SID,
    C2_IP,
    HOST,
    POWERSHELL,
    SYSTEM_SID,
    connection,
    encode,
    failed_logon,
    logon,
    only,
    process,
    task_created,
    task_xml,
)

from soc_engine.rules import ALL_RULES, CONFIDENCES, SEVERITIES, TACTICS, run_rules

TESTS_DIR = Path(__file__).parent
REGISTER_FIELDS = (
    "rule_id", "name", "scenario", "data_source", "event_ids", "condition", "threshold", "mitre",
    "tactic", "base_severity", "base_confidence", "expected_result", "false_positives", "limitations",
    "tests",
)


def test_rule_ids_are_unique_and_well_formed():
    rule_ids = [rule.rule_id for rule in ALL_RULES]

    assert len(rule_ids) == len(set(rule_ids)) == 15
    for rule_id in rule_ids:
        assert re.fullmatch(r"PY-(AUTH|PS|PERS|NET|ACCT)-\d{3}", rule_id)


def test_every_rule_fills_every_register_field():
    for rule in ALL_RULES:
        for field in REGISTER_FIELDS:
            assert getattr(rule, field, None), f"{rule.rule_id} has no {field}"
        assert rule.base_severity in SEVERITIES
        assert rule.base_confidence in CONFIDENCES


def test_every_listed_validation_test_exists():
    for rule in ALL_RULES:
        for test in rule.tests:
            file_name, function = test.split("::")
            source = (TESTS_DIR / file_name).read_text(encoding="utf-8")
            assert f"def {function}(" in source, f"{rule.rule_id}: {test} not found"


def test_every_rule_tactic_is_one_we_order_incidents_by():
    # ATT&CK checks of every technique and tactic are in test_mitre.py (pinned ATT&CK data).
    for rule in ALL_RULES:
        assert rule.tactic in TACTICS, rule.rule_id


def test_make_alert_refuses_unmapped_technique_bad_severity_or_no_evidence():
    rule = ALL_RULES[0]
    event = failed_logon(at=0)

    # "with pytest.raises" passes only if the code inside raises that error.
    with pytest.raises(ValueError):
        rule.make_alert([event], "summary", [], {}, mitre=["T1046"])
    with pytest.raises(ValueError):
        rule.make_alert([event], "summary", [], {}, severity="urgent")
    with pytest.raises(ValueError):
        rule.make_alert([], "summary", [], {})


def test_alert_to_dict_is_json_ready():
    events = [failed_logon(at=10 * n) for n in range(5)]

    alert = only(run_rules(events))
    data = json.loads(json.dumps(alert.to_dict()))

    assert data["rule_id"] == "PY-AUTH-001"
    assert data["first_seen"] == "2026-01-05T09:00:00Z"
    assert data["last_seen"] == "2026-01-05T09:00:40Z"
    assert data["evidence"] == [event.raw_ref for event in events]
    assert data["entities"]["user"] == "LAB\\bob"
    assert data["tactic"] == "Credential Access"


def test_run_rules_returns_alerts_oldest_first():
    later_failures = [failed_logon(at=3600 + 10 * n) for n in range(5)]
    earlier_task = task_created(
        at=0, name="\\Updater", xml=task_xml(POWERSHELL, "-File C:\\Users\\alice\\AppData\\Roaming\\u.ps1")
    )

    alerts = run_rules(later_failures + [earlier_task])

    assert [alert.rule_id for alert in alerts] == ["PY-PERS-001", "PY-AUTH-001"]


def test_multi_stage_attack_every_stage_detected():
    """Scenario 6: brute force -> logon -> encoded PowerShell -> hidden SYSTEM task -> beacon."""
    session = "0x5c6d7e"
    attack = [failed_logon(at=20 * n) for n in range(6)]  # 1. repeated failures
    attack.append(logon(at=130, logon_id=session))  # 2. successful logon
    attack.append(  # 3. suspicious process in that session
        process(
            at=140, image=POWERSHELL, user="bob", logon_id=session,
            parent_image="C:\\Windows\\System32\\wsmprovhost.exe",
            command_line=f"powershell.exe -nop -w hidden -enc {encode('Write-Output stage-3')}",
        )
    )
    attack.append(  # 4. unexpected scheduled task, created from the same session
        task_created(
            at=150, name="\\Updater", user="bob", user_sid=BOB_SID, logon_id=session,
            xml=task_xml(POWERSHELL, "-File C:\\Users\\bob\\AppData\\Local\\Temp\\u.ps1",
                         user_id=SYSTEM_SID, hidden=True),
        )
    )
    attack += [connection(at=200 + 60 * n, dst_ip=C2_IP, dst_port=443) for n in range(7)]  # 5. beacon

    alerts = run_rules(attack)

    assert {alert.rule_id for alert in alerts} == {
        "PY-AUTH-001", "PY-AUTH-003", "PY-PS-001", "PY-PERS-001", "PY-NET-001", "PY-NET-002"
    }
    by_rule = {alert.rule_id: alert for alert in alerts}
    # The logon session links stages 2-4; Phase 4 will correlate on it.
    assert {by_rule[rule_id].entities["logon_id"] for rule_id in ("PY-AUTH-003", "PY-PS-001", "PY-PERS-001")} == {session}
    # The same PowerShell process made the network connections (stage 3 -> stage 5).
    assert by_rule["PY-PS-001"].entities["process_guid"] == by_rule["PY-NET-002"].entities["process_guid"]
    assert {alert.host for alert in alerts} == {HOST}
