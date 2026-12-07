"""The rules on real attack recordings (download first: python -m soc_engine.datasets).

Expected alerts were decided by reading each file's raw events, before running the rules.
Every other rule must stay quiet on every file: that is the false-positive regression check.
"""

from collections import Counter

import pytest
from builders import only

from soc_engine.datasets import MANIFEST
from soc_engine.parser import parse_file
from soc_engine.rules import run_rules
from soc_engine.rules.register import EXPECTED_ON_PUBLIC_DATASETS


def alerts_for(dataset_file, file_name, rule_id=None):
    alerts = run_rules(parse_file(dataset_file(file_name)))
    return [alert for alert in alerts if rule_id is None or alert.rule_id == rule_id]


@pytest.mark.parametrize("file_name", [item.local_path.name for item in MANIFEST])
def test_alert_counts_on_public_files_match_the_register(dataset_file, file_name):
    actual = Counter(alert.rule_id for alert in alerts_for(dataset_file, file_name))
    expected = Counter(
        {rule_id: files[file_name] for rule_id, files in EXPECTED_ON_PUBLIC_DATASETS.items() if file_name in files}
    )

    assert actual == expected


def test_real_logon_script_persistence_detected(dataset_file):
    alert = only(alerts_for(dataset_file, "cmd_userinitmprlogonscript_batch.zip", "PY-PERS-002"))

    assert alert.mitre == ("T1037.001",)
    assert alert.base_severity == "high"
    assert alert.entities["registry_key"].endswith("\\Environment\\UserInitMprLogonScript")
    assert alert.entities["registry_value"] == "C:\\Users\\wardog\\AppData\\Local\\Temp\\art.bat"
    assert alert.entities["process"].lower().endswith("reg.exe")


def test_real_scheduled_tasks_detected_with_reasons(dataset_file):
    # A hidden SYSTEM task with a random name that runs cmd and writes output to Temp.
    hidden = only(alerts_for(dataset_file, "temp_scheduled_task_4698_4699.evtx", "PY-PERS-001"))
    assert hidden.entities["task"] == "\\CYAlyNSS"
    assert hidden.base_severity == "high"
    reasons = " | ".join(hidden.reasons)
    assert "action runs cmd.exe" in reasons
    assert "user-writable folder (temp)" in reasons
    assert "task is hidden" in reasons

    # A task created remotely under \Microsoft\ by a user, running as SYSTEM.
    events = list(parse_file(dataset_file("schtask_create.zip")))
    remote = only([alert for alert in run_rules(events) if alert.rule_id == "PY-PERS-001"])
    assert remote.mitre == ("T1053.005", "T1036.004")
    assert remote.entities["user"] == "THESHIRE\\pgustavo"
    assert "runs as SYSTEM" in remote.reasons
    # Its creator's session is the network logon from the other workstation (Phase 4 joins them).
    network_logon = next(event for event in events if event.event_id == 4624)
    assert remote.entities["logon_id"] == network_logon.target_logon_id == "0xead4335"


def test_real_guest_and_network_service_admin_adds_are_critical(dataset_file):
    alerts = alerts_for(dataset_file, "Network_Service_Guest_added_to_admins_4732.evtx", "PY-ACCT-001")

    assert [alert.base_severity for alert in alerts] == ["critical", "critical"]
    reasons = " | ".join(reason for alert in alerts for reason in alert.reasons)
    assert "built-in Guest account" in reasons
    assert "NETWORK SERVICE" in reasons


def test_real_powershell_ldap_connections_flagged_once_as_low(dataset_file):
    file_name = "discovery_sysmon_3_Invoke_UserHunter_SourceMachine.evtx"

    alert = only(alerts_for(dataset_file, file_name, "PY-NET-002"))

    assert alert.base_severity == "low"  # internal domain controller only
    assert len(alert.evidence) == 2
    assert alert.entities["destinations"] == "10.59.4.11:389"
