"""Scenario 6 end to end: raw OTRF events -> parser -> rules -> one correlated incident.
Also the correlation CLI, and correlation on the public datasets."""

import json

import pytest
from builders import only
from scenario6_dataset import DATASET_PATH, PS_GUID, render

from soc_engine.correlation import correlate
from soc_engine.correlation.__main__ import main
from soc_engine.datasets import MANIFEST
from soc_engine.parser import parse_file
from soc_engine.rules import run_rules

ATTACK_CHAIN = ["Credential Access", "Initial Access", "Execution", "Persistence", "Command and Control"]

# (time, where it was logged, alerts citing the event); () marks a context event.
EXPECTED_TIMELINE = [
    *((f"09:0{minute}:{second:02d}", "Security 4625", ("PY-AUTH-001", "PY-AUTH-003"))
      for minute, second in ((0, 0), (0, 20), (0, 40), (1, 0), (1, 20), (1, 40))),
    ("09:02:10", "Security 4624", ("PY-AUTH-003",)),
    ("09:02:12", "Sysmon 1", ()),  # wsmprovhost.exe: same logon session
    ("09:02:20", "Sysmon 1", ("PY-PS-001",)),
    ("09:02:30", "Sysmon 1", ()),  # schtasks.exe: child of the alert's PowerShell
    ("09:02:31", "Security 4698", ("PY-PERS-001",)),
    ("09:02:58", "Sysmon 22", ("PY-NET-002",)),
    *((moment, "Sysmon 3", ("PY-NET-002", "PY-NET-001"))
      for moment in ("09:03:00", "09:04:00", "09:05:01", "09:06:00", "09:07:00", "09:08:02", "09:09:02")),
]

# Incidents on each public file, as the number of alerts in each. Files not listed: none.
EXPECTED_ON_PUBLIC_DATASETS = {
    "Network_Service_Guest_added_to_admins_4732.evtx": [2],  # one admin, one session, two adds
    "temp_scheduled_task_4698_4699.evtx": [1],
    "discovery_sysmon_3_Invoke_UserHunter_SourceMachine.evtx": [1],
    "schtask_create.zip": [1],
    "cmd_userinitmprlogonscript_batch.zip": [1],
}


@pytest.fixture(scope="module")
def scenario():
    events = list(parse_file(DATASET_PATH))
    alerts = run_rules(events)
    return events, alerts, correlate(alerts, events)


def test_dataset_file_is_up_to_date():
    expected = render()
    assert DATASET_PATH.read_text(encoding="utf-8") == expected, "run python tests/scenario6_dataset.py"


def test_parser_measures_no_clock_offset(scenario):
    events = scenario[0]
    assert events[0].timestamp_utc.isoformat() == "2026-01-12T08:55:00+00:00"  # Sysmon UtcTime = TimeCreated


def test_seven_alerts_become_one_attack_incident_and_one_unrelated_incident(scenario):
    _events, alerts, incidents = scenario
    attack, unrelated = incidents

    assert len(alerts) == 7
    assert [alert.rule_id for alert in attack.alerts] == [
        "PY-AUTH-001", "PY-AUTH-003", "PY-PS-001", "PY-PERS-001", "PY-NET-002", "PY-NET-001",
    ]
    assert [stage.tactic for stage in attack.stages] == ATTACK_CHAIN
    assert attack.title == "Multi-stage attack on WS01.lab.local: " + " -> ".join(ATTACK_CHAIN)
    assert {match.pattern.name for match in attack.sequences} == {
        "Password guessing, then a successful logon",
        "Suspicious logon, then suspicious execution",
        "Execution, then persistence",
        "Execution, then command-and-control traffic",
        "Full attack chain (scenario 6)",
    }
    assert attack.hosts == ("WS01.lab.local",)
    assert attack.accounts == ("LAB\\bob",)
    assert attack.ip_addresses == ("10.10.20.21", "203.0.113.50", "203.0.113.80")

    assert [alert.rule_id for alert in unrelated.alerts] == ["PY-PERS-002"]
    assert unrelated.hosts == ("WS02.lab.local",) and not unrelated.multi_stage


def test_timeline_is_complete_ordered_and_leaves_out_normal_activity(scenario):
    attack = scenario[2][0]

    actual = [(entry.time.strftime("%H:%M:%S"), entry.event, entry.rule_ids) for entry in attack.timeline]

    assert actual == EXPECTED_TIMELINE
    assert not any("alice" in entry.description for entry in attack.timeline)


def test_links_explain_why_the_alerts_belong_together(scenario):
    attack = scenario[2][0]
    reasons = {reason for link in attack.links for reason in link.reasons}

    assert "same logon session: 0x5c6d7e on ws01.lab.local" in reasons
    assert f"same process: {PS_GUID} on ws01.lab.local" in reasons
    assert "same account and source address: bob from 203.0.113.50" in reasons


def test_unrelated_incident_gets_the_process_that_wrote_the_run_key_as_context(scenario):
    unrelated = scenario[2][1]

    assert [(entry.event, entry.context) for entry in unrelated.timeline] == [("Sysmon 1", True), ("Sysmon 13", False)]
    assert unrelated.timeline[0].description.startswith("reg.exe started as LAB\\carol: reg add")


# ---------------------------------------------------------------- command line


def test_cli_prints_incidents_and_the_workload_reduction(capsys):
    assert main([str(DATASET_PATH)]) == 0

    out, err = capsys.readouterr()
    assert "Multi-stage attack on WS01.lab.local" in out
    assert "schtasks.exe started as LAB\\bob" in out and "[context]" in out
    assert err.strip() == "7 alerts -> 2 incidents (71% fewer items to triage)"


def test_cli_json_prints_one_incident_per_line(capsys):
    assert main([str(DATASET_PATH), "--json"]) == 0

    incidents = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert [incident["alert_count"] for incident in incidents] == [6, 1]
    assert incidents[0]["sequences"][-1]["name"] == "Full attack chain (scenario 6)"


def test_cli_reports_unreadable_files(capsys, tmp_path):
    assert main([str(tmp_path / "missing.jsonl")]) == 1
    assert "error:" in capsys.readouterr().err


# ---------------------------------------------------------------- public datasets


@pytest.mark.parametrize("file_name", [item.local_path.name for item in MANIFEST])
def test_incidents_on_public_datasets(dataset_file, file_name):
    events = list(parse_file(dataset_file(file_name)))

    incidents = correlate(run_rules(events), events)

    assert [len(incident.alerts) for incident in incidents] == EXPECTED_ON_PUBLIC_DATASETS.get(file_name, [])


def test_public_task_incident_includes_the_logon_that_created_it(dataset_file):
    events = list(parse_file(dataset_file("schtask_create.zip")))

    incident = only(correlate(run_rules(events), events))

    logons = [entry for entry in incident.timeline if entry.context and entry.event == "Security 4624"]
    assert "from 172.18.39.5" in only(logons).description  # same logon session as the 4698
