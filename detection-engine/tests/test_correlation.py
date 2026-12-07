"""Correlation engine (Phase 4): links, time windows, sequences, timelines and incident output."""

import json
import re
from datetime import timedelta

from builders import (
    ATTACKER_IP,
    BOB_SID,
    C2_IP,
    CMD,
    HOST,
    OTHER_GUID,
    POWERSHELL,
    PS_GUID,
    SYSTEM_SID,
    connection,
    encode,
    event,
    failed_logon,
    logon,
    only,
    process,
    task_created,
    task_xml,
)

from soc_engine.correlation import correlate, describe_event, find_sequences, workload_summary
from soc_engine.correlation.incidents import account_name, usable_ip
from soc_engine.rules import run_rules

SESSION = "0x5c6d7e"
WSMPROVHOST = "C:\\Windows\\System32\\wsmprovhost.exe"


def powershell(at, logon_id=SESSION, user="bob", guid=PS_GUID, host=HOST):
    """A PY-PS-001 alert's event: hidden PowerShell with an encoded command."""
    command = f"powershell.exe -nop -w hidden -enc {encode('Write-Output test')}"
    return process(at, POWERSHELL, command, parent_image=WSMPROVHOST, user=user, guid=guid,
                   logon_id=logon_id, host=host)


def suspicious_task(at, logon_id=SESSION, user="bob", name="\\Updater", host=HOST):
    """A PY-PERS-001 alert's event: a hidden SYSTEM task that runs a script from Temp."""
    xml = task_xml(POWERSHELL, "-File C:\\Users\\bob\\AppData\\Local\\Temp\\u.ps1", user_id=SYSTEM_SID, hidden=True)
    return task_created(at, name=name, xml=xml, user=user, user_sid=BOB_SID, logon_id=logon_id, host=host)


def brute_force_then_logon(session=SESSION):
    return [*(failed_logon(at=20 * n) for n in range(6)), logon(at=130, logon_id=session)]


def rule_ids(incident) -> list[str]:
    return [alert.rule_id for alert in incident.alerts]


# ---------------------------------------------------------------- links and time windows


def test_same_logon_session_links_alerts_hours_apart():
    alerts = run_rules([powershell(0), suspicious_task(3 * 3600)])  # too far apart for weak keys

    incident = only(correlate(alerts))

    assert rule_ids(incident) == ["PY-PS-001", "PY-PERS-001"]
    assert only(incident.links).reasons == ("same logon session: 0x5c6d7e on ws01.lab.local",)


def test_same_account_on_host_links_only_alerts_close_in_time():
    near = run_rules([powershell(0, logon_id="0x1111"), suspicious_task(30 * 60, logon_id="0x2222")])
    far = run_rules([powershell(0, logon_id="0x1111"), suspicious_task(3 * 3600, logon_id="0x2222")])

    assert only(only(correlate(near)).links).reasons == ("same account on host: bob on ws01.lab.local",)
    assert len(correlate(far)) == 2
    assert len(correlate(far, window=timedelta(hours=4))) == 1  # the window is a setting


def test_system_sessions_builtin_and_machine_accounts_never_link():
    tasks = [
        suspicious_task(0, logon_id="0x3e7", user="SYSTEM", name="\\A"),
        suspicious_task(60, logon_id="0x3e7", user="SYSTEM", name="\\B"),
        suspicious_task(120, logon_id="0x3e4", user="WS01$", name="\\C"),
        suspicious_task(180, logon_id="0x3e4", user="WS01$", name="\\D"),
    ]

    incidents = correlate(run_rules(tasks))

    assert [len(incident.alerts) for incident in incidents] == [1, 1, 1, 1]


def test_links_chain_alerts_that_share_nothing_directly():
    events = [
        *brute_force_then_logon(),
        powershell(140),
        *(connection(at=200 + 60 * n, dst_ip=C2_IP, dst_port=443) for n in range(7)),
    ]

    incident = only(correlate(run_rules(events)))

    assert set(rule_ids(incident)) == {"PY-AUTH-001", "PY-AUTH-003", "PY-PS-001", "PY-NET-001", "PY-NET-002"}
    linked_pairs = [{link.first.rule_id, link.second.rule_id} for link in incident.links]
    assert {"PY-AUTH-003", "PY-NET-001"} not in linked_pairs  # joined only through PY-PS-001


def test_external_source_address_links_hosts_but_an_internal_one_does_not():
    def correlate_attack(source_ip):
        spray = [failed_logon(at=10 * n, user=f"user{n}", src_ip=source_ip, host="WS01.lab.local") for n in range(5)]
        brute = [failed_logon(at=600 + 10 * n, user="carol", src_ip=source_ip, host="WS02.lab.local") for n in range(5)]
        return correlate(run_rules(spray + brute))

    external = only(correlate_attack(ATTACKER_IP))
    assert rule_ids(external) == ["PY-AUTH-002", "PY-AUTH-001"]
    assert external.hosts == ("WS01.lab.local", "WS02.lab.local")
    assert only(external.links).reasons == ("same external source address: 203.0.113.50",)
    assert external.accounts == ("LAB\\carol", "user0", "user1", "user2", "user3", "user4")
    # An internal address can be a shared jump host or NAT gateway: no link on it alone.
    assert len(correlate_attack("10.10.10.99")) == 2


def test_every_alert_is_in_exactly_one_incident():
    events = [
        *brute_force_then_logon(),
        powershell(140),
        suspicious_task(150),
        suspicious_task(4 * 3600, logon_id="0x7777", user="alice", name="\\Other"),
    ]
    alerts = run_rules(events)

    grouped = [alert for incident in correlate(alerts) for alert in incident.alerts]

    assert len(grouped) == len(alerts)
    assert all(any(alert is other for other in grouped) for alert in alerts)


def test_account_names_and_addresses_used_as_keys():
    assert account_name("LAB\\Bob") == "bob"
    assert account_name("bob@lab.local") == "bob"
    placeholders = ("NT AUTHORITY\\SYSTEM", "WS01$", "-", "(no account name)", "unknown member", None)
    assert [account_name(user) for user in placeholders] == [None] * len(placeholders)
    assert usable_ip(" 203.0.113.50 ") == "203.0.113.50"
    assert [usable_ip(value) for value in ("-", "127.0.0.1", "::1", "0.0.0.0", None)] == [None] * 5


# ---------------------------------------------------------------- sequences and stages


def test_sequences_follow_detection_time_not_first_evidence():
    failures = [failed_logon(at=20 * n) for n in range(6)]
    success = logon(at=130, logon_id=SESSION)

    # PY-AUTH-003's evidence starts with the first failure (09:00:00), but it is DETECTED at the
    # successful logon (09:02:10). PowerShell at 09:01:00 therefore ran before the logon.
    before = {match.pattern.name for match in find_sequences(run_rules([*failures, powershell(60), success]))}
    after = {match.pattern.name for match in find_sequences(run_rules([*failures, success, powershell(140)]))}

    assert "Suspicious logon, then suspicious execution" not in before
    assert "Suspicious logon, then suspicious execution" in after
    assert "Password guessing, then a successful logon" in before & after


def test_stages_are_ordered_by_detection_time():
    incident = only(correlate(run_rules([*brute_force_then_logon(), powershell(140), suspicious_task(150)])))

    assert [stage.tactic for stage in incident.stages] == [
        "Credential Access", "Initial Access", "Execution", "Persistence",
    ]
    assert incident.multi_stage
    assert incident.title == (
        "Multi-stage attack on WS01.lab.local: Credential Access -> Initial Access -> Execution -> Persistence"
    )


def test_title_names_the_most_severe_alert_when_not_multi_stage():
    single = only(correlate(run_rules([suspicious_task(0)])))
    pair = only(correlate(run_rules([powershell(0), suspicious_task(10)])))

    assert single.title == "Suspicious scheduled task created on WS01.lab.local"
    assert pair.title == "Suspicious scheduled task created and 1 related alert on WS01.lab.local"  # high > medium


# ---------------------------------------------------------------- timeline


def test_timeline_lists_each_event_once_with_every_alert_that_cites_it():
    incident = only(correlate(run_rules(brute_force_then_logon())))

    assert [entry.rule_ids for entry in incident.timeline] == [("PY-AUTH-001", "PY-AUTH-003")] * 6 + [("PY-AUTH-003",)]
    assert incident.timeline[-1].description == (
        "Successful logon for LAB\\bob from 203.0.113.50 (logon type 3, logon ID 0x5c6d7e)"
    )
    assert incident.timeline[0].event == "Security 4625"


def test_context_events_share_a_session_or_process_and_are_near_in_time():
    opened = logon(at=-5, logon_id=SESSION)  # the logon that opened the session: context
    child = event(  # started by the alert's PowerShell, in another session: context via its parent
        "sysmon", 1, 10, ProcessGuid=OTHER_GUID, ProcessId=5000, Image="C:\\Windows\\System32\\whoami.exe",
        CommandLine="whoami /all", User="LAB\\bob", LogonId="0x9999", ParentProcessGuid=PS_GUID,
        ParentProcessId=4242, ParentImage=POWERSHELL,
    )
    dll = event("sysmon", 7, 5, ProcessGuid=PS_GUID, ProcessId=4242, Image=POWERSHELL,
                ImageLoaded="C:\\Windows\\System32\\amsi.dll", User="LAB\\bob")  # too noisy: skipped
    much_later = process(3600, CMD, "cmd.exe /c dir", user="bob", guid="{4a1b2c3d-0001-0002-0003-000000000009}",
                         logon_id=SESSION)  # same session, but an hour after the incident
    unrelated = process(20, CMD, "cmd.exe", user="alice", guid="{4a1b2c3d-0001-0002-0003-000000000008}",
                        logon_id="0x4a1b2c")
    events = [opened, powershell(0), dll, child, unrelated, much_later]

    incident = only(correlate(run_rules(events), events))

    assert [entry.raw_ref for entry in incident.timeline if entry.context] == [opened.raw_ref, child.raw_ref]
    assert [entry.raw_ref for entry in incident.timeline if not entry.context] == [events[1].raw_ref]


def test_describe_event_covers_the_main_event_types():
    whoami = process(0, "C:\\Windows\\System32\\whoami.exe", "whoami   /all", user="bob")
    group_add = event("security", 4732, 0, MemberName="-", MemberSid="S-1-5-20", TargetUserName="Administrators",
                      TargetSid="S-1-5-32-544", SubjectUserName="alice", SubjectDomainName="LAB",
                      SubjectLogonId="0x4a1b2c")
    service = event("system", 7045, 0, ServiceName="Updater", ImagePath="cmd.exe /c C:\\Users\\Public\\u.bat")
    unknown = event("security", 4673, 0, SubjectUserName="bob", SubjectDomainName="LAB")

    assert describe_event(whoami) == "whoami.exe started as LAB\\bob: whoami /all"
    assert describe_event(group_add) == "S-1-5-20 added to Administrators by LAB\\alice"
    assert describe_event(service) == "Service Updater installed: cmd.exe /c C:\\Users\\Public\\u.bat"
    assert describe_event(unknown) == "event type not described here (LAB\\bob)"


# ---------------------------------------------------------------- output


def test_incident_ids_are_stable_and_to_dict_is_json_ready():
    events = [*brute_force_then_logon(), powershell(140), suspicious_task(150)]
    alerts = run_rules(events)

    first, again = correlate(alerts, events), correlate(alerts, events)
    data = json.loads(json.dumps(only(first).to_dict()))

    assert only(first).incident_id == only(again).incident_id
    assert re.fullmatch(r"INC-20260105-[0-9a-f]{8}", data["incident_id"])
    refs = [alert["ref"] for alert in data["alerts"]]
    assert refs == [f"A{number}" for number in range(1, len(refs) + 1)]
    for link in data["links"]:
        assert set(link["alerts"]) <= set(refs) and link["reasons"]
    assert [stage["tactic"] for stage in data["stages"]][0] == "Credential Access"
    assert data["alert_count"] == 4 and data["multi_stage"] is True
    assert all(entry["context"] is False for entry in data["timeline"])  # no raw events were given


def test_workload_summary():
    assert workload_summary(7, [None, None]) == "7 alerts -> 2 incidents (71% fewer items to triage)"
    assert workload_summary(1, [None]) == "1 alert -> 1 incident (0% fewer items to triage)"
    assert workload_summary(0, []) == "0 alerts -> 0 incidents"
