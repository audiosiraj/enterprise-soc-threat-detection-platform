import json

from soc_engine.parser.normaliser import parse_file


def test_failed_logon_4625(xml_event):
    event = xml_event("security_4625_failed_logon.xml")

    assert event.source == "security"
    assert event.action == "logon_failed"
    assert event.target_user == "alice"
    assert event.target_domain == "LAB"
    assert event.target_sid is None  # S-1-0-0: Windows could not resolve the account
    assert event.subject_user is None  # "-" in the log
    assert event.subject_logon_id is None  # "0x0" = no session
    assert event.logon_type == 3
    assert event.src_ip == "203.0.113.50"  # from "::ffff:203.0.113.50"
    assert event.src_port == 51544
    assert event.src_host == "ATTACKER-PC"
    assert event.process_image is None
    assert event.event_data["SubStatus"] == "0xc000006a"  # wrong password, kept for analysis


def test_successful_logon_4624_creates_a_session_id(xml_event):
    event = xml_event("security_4624_network_logon.xml")

    assert event.action == "logon_success"
    assert event.target_user == "alice"
    assert event.target_sid == "S-1-5-21-1000000001-1000000002-1000000003-1104"
    assert event.target_logon_id == "0x4a1b2c"  # from "0x00000000004A1B2C"
    assert event.logon_type == 3


def test_group_change_4732_does_not_treat_the_group_as_the_user(xml_event):
    event = xml_event("security_4732_member_added.xml")

    assert event.action == "group_member_added"
    # In 4732, TargetUserName is the GROUP. The member is identified by MemberSid.
    assert event.group_name == "Administrators"
    assert event.group_sid == "S-1-5-32-544"
    assert event.target_user is None  # MemberName is "-" for local accounts
    assert event.target_sid == "S-1-5-21-1000000001-1000000002-1000000003-1105"
    # The actor is the Subject.
    assert event.subject_user == "alice"
    assert event.subject_logon_id == "0x4a1b2c"


def test_logon_ids_link_events_from_the_same_session(xml_event):
    logon = xml_event("security_4624_network_logon.xml")
    group_change = xml_event("security_4732_member_added.xml")
    process = xml_event("sysmon_1_process_create.xml")
    log_cleared = xml_event("security_1102_log_cleared.xml")

    session = logon.target_logon_id
    assert session == group_change.subject_logon_id
    assert session == process.subject_logon_id
    assert session == log_cleared.subject_logon_id


def test_audit_log_cleared_1102_reads_user_data(xml_event):
    event = xml_event("security_1102_log_cleared.xml")

    assert event.action == "audit_log_cleared"
    assert event.subject_user == "alice"
    assert event.subject_domain == "LAB"


def test_sysmon_process_creation(xml_event):
    event = xml_event("sysmon_1_process_create.xml")

    assert event.source == "sysmon"
    assert event.action == "process_created"
    assert event.subject_user == "alice"  # from "LAB\alice"
    assert event.subject_domain == "LAB"
    assert event.process_id == 4092
    assert event.process_guid == "{4a1b2c3d-0001-0002-0003-000000000001}"
    assert event.process_image.endswith("powershell.exe")
    assert event.command_line == "powershell.exe -NoProfile -Command Get-Date"
    assert event.parent_process_id == 3192
    assert event.parent_image == "C:\\Windows\\explorer.exe"
    assert event.hashes["SHA256"] == "0123456789abcdef" * 4
    assert set(event.hashes) == {"SHA1", "MD5", "SHA256", "IMPHASH"}


def test_sysmon_network_connection(xml_event):
    event = xml_event("sysmon_3_network_connection.xml")

    assert event.action == "network_connection"
    assert event.protocol == "tcp"
    assert (event.src_ip, event.src_port) == ("10.10.10.20", 50123)
    assert (event.dst_ip, event.dst_port) == ("203.0.113.80", 443)
    assert event.src_host == "WS01.lab.local"
    assert event.dst_host is None
    # Same ProcessGuid as the process-creation fixture: the connection joins to its process.
    assert event.process_guid == "{4a1b2c3d-0001-0002-0003-000000000001}"


def test_unknown_events_still_parse_and_keep_their_data(xml_event):
    event = xml_event("application_unnamed_data.xml")

    assert event.source == "other"
    assert event.action is None
    assert event.event_id == 1000
    assert event.event_data == {"Data0": "first value", "Data1": "second value"}


def test_otrf_chain_4624_then_4698_then_sysmon(fixtures_dir):
    events = list(parse_file(fixtures_dir / "otrf_sample.json"))
    by_id = {event.event_id: event for event in events}

    logon, task, process = by_id[4624], by_id[4698], by_id[1]
    assert logon.src_ip == "10.10.10.20"
    assert task.action == "scheduled_task_created"
    assert task.event_data["TaskName"] == "\\FixtureTask"
    assert logon.target_logon_id == task.subject_logon_id == process.subject_logon_id == "0x5c6d7e"
    assert logon.timestamp_utc < task.timestamp_utc  # correct order after clock calibration

    dns = by_id[22]
    assert dns.action == "dns_query"
    assert dns.process_guid is None  # the all-zero GUID means Sysmon did not know the process


def test_to_dict_is_json_ready(xml_event):
    event = xml_event("security_4625_failed_logon.xml")
    data = event.to_dict()

    assert data["timestamp_utc"] == "2026-12-01T09:15:02.123456Z"
    assert json.loads(json.dumps(data))["target_user"] == "alice"
