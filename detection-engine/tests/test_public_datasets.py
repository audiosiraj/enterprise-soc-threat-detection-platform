"""Integration tests on the real public datasets (download first: python -m soc_engine.datasets).

Expected values were taken from an independent inspection of each file, not from this parser.
"""

from collections import Counter
from datetime import datetime, timedelta, timezone

import pytest

from soc_engine.datasets import MANIFEST
from soc_engine.parser.normaliser import parse_file
from soc_engine.parser.readers import read_otrf


def count_by_id(events) -> Counter:
    return Counter((event.source, event.event_id) for event in events)


def sysmon_utc(event) -> datetime:
    """Sysmon's own UtcTime field, which Sysmon writes in UTC."""
    return datetime.fromisoformat(event.event_data["UtcTime"]).replace(tzinfo=timezone.utc)


@pytest.mark.parametrize("file_name", [item.local_path.name for item in MANIFEST])
def test_every_event_in_every_dataset_normalises(dataset_file, file_name):
    events = list(parse_file(dataset_file(file_name)))

    assert events, "file produced no events"
    for event in events:
        assert event.timestamp_utc.utcoffset() == timedelta(0)  # timezone-aware UTC
        assert event.host
        assert event.raw_ref.startswith(file_name)


# ---------------------------------------------------------------- EVTX-ATTACK-SAMPLES


def test_evtx_failed_logon_with_unusual_logon_process(dataset_file):
    events = list(parse_file(dataset_file("CA_4624_4625_LogonType2_LogonProc_chrome.evtx")))
    assert count_by_id(events) == {("security", 4624): 3, ("security", 4625): 1}

    failed = next(event for event in events if event.event_id == 4625)
    assert failed.timestamp_utc == datetime(2020, 9, 9, 13, 18, 23, 627951, tzinfo=timezone.utc)
    assert failed.target_user == "IEUser"
    assert failed.logon_type == 2  # interactive
    assert failed.src_ip is None  # "-" for a local logon
    assert failed.process_image.endswith("chrome.exe")
    assert failed.event_data["LogonProcessName"] == "Chrome"
    assert failed.event_data["SubStatus"] == "0xc000006a"

    service_logons = [e for e in events if e.event_id == 4624 and e.logon_type == 5]
    assert any(event.target_logon_id == "0x3e7" for event in service_logons)  # SYSTEM session


def test_evtx_guest_added_to_administrators(dataset_file):
    events = list(parse_file(dataset_file("Network_Service_Guest_added_to_admins_4732.evtx")))
    assert count_by_id(events) == {("security", 4732): 2}

    for event in events:
        assert event.group_name == "Administrators"
        assert event.group_sid == "S-1-5-32-544"
        assert event.subject_user == "IEUser"
    # RID 501 is the built-in Guest account.
    assert any(event.target_sid.endswith("-501") for event in events)


def test_evtx_scheduled_task_created_then_deleted(dataset_file):
    events = list(parse_file(dataset_file("temp_scheduled_task_4698_4699.evtx")))
    assert [event.action for event in events] == ["scheduled_task_created", "scheduled_task_deleted"]

    created = events[0]
    assert created.event_data["TaskName"] == "\\CYAlyNSS"
    assert "tasklist" in created.event_data["TaskContent"]
    assert created.subject_user == "Administrator"
    assert created.subject_logon_id == "0x17e2d2"


def test_evtx_sysmon_process_creation(dataset_file):
    events = list(parse_file(dataset_file("exec_sysmon_1_ftp.evtx")))
    assert count_by_id(events) == {("sysmon", 1): 4}

    first = events[0]
    assert first.process_image == "C:\\Windows\\System32\\cmd.exe"
    assert (first.subject_domain, first.subject_user) == ("IEWIN7", "IEUser")
    assert first.subject_logon_id == "0x135f2"
    assert first.parent_image == "C:\\Windows\\explorer.exe"
    assert first.hashes["SHA256"] == (
        "17f746d82695fa9b35493b41859d39d786d32b23a9d2e00f4011dec7a02402ae"
    )
    for event in events:  # Sysmon's UtcTime and TimeCreated agree within a second
        assert abs(event.timestamp_utc - sysmon_utc(event)) < timedelta(seconds=1)


def test_evtx_sysmon_network_connections(dataset_file):
    events = list(
        parse_file(dataset_file("discovery_sysmon_3_Invoke_UserHunter_SourceMachine.evtx"))
    )
    assert count_by_id(events) == {("sysmon", 3): 9}

    ldap = events[0]
    assert ldap.process_image.endswith("powershell.exe")
    assert (ldap.subject_domain, ldap.subject_user) == ("insecurebank", "Administrator")
    assert (ldap.src_ip, ldap.src_port) == ("10.59.4.20", 49583)
    assert (ldap.dst_ip, ldap.dst_port, ldap.dst_host) == ("10.59.4.11", 389, "DC1")
    assert ldap.protocol == "tcp"


# ---------------------------------------------------------------- OTRF Security-Datasets


def test_otrf_older_file_has_a_16_hour_clock_offset(dataset_file):
    path = dataset_file("cmd_userinitmprlogonscript_batch.zip")
    events = list(parse_file(path))
    assert len(events) == 122
    assert count_by_id(events) == {
        ("sysmon", 1): 1, ("sysmon", 5): 1, ("sysmon", 7): 11, ("sysmon", 9): 3,
        ("sysmon", 10): 65, ("sysmon", 11): 4, ("sysmon", 12): 3, ("sysmon", 13): 19,
        ("sysmon", 24): 1, ("security", 1102): 1, ("security", 4688): 1, ("security", 4689): 1,
        ("security", 5156): 5, ("security", 5158): 5, ("system", 104): 1,
    }

    # The same reg.exe process is logged by Security 4688 and Sysmon 1.
    security = next(event for event in events if event.event_id == 4688)
    sysmon = next(event for event in events if event.source == "sysmon" and event.event_id == 1)
    assert security.process_image.lower().endswith("reg.exe")
    assert sysmon.process_image.lower().endswith("reg.exe")
    assert security.subject_logon_id == sysmon.subject_logon_id == "0xc61d9"
    # Before calibration they were 16 hours apart; now both match Sysmon's UtcTime.
    assert abs(security.timestamp_utc - sysmon_utc(sysmon)) < timedelta(seconds=1)
    assert security.timestamp_utc.date().isoformat() == "2020-10-20"


def test_otrf_newer_file_has_a_5_hour_offset_despite_its_z_suffix(dataset_file):
    path = dataset_file("schtask_create.zip")
    events = list(parse_file(path))
    assert len(events) == 1041
    counts = count_by_id(events)
    assert counts[("security", 4624)] == 1
    assert counts[("security", 4698)] == 1
    assert counts[("taskscheduler", 106)] == 1
    assert sum(count for (source, _), count in counts.items() if source == "sysmon") == 906

    # Every 4688 that Sysmon also saw lines up with Sysmon's UtcTime after calibration.
    sysmon_starts = {
        (event.host, event.process_id): event
        for event in events
        if event.source == "sysmon" and event.event_id == 1
    }
    pairs = 0
    for event in events:
        key = (event.host, event.process_id)
        if event.source == "security" and event.event_id == 4688 and key in sysmon_starts:
            pairs += 1
            assert abs(event.timestamp_utc - sysmon_utc(sysmon_starts[key])) < timedelta(seconds=2)
    assert pairs > 0


def test_otrf_remote_logon_then_scheduled_task_share_a_logon_id(dataset_file):
    events = list(parse_file(dataset_file("schtask_create.zip")))
    logon = next(event for event in events if event.event_id == 4624)
    task = next(event for event in events if event.event_id == 4698)

    assert logon.host == task.host == "WORKSTATION6.theshire.local"
    assert logon.logon_type == 3  # network logon
    assert logon.src_ip == "172.18.39.5"
    assert logon.target_user == "pgustavo"
    assert logon.target_logon_id == task.subject_logon_id == "0xead4335"
    assert timedelta(0) <= task.timestamp_utc - logon.timestamp_utc < timedelta(seconds=5)


def test_otrf_offsets_measured_per_file(dataset_file):
    # The two OTRF files need different corrections: 16 h and 5 h.
    older = list(read_otrf(dataset_file("cmd_userinitmprlogonscript_batch.zip")))
    newer = list(read_otrf(dataset_file("schtask_create.zip")))
    sysmon_older = next(e for e in older if e.event_data.get("UtcTime") not in (None, "-"))
    sysmon_newer = next(e for e in newer if e.event_data.get("UtcTime") not in (None, "-"))

    assert abs(sysmon_older.timestamp_utc - sysmon_utc(sysmon_older)) < timedelta(minutes=2)
    assert abs(sysmon_newer.timestamp_utc - sysmon_utc(sysmon_newer)) < timedelta(minutes=2)
