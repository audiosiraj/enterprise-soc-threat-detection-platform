import json
import zipfile
from datetime import datetime, timedelta, timezone

import pytest

from soc_engine.parser.readers import (
    estimate_clock_offset,
    parse_event_xml,
    read_events,
    read_otrf,
)

# ---------------------------------------------------------------- EVTX XML


def test_parse_event_xml_reads_system_and_event_data(fixtures_dir):
    text = (fixtures_dir / "security_4625_failed_logon.xml").read_text(encoding="utf-8")
    raw = parse_event_xml(text, "sample.evtx")

    assert raw.event_id == 4625
    assert raw.channel == "Security"
    assert raw.provider == "Microsoft-Windows-Security-Auditing"
    assert raw.host == "WS01.lab.local"
    assert raw.record_id == 5001
    assert raw.timestamp_utc == datetime(2026, 12, 1, 9, 15, 2, 123456, tzinfo=timezone.utc)
    assert raw.event_data["SubStatus"] == "0xc000006a"
    assert raw.event_data["LogonProcessName"] == "NtLmSsp "  # raw values are kept untouched
    assert raw.raw_ref == "sample.evtx#EventRecordID=5001"


def test_parse_event_xml_reads_user_data_events(fixtures_dir):
    text = (fixtures_dir / "security_1102_log_cleared.xml").read_text(encoding="utf-8")
    raw = parse_event_xml(text, "sample.evtx")

    assert raw.event_id == 1102
    assert raw.event_data["SubjectUserName"] == "alice"
    assert raw.event_data["SubjectLogonId"] == "0x4a1b2c"


def test_parse_event_xml_keeps_unnamed_data_by_position(fixtures_dir):
    text = (fixtures_dir / "application_unnamed_data.xml").read_text(encoding="utf-8")
    raw = parse_event_xml(text, "sample.evtx")

    assert raw.event_data == {"Data0": "first value", "Data1": "second value"}


def test_parse_event_xml_rejects_xml_without_system_block():
    text = '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"></Event>'
    with pytest.raises(ValueError, match="no <System> block"):
        parse_event_xml(text, "broken.evtx")


def test_read_events_rejects_unknown_file_types(tmp_path):
    with pytest.raises(ValueError, match="unsupported file type"):
        read_events(tmp_path / "notes.txt")


# ---------------------------------------------------------------- OTRF JSON


def test_otrf_clock_offset_is_measured_from_sysmon_utctime(fixtures_dir):
    # The fixture's TimeCreated ends in "Z" but is really 5 hours behind UTC,
    # like the real OTRF schtask_create file.
    events = list(read_otrf(fixtures_dir / "otrf_sample.json"))
    by_id = {event.event_id: event for event in events}

    assert len(events) == 5  # the blank line is skipped
    assert by_id[4624].timestamp_utc == datetime(2026, 12, 1, 8, 59, 58, 500000, tzinfo=timezone.utc)
    assert by_id[1].timestamp_utc == datetime(2026, 12, 1, 9, 0, 1, tzinfo=timezone.utc)
    # After calibration, Sysmon's own UtcTime and the corrected TimeCreated agree.
    sysmon_utc = datetime.fromisoformat(by_id[1].event_data["UtcTime"]).replace(tzinfo=timezone.utc)
    assert abs(by_id[1].timestamp_utc - sysmon_utc) < timedelta(seconds=1)


def test_otrf_record_fields_and_envelope(fixtures_dir):
    events = list(read_otrf(fixtures_dir / "otrf_sample.json"))
    logon = next(event for event in events if event.event_id == 4624)

    assert logon.channel == "Security"
    assert logon.provider == "Microsoft-Windows-Security-Auditing"
    assert logon.host == "WS02.lab.local"
    assert logon.record_id is None  # OTRF exports do not keep EventRecordID
    assert logon.event_data["TargetLogonId"] == "0x5c6d7e"
    for envelope_key in ("Message", "TimeCreated", "@timestamp", "Hostname", "EventID"):
        assert envelope_key not in logon.event_data
    assert logon.raw_ref == "otrf_sample.json#line=3"


def test_otrf_naive_timecreated_is_calibrated_too(fixtures_dir, tmp_path):
    # Older OTRF files write TimeCreated without any zone ("2020-10-19 10:46:42.027").
    lines = []
    for line in (fixtures_dir / "otrf_sample.json").read_text(encoding="utf-8").splitlines():
        if line.strip():
            record = json.loads(line)
            record["TimeCreated"] = record["TimeCreated"].replace("T", " ").replace("Z", "")
            lines.append(json.dumps(record))
    naive_file = tmp_path / "naive.json"
    naive_file.write_text("\n".join(lines), encoding="utf-8")

    original = [event.timestamp_utc for event in read_otrf(fixtures_dir / "otrf_sample.json")]
    naive = [event.timestamp_utc for event in read_otrf(naive_file)]
    assert naive == original


def test_otrf_inconsistent_offsets_are_refused():
    records = [
        {"Channel": "Microsoft-Windows-Sysmon/Operational", "TimeCreated": "2026-12-01 04:00:00",
         "UtcTime": "2026-12-01 09:00:00"},  # +5 h
        {"Channel": "Microsoft-Windows-Sysmon/Operational", "TimeCreated": "2026-12-01 04:00:00",
         "UtcTime": "2026-12-01 08:00:00"},  # +4 h
    ]
    with pytest.raises(ValueError, match="inconsistent clock offsets"):
        estimate_clock_offset(records)


def test_otrf_without_sysmon_needs_an_explicit_offset(tmp_path):
    record = {"Channel": "Security", "EventID": 4625, "TimeCreated": "2026-12-01 09:00:00",
              "Hostname": "WS02", "TargetUserName": "bob"}
    path = tmp_path / "security_only.json"
    path.write_text(json.dumps(record), encoding="utf-8")

    with pytest.raises(ValueError, match="cannot measure the clock offset"):
        list(read_otrf(path))

    events = list(read_otrf(path, clock_offset=timedelta(0)))
    assert events[0].timestamp_utc == datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)


def test_otrf_zip_files_are_read_without_extracting(fixtures_dir, tmp_path):
    zip_path = tmp_path / "sample.zip"
    # "w" mode creates a new zip; writestr adds a file from a string.
    with zipfile.ZipFile(zip_path, "w") as archive:
        sample = (fixtures_dir / "otrf_sample.json").read_text(encoding="utf-8")
        archive.writestr("sample_2026.json", sample)

    events = list(read_events(zip_path))
    assert len(events) == 5
    assert events[0].raw_ref == "sample.zip:sample_2026.json#line=1"
