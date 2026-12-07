"""Readers turn a log file into RawEvent objects. Each reader handles one file format.

- read_evtx: Windows .evtx files (e.g. EVTX-ATTACK-SAMPLES), using the python-evtx library
- read_otrf: OTRF Security-Datasets JSON-lines files, plain or zipped
"""

import json
import xml.etree.ElementTree as ET
import zipfile
from collections import Counter
from collections.abc import Iterable, Iterator
from datetime import timedelta, timezone
from pathlib import Path

import Evtx.Evtx as evtx

from soc_engine.parser.schema import RawEvent
from soc_engine.parser.values import parse_utc, parse_wall_clock, to_int

EVENT_NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"

# Keys in OTRF records that describe the record itself, not the event's own data.
OTRF_ENVELOPE_KEYS = {
    "@timestamp",
    "Channel",
    "EventID",
    "Hostname",
    "Keywords",
    "Level",
    "Message",  # the rendered text: a long duplicate of the fields
    "ProviderGuid",
    "SourceName",
    "Task",
    "TimeCreated",
}


def read_events(path: str | Path) -> Iterator[RawEvent]:
    """Choose the reader from the file extension."""
    path = Path(path)
    suffix = path.suffix.lower()
    if suffix == ".evtx":
        return read_evtx(path)
    if suffix in (".json", ".jsonl", ".zip"):
        return read_otrf(path)
    raise ValueError(f"unsupported file type: {path.name} (expected .evtx, .json, .jsonl or .zip)")


# ---------------------------------------------------------------- EVTX


def read_evtx(path: str | Path) -> Iterator[RawEvent]:
    """Yield every event in a .evtx file."""
    path = Path(path)
    # "with" closes the file even if an error happens part-way through.
    with evtx.Evtx(str(path)) as log:
        for record in log.records():
            # "yield" makes this a generator: events come out one at a time,
            # so a large file never has to fit in memory.
            yield parse_event_xml(record.xml(), path.name)


def parse_event_xml(xml_text: str, file_name: str) -> RawEvent:
    """Turn one event's XML, as Windows or python-evtx renders it, into a RawEvent."""
    # The XML is produced by python-evtx or a Windows export, which escape every field value.
    root = ET.fromstring(xml_text)
    system = root.find("e:System", EVENT_NS)
    if system is None:
        raise ValueError(f"{file_name}: event has no <System> block")

    time_created = system.find("e:TimeCreated", EVENT_NS)
    if time_created is None or not time_created.get("SystemTime"):
        raise ValueError(f"{file_name}: event has no TimeCreated/SystemTime")
    provider = system.find("e:Provider", EVENT_NS)
    record_id = to_int(system.findtext("e:EventRecordID", namespaces=EVENT_NS))

    return RawEvent(
        timestamp_utc=parse_utc(time_created.get("SystemTime")),
        channel=system.findtext("e:Channel", namespaces=EVENT_NS),
        provider=provider.get("Name") if provider is not None else None,
        event_id=int(system.findtext("e:EventID", namespaces=EVENT_NS)),
        record_id=record_id,
        host=system.findtext("e:Computer", namespaces=EVENT_NS),
        event_data=_event_fields(root),
        raw_ref=f"{file_name}#EventRecordID={record_id}",
    )


def _event_fields(root: ET.Element) -> dict[str, str]:
    """Collect the <EventData> fields, or the fields inside <UserData>."""
    fields = {}
    event_data = root.find("e:EventData", EVENT_NS)
    if event_data is not None:
        for position, item in enumerate(event_data.findall("e:Data", EVENT_NS)):
            # A few providers write <Data> without a Name; keep those by position.
            name = item.get("Name") or f"Data{position}"
            fields[name] = item.text or ""
    user_data = root.find("e:UserData", EVENT_NS)
    if user_data is not None:
        # e.g. 1102 "audit log cleared": <UserData><LogFileCleared><SubjectUserName>...
        for container in user_data:
            for item in container:
                fields[_local_name(item.tag)] = item.text or ""
    return fields


def _local_name(tag: str) -> str:
    """Drop the XML namespace: "{namespace}Name" -> "Name"."""
    return tag.rsplit("}", 1)[-1]


# ---------------------------------------------------------------- OTRF


def read_otrf(path: str | Path, clock_offset: timedelta | None = None) -> Iterator[RawEvent]:
    """Yield every event in an OTRF Security-Datasets file (.json/.jsonl lines, or a .zip).

    OTRF's TimeCreated cannot be trusted as UTC: in the files we tested it is local time, even
    when it ends in "Z". Each file's offset is therefore measured against Sysmon's own UtcTime
    field (see estimate_clock_offset), unless clock_offset is given.
    """
    path = Path(path)
    # Dataset files are small, so loading one into a list is fine; we need two passes anyway.
    records = list(_json_records(path))
    if clock_offset is None:
        clock_offset = estimate_clock_offset(record for _ref, record in records)
    for ref, record in records:
        yield _otrf_to_raw(record, ref, clock_offset)


def estimate_clock_offset(records: Iterable[dict]) -> timedelta:
    """Measure how far a file's TimeCreated values are from true UTC.

    Sysmon events carry a UtcTime field, written by Sysmon in UTC. Its gap to TimeCreated is the
    file's clock offset. Each gap is rounded to the nearest 15 minutes (time zones are whole
    quarter-hours), which also absorbs Sysmon's small logging delays. Every Sysmon event in the
    file must agree, otherwise we refuse to guess.
    """
    offsets = Counter()
    for record in records:
        created = record.get("TimeCreated")
        utc_time = record.get("UtcTime")
        if record.get("Channel") != SYSMON_CHANNEL or not created or utc_time in (None, "", "-"):
            continue
        gap = parse_wall_clock(utc_time) - parse_wall_clock(created)
        quarter_hours = round(gap.total_seconds() / 900)
        offsets[quarter_hours * 900] += 1

    if not offsets:
        raise ValueError(
            "cannot measure the clock offset: no Sysmon events with UtcTime; pass clock_offset"
        )
    if len(offsets) > 1:
        raise ValueError(f"inconsistent clock offsets (seconds -> event count): {dict(offsets)}")
    seconds = next(iter(offsets))
    return timedelta(seconds=seconds)


def _json_records(path: Path) -> Iterator[tuple[str, dict]]:
    """Yield (reference, record) for each non-blank JSON line in a .json/.jsonl file or a .zip."""
    if path.suffix.lower() == ".zip":
        # Members are read in memory and never extracted to disk.
        with zipfile.ZipFile(path) as archive:
            for member in archive.namelist():
                if member.lower().endswith((".json", ".jsonl")):
                    with archive.open(member) as handle:
                        yield from _json_lines(handle, f"{path.name}:{member}")
    else:
        with path.open("rb") as handle:
            yield from _json_lines(handle, path.name)


def _json_lines(handle, ref_prefix: str) -> Iterator[tuple[str, dict]]:
    for line_number, raw_line in enumerate(handle, start=1):
        line = raw_line.decode("utf-8", errors="replace").strip()
        if not line:  # OTRF files can contain blank lines
            continue
        yield f"{ref_prefix}#line={line_number}", json.loads(line)


def _otrf_to_raw(record: dict, ref: str, clock_offset: timedelta) -> RawEvent:
    event_data = {}
    for key, value in record.items():
        if key not in OTRF_ENVELOPE_KEYS:
            event_data[key] = "" if value is None else str(value)

    local_time = parse_wall_clock(record["TimeCreated"])
    record_id = record.get("EventRecordID")
    return RawEvent(
        timestamp_utc=(local_time + clock_offset).replace(tzinfo=timezone.utc),
        channel=record.get("Channel"),
        provider=record.get("SourceName"),
        event_id=int(record["EventID"]),
        record_id=to_int(str(record_id)) if record_id is not None else None,
        host=record.get("Hostname"),
        event_data=event_data,
        raw_ref=ref,
    )
