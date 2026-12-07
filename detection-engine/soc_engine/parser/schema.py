"""Data shapes used by the parser.

RawEvent        - one event as a reader found it: Windows field names, timestamp already UTC.
NormalisedEvent - the same event in the one common schema that every engine module uses.
"""

from dataclasses import asdict, dataclass, field
from datetime import datetime


# @dataclass writes __init__, __repr__ and __eq__ for us from the annotated fields.
# frozen=True: fields cannot be reassigned after creation, so evidence is not changed by accident.
@dataclass(frozen=True)
class RawEvent:
    """One event as read from a file, before normalisation."""

    timestamp_utc: datetime  # always timezone-aware UTC (the readers guarantee this)
    channel: str | None  # e.g. "Security", "Microsoft-Windows-Sysmon/Operational"
    provider: str | None  # e.g. "Microsoft-Windows-Security-Auditing"
    event_id: int
    record_id: int | None  # EventRecordID, when the source keeps it
    host: str | None  # the computer that logged the event
    event_data: dict[str, str]  # the event's own fields, original names and values
    raw_ref: str  # where it came from, e.g. "file.evtx#EventRecordID=42"


@dataclass(frozen=True)
class NormalisedEvent:
    """One event in the engine's common schema. Missing or empty values are None."""

    # When, where, what
    timestamp_utc: datetime  # when Windows recorded the event, in UTC
    host: str | None
    source: str  # "security", "sysmon", "powershell", "system", "taskscheduler" or "other"
    channel: str | None
    provider: str | None
    event_id: int
    record_id: int | None
    action: str | None  # short label such as "logon_failed"; None if not mapped yet

    # Who did it (Windows calls this the "Subject")
    subject_user: str | None = None
    subject_domain: str | None = None
    subject_sid: str | None = None
    subject_logon_id: str | None = None

    # Who it was done to (the "Target"). In group-membership events: the member added/removed.
    target_user: str | None = None
    target_domain: str | None = None
    target_sid: str | None = None
    target_logon_id: str | None = None

    # The group itself, in group-membership events (4728/4732/4756 and their removals)
    group_name: str | None = None
    group_sid: str | None = None

    logon_type: int | None = None

    # Network
    src_ip: str | None = None
    src_port: int | None = None
    src_host: str | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    dst_host: str | None = None
    protocol: str | None = None

    # Process
    process_id: int | None = None
    process_guid: str | None = None
    process_image: str | None = None
    command_line: str | None = None
    parent_process_id: int | None = None
    parent_process_guid: str | None = None
    parent_image: str | None = None
    parent_command_line: str | None = None
    # default_factory=dict gives each event its own new dict (a plain {} would be shared).
    hashes: dict[str, str] = field(default_factory=dict)

    # Every original field, untouched, so nothing is lost for the investigation
    event_data: dict[str, str] = field(default_factory=dict)
    raw_ref: str = ""

    def to_dict(self) -> dict:
        """A JSON-ready copy; the timestamp becomes an ISO 8601 string ending in "Z"."""
        data = asdict(self)
        data["timestamp_utc"] = self.timestamp_utc.isoformat().replace("+00:00", "Z")
        return data
