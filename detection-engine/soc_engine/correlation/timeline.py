"""Incident timelines: every evidence event of an incident's alerts once, oldest first, plus
context events (related events that no rule flagged).

The timeline is event-level, the way an analyst writes one: "09:02:10 bob logged on from
203.0.113.50", not "PY-AUTH-003 fired". Each row also says which alerts cite the event.
"""

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime

from soc_engine.parser import NormalisedEvent
from soc_engine.rules import Alert
from soc_engine.rules.base import iso_utc
from soc_engine.rules.helpers import image_name, join_account, process_account, shorten, sort_key

SOURCE_LABELS = {
    "security": "Security",
    "sysmon": "Sysmon",
    "powershell": "PowerShell",
    "system": "System",
    "taskscheduler": "Task Scheduler",
}


@dataclass(frozen=True)
class TimelineEntry:
    """One event in an incident timeline."""

    time: datetime
    host: str | None
    event: str  # where it was logged: "Security 4625", "Sysmon 1", ...
    description: str  # what happened, in one line (attacker-controlled text is NOT escaped here)
    rule_ids: tuple[str, ...]  # the alerts that cite this event as evidence; empty for context
    tactics: tuple[str, ...]  # their attack stages
    raw_ref: str  # where the raw event is: file and record or line number

    @property
    def context(self) -> bool:
        """True for a related event that no rule flagged (same logon session or process)."""
        return not self.rule_ids

    def to_dict(self) -> dict:
        return {
            "time": iso_utc(self.time),
            "host": self.host,
            "event": self.event,
            "description": self.description,
            "rule_ids": list(self.rule_ids),
            "tactics": list(self.tactics),
            "context": self.context,
            "raw_ref": self.raw_ref,
        }


def _value(text: str | None) -> str:
    """Windows writes "-" for "no value"; show it as a readable placeholder."""
    return text if text and text != "-" else "(none)"


def describe_event(event: NormalisedEvent) -> str:
    """One line saying what an event shows, built from its normalised fields."""
    data = event.event_data
    target = join_account(event.target_domain, event.target_user)
    subject = join_account(event.subject_domain, event.subject_user)
    program = image_name(event.process_image) or "a process"
    action = event.action

    if action == "logon_failed":
        return f"Failed logon for {_value(target)} from {_value(event.src_ip)} (logon type {event.logon_type})"
    if action == "logon_success":
        return (
            f"Successful logon for {_value(target)} from {_value(event.src_ip)} "
            f"(logon type {event.logon_type}, logon ID {_value(event.target_logon_id)})"
        )
    if action == "process_created":
        return f"{program} started as {_value(process_account(event))}: {shorten(event.command_line or '')}"
    if action == "network_connection":
        return f"{program} connected to {event.dst_ip}:{event.dst_port}"
    if action == "dns_query":
        return f"{program} looked up {_value(data.get('QueryName'))}"
    if action == "scheduled_task_created":
        return f"Scheduled task {_value(data.get('TaskName'))} created by {_value(subject)}"
    if action == "registry_value_set":
        details = shorten(data.get("Details") or "", 100)
        return f"{program} set {_value(data.get('TargetObject'))} to {details}"
    if action == "file_created":
        return f"{program} created {_value(data.get('TargetFilename'))}"
    if action == "service_installed":
        command = data.get("ImagePath") or data.get("ServiceFileName")
        return f"Service {_value(data.get('ServiceName'))} installed: {shorten(command or '', 100)}"
    if action == "user_created":
        return f"Account {_value(target)} created by {_value(subject)}"
    if action == "group_member_added":
        member = target or event.target_sid  # local groups log the member's SID, not its name
        return f"{_value(member)} added to {_value(event.group_name)} by {_value(subject)}"
    if action == "powershell_script_block":
        return f"PowerShell script block: {shorten(data.get('ScriptBlockText') or '', 120)}"
    # Any other event: its action in words and the account involved; raw_ref leads to the rest.
    words = action.replace("_", " ") if action else "event type not described here"
    account = subject or target
    return f"{words} ({account})" if account else words


def build_timeline(
    alerts: Iterable[Alert], context: Iterable[NormalisedEvent] = ()
) -> tuple[TimelineEntry, ...]:
    """Every evidence event of the alerts once (events shared by alerts are merged), plus
    context events: related events no rule flagged. Context entries have no rule_ids."""
    events: dict[str, NormalisedEvent] = {}
    cited_by: defaultdict[str, list[Alert]] = defaultdict(list)  # a dict with a default value
    for alert in alerts:
        for event in alert.evidence:
            events.setdefault(event.raw_ref, event)  # setdefault keeps the first copy
            cited_by[event.raw_ref].append(alert)
    for event in context:
        events.setdefault(event.raw_ref, event)  # evidence already listed stays evidence

    entries = []
    for event in sorted(events.values(), key=sort_key):
        citing = cited_by[event.raw_ref]
        entries.append(
            TimelineEntry(
                time=event.timestamp_utc,
                host=event.host,
                event=f"{SOURCE_LABELS.get(event.source, event.source)} {event.event_id}",
                description=describe_event(event),
                rule_ids=tuple(dict.fromkeys(alert.rule_id for alert in citing)),
                tactics=tuple(dict.fromkeys(alert.tactic for alert in citing)),
                raw_ref=event.raw_ref,
            )
        )
    return tuple(entries)
