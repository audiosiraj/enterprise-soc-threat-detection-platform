"""Wazuh alerts -> the parser's RawEvent, so the Python rules run on the Windows event inside.

A Wazuh alert for a Windows event carries the whole event under data.win:
    data.win.system     the event's <System> block: providerName, eventID, systemTime, computer, ...
    data.win.eventdata  the event's own fields

Two Wazuh habits are undone here. Both were seen in the lab's own alerts (Wazuh 4.14, 2026-12):
- Field names start with a lower-case letter: targetUserName for TargetUserName.
- Values are escaped a second time, as inside a JSON string: C:\\\\Windows for C:\\Windows, and
  \\" for a quote.
"""

import json
from datetime import datetime

from soc_engine.parser.schema import RawEvent
from soc_engine.parser.values import parse_utc, to_int

# Short names for the channels the engine reads, for the dashboard's Wazuh table.
CHANNEL_NAMES = {
    "Security": "Security",
    "System": "System",
    "Microsoft-Windows-Sysmon/Operational": "Sysmon",
    "Microsoft-Windows-PowerShell/Operational": "PowerShell",
    "Microsoft-Windows-TaskScheduler/Operational": "TaskScheduler",
}


def original_name(name: str) -> str:
    """'targetUserName' -> 'TargetUserName': Wazuh lower-cases only the first letter."""
    return name[:1].upper() + name[1:]


def unescape(value: str) -> str:
    """Undo Wazuh's second escaping: two backslashes become one, backslash-quote a quote.

    A value Wazuh did not escape (no backslash, or one that is not a valid escape) is kept as it is.
    """
    if "\\" not in value:  # an escaped value always holds a backslash: nothing to undo
        return value
    try:
        # A JSON string uses the same escapes, so reading the value as one reverses them.
        # strict=False also accepts raw control characters such as a tab.
        return json.loads(f'"{value}"', strict=False)
    except ValueError:  # e.g. a lone backslash: this value was not escaped, keep it as it is
        return value


def alert_time(alert: dict) -> datetime | None:
    """When the Wazuh manager raised the alert ('2026-12-16T02:39:56.344+0000'), or None."""
    text = alert.get("timestamp")
    if not isinstance(text, str):
        return None
    for layout in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            return datetime.strptime(text, layout)  # %z reads '+0000', so the result is timezone-aware
        except ValueError:
            continue
    return None


def alert_to_raw(alert: dict) -> RawEvent | None:
    """The Windows event inside a Wazuh alert, or None when the alert holds none (or a broken one)."""
    data = alert.get("data")
    win = data.get("win") if isinstance(data, dict) else None
    if not isinstance(win, dict) or not isinstance(win.get("system"), dict):
        return None  # e.g. a Wazuh agent or manager alert: no Windows event inside
    system = win["system"]
    event_id = to_int(str(system.get("eventID", "")))
    time_text = system.get("systemTime")
    if event_id is None or not isinstance(time_text, str):
        return None
    try:
        timestamp = parse_utc(time_text)  # the endpoint's own clock, as in an .evtx file
    except ValueError:
        return None

    fields = win.get("eventdata") if isinstance(win.get("eventdata"), dict) else {}
    event_data = {original_name(name): unescape(str(value)) for name, value in fields.items() if value is not None}
    record_id = to_int(str(system.get("eventRecordID", "")))
    channel = system.get("channel")
    agent = (alert.get("agent") or {}).get("name") or system.get("computer") or "unknown"
    if record_id is not None:  # stable: the same event always gets the same reference
        raw_ref = f"wazuh:{agent}/{channel}#EventRecordID={record_id}"
    else:
        raw_ref = f"wazuh:alert={alert.get('id')}"
    return RawEvent(
        timestamp_utc=timestamp,
        channel=channel,
        provider=system.get("providerName"),
        event_id=event_id,
        record_id=record_id,
        host=system.get("computer"),
        event_data=event_data,
        raw_ref=raw_ref,
    )


def alert_row(alert: dict) -> dict:
    """One row of the dashboard's Wazuh alert table (plain str and int values)."""
    rule = alert.get("rule") if isinstance(alert.get("rule"), dict) else {}
    mitre = rule.get("mitre") if isinstance(rule.get("mitre"), dict) else {}
    data = alert.get("data") if isinstance(alert.get("data"), dict) else {}
    win = data.get("win") if isinstance(data.get("win"), dict) else {}
    system = win.get("system") if isinstance(win.get("system"), dict) else {}
    moment = alert_time(alert)
    channel = system.get("channel") or ""
    event = f"{CHANNEL_NAMES.get(channel, channel)} {system.get('eventID', '')}".strip()
    return {
        "time (UTC)": f"{moment:%Y-%m-%d %H:%M:%S}" if moment else "",
        "agent": str((alert.get("agent") or {}).get("name", "")),
        "rule": str(rule.get("id", "")),
        "level": to_int(str(rule.get("level", ""))) or 0,
        "description": unescape(str(rule.get("description", ""))),
        "event": event,
        "ATT&CK": ", ".join(str(item) for item in mitre.get("id") or []),
    }
