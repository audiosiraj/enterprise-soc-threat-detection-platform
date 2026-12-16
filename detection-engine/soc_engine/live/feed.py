"""The live feed: Wazuh alerts in, up-to-date incidents out, every few seconds.

Each poll:
1. fetches the Wazuh alerts the source has not returned before;
2. takes the Windows event out of each one (soc_engine.live.wazuh) and normalises it;
3. keeps the events of the last `window` (24 h by default), counted back from the newest event,
   so replaying an old file works the same as watching the lab now;
4. when anything changed, runs every engine phase again over those events, exactly as the
   dashboard does for a file (rules, correlation, severity, false-positive review, reports);
5. returns a snapshot, which write_state() saves for the dashboard to read.

Limitation: the feed sees only the events Wazuh raised an alert for (rule level 3 or more by
default); events below that never reach the alerts index, so rules that need them stay silent.
Wazuh's own detections are shown next to the engine's, not mixed into its correlation.
"""

import json
import os
import time
from collections import deque
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

from soc_engine.dashboard.data import EMPTY_RESULTS, Results, analyse_events
from soc_engine.live.sources import SourceError
from soc_engine.live.wazuh import alert_row, alert_to_raw
from soc_engine.parser import NormalisedEvent, normalise
from soc_engine.rules.base import iso_utc

WINDOW = timedelta(hours=24)
MAX_EVENTS = 50_000  # a hard cap on memory and on the time one analysis takes
WAZUH_ROWS = 200  # Wazuh alerts kept for the dashboard's table
STATE_SCHEMA = 1  # bump when the state file's layout changes


class LiveFeed:
    def __init__(self, source, window: timedelta = WINDOW, max_events: int = MAX_EVENTS,
                 wazuh_rows: int = WAZUH_ROWS, analyse=analyse_events):
        self.source = source  # anything with .label and .fetch(): see soc_engine.live.sources
        self.window = window
        self.max_events = max_events
        self.events: dict[str, NormalisedEvent] = {}  # raw_ref -> event: one entry per Windows event
        # A deque with maxlen drops its oldest item when a new one is added to a full deque.
        self.wazuh: deque[dict] = deque(maxlen=wazuh_rows)
        self.results: Results = EMPTY_RESULTS
        self.analysed = False
        self.polls = 0
        self.alerts_read = 0
        self.skipped = 0  # alerts with no (readable) Windows event inside
        self.error: str | None = None
        self.last_success: datetime | None = None
        self._analyse = analyse

    def poll(self, now: datetime | None = None) -> dict:
        """Fetch, update and analyse once. A failed fetch keeps the last good results."""
        now = now or datetime.now(timezone.utc)
        self.polls += 1
        try:
            alerts = self.source.fetch()
        except SourceError as error:
            self.error = str(error)
            return self.snapshot(now)
        self.error = None
        self.last_success = now
        if self.add(alerts) or not self.analysed:
            self.results = self._analyse(self.ordered_events(), [self.source.label], generated_at=now)
            self.analysed = True
        return self.snapshot(now)

    def add(self, alerts: list[dict]) -> bool:
        """Take in new alerts; True when the events in the window changed."""
        changed = False
        for alert in alerts:
            self.alerts_read += 1
            self.wazuh.append(alert_row(alert))
            raw = alert_to_raw(alert)
            if raw is None:
                self.skipped += 1
                continue
            if raw.raw_ref in self.events:  # the same Windows event again
                continue
            try:
                self.events[raw.raw_ref] = normalise(raw)
            except (ValueError, TypeError):  # a value the parser cannot read: skip, never crash
                self.skipped += 1
                continue
            changed = True
        return self.evict() or changed

    def evict(self) -> bool:
        """Drop events older than the window (or past the cap); True when any were dropped."""
        if not self.events:
            return False
        newest = max(event.timestamp_utc for event in self.events.values())
        kept = [item for item in self.events.items() if item[1].timestamp_utc >= newest - self.window]
        if len(kept) > self.max_events:
            kept = sorted(kept, key=lambda item: item[1].timestamp_utc)[-self.max_events:]
        if len(kept) == len(self.events):
            return False
        self.events = dict(kept)
        return True

    def ordered_events(self) -> list[NormalisedEvent]:
        return sorted(self.events.values(), key=lambda event: (event.timestamp_utc, event.raw_ref))

    def snapshot(self, now: datetime) -> dict:
        """Everything the dashboard shows, as plain JSON-ready data."""
        return {
            "schema": STATE_SCHEMA,
            "source": self.source.label,
            "written_at": iso_utc(now),
            "last_success": iso_utc(self.last_success) if self.last_success else None,
            "error": self.error,
            "polls": self.polls,
            "alerts_read": self.alerts_read,
            "alerts_without_windows_event": self.skipped,
            "events_in_window": len(self.events),
            "window_hours": round(self.window.total_seconds() / 3600, 2),
            "results": asdict(self.results),  # asdict turns the dataclass into a plain dict
            "wazuh_alerts": list(reversed(self.wazuh)),  # newest first
        }


def write_state(path: Path, snapshot: dict, attempts: int = 10) -> None:
    """Save the snapshot so that a reader never sees a half-written file.

    The JSON goes to a temporary file first; os.replace then swaps it in as one step. On Windows
    the swap fails while the dashboard happens to be reading the old file, so it is retried.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(snapshot, indent=1), encoding="utf-8")
    for attempt in range(attempts):
        try:
            os.replace(temporary, path)
            return
        except PermissionError:
            if attempt == attempts - 1:
                raise
            time.sleep(0.1)


def status_line(snapshot: dict) -> str:
    """One line per poll for the terminal: counts only, no log values."""
    reports = snapshot["results"]["reports"]
    urgent = sum(report["priority"] in ("P1", "P2") for report in reports)
    line = (f"{snapshot['written_at']}  Wazuh alerts read {snapshot['alerts_read']}  "
            f"events in window {snapshot['events_in_window']}  incidents {len(reports)} (P1/P2: {urgent})")
    return f"{line}  ERROR: {snapshot['error']}" if snapshot["error"] else line
