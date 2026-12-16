"""Item 5: the live feed. Reads Wazuh alerts every few seconds and keeps incidents up to date.

Typical use (see __main__.py for the command line):
    from soc_engine.live import FileSource, LiveFeed
    feed = LiveFeed(FileSource("wazuh-alerts.jsonl"))
    snapshot = feed.poll()
    print(len(snapshot["results"]["reports"]), "incidents")

The dashboard never connects to anything: it reads the state file the feed writes.
"""

from soc_engine.live.feed import LiveFeed, status_line, write_state
from soc_engine.live.sources import Credentials, FileSource, IndexerSource, SourceError, load_credentials
from soc_engine.live.wazuh import alert_row, alert_time, alert_to_raw, original_name, unescape

__all__ = [
    "Credentials",
    "FileSource",
    "IndexerSource",
    "LiveFeed",
    "SourceError",
    "alert_row",
    "alert_time",
    "alert_to_raw",
    "load_credentials",
    "original_name",
    "status_line",
    "unescape",
    "write_state",
]
