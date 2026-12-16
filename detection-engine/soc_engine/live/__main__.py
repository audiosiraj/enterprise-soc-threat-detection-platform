"""Run the live feed: python -m soc_engine.live (from the detection-engine folder)

From the lab's Wazuh indexer, with a read-only account:
    python -m soc_engine.live --indexer https://10.10.10.10:9200
        --credentials C:\\SOC-Lab\\secrets\\soc-feed-indexer.txt --ca C:\\SOC-Lab\\secrets\\wazuh-root-ca.pem
From a file of Wazuh alerts (a copy of alerts.json, or an export), read like tail -f:
    python -m soc_engine.live --file wazuh-alerts.jsonl

Then start the dashboard with python -m soc_engine.dashboard --live and choose "Live lab feed".
The feed polls every --interval seconds until Ctrl+C (or --polls times).
"""

import argparse
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from soc_engine.dashboard.data import LIVE_STATE_PATH
from soc_engine.live.feed import LiveFeed, status_line, write_state
from soc_engine.live.sources import DEFAULT_INDEX, FileSource, IndexerSource, load_credentials

MIN_INTERVAL = 1.0  # seconds: never poll the indexer harder than this


def parse_since(text: str) -> datetime:
    """'2026-12-16T02:00:00Z' -> an aware UTC datetime; a time without a zone is taken as UTC."""
    moment = datetime.fromisoformat(text.strip().replace("Z", "+00:00"))
    return moment.replace(tzinfo=timezone.utc) if moment.tzinfo is None else moment


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m soc_engine.live",
                                     description="Read Wazuh alerts every few seconds and keep incidents up to date.")
    where = parser.add_mutually_exclusive_group(required=True)  # exactly one of the two sources
    where.add_argument("--indexer", metavar="URL", help="the Wazuh indexer, e.g. https://10.10.10.10:9200")
    where.add_argument("--file", type=Path, help="a file of Wazuh alerts, one JSON object per line")
    parser.add_argument("--credentials", type=Path, help="file with user=... and password=... (for --indexer)")
    parser.add_argument("--ca", type=Path, help="the Wazuh root CA certificate, PEM (for --indexer)")
    parser.add_argument("--index", default=DEFAULT_INDEX, help=f"index pattern (default {DEFAULT_INDEX})")
    parser.add_argument("--since", type=parse_since, help="read alerts from this UTC time (default: one window back)")
    parser.add_argument("--interval", type=float, default=5.0, help="seconds between polls (default 5)")
    parser.add_argument("--window-hours", type=float, default=24.0, help="hours of events to keep (default 24)")
    parser.add_argument("--state", type=Path, default=LIVE_STATE_PATH, help="where to write the state file")
    parser.add_argument("--polls", type=int, default=0, help="stop after this many polls (default: until Ctrl+C)")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.indexer and not (args.credentials and args.ca):
        parser.error("--indexer needs --credentials and --ca")
    if args.interval < MIN_INTERVAL or args.window_hours <= 0:
        parser.error(f"--interval must be at least {MIN_INTERVAL} and --window-hours above 0")
    window = timedelta(hours=args.window_hours)

    if args.indexer:
        try:
            credentials = load_credentials(args.credentials)
        except (OSError, ValueError) as error:
            print(f"error: {error}", file=sys.stderr)  # names the file, never its content
            return 1
        since = args.since or datetime.now(timezone.utc) - window
        source = IndexerSource(args.indexer, credentials, args.ca, args.index, since)
    else:
        source = FileSource(args.file)

    feed = LiveFeed(source, window)
    print(f"Live feed from {source.label}; state file {args.state}. Stop with Ctrl+C.")
    polls = 0
    try:
        while True:
            snapshot = feed.poll()
            write_state(args.state, snapshot)
            print(status_line(snapshot), flush=True)
            polls += 1
            if args.polls and polls >= args.polls:
                return 0
            time.sleep(args.interval)
    except KeyboardInterrupt:  # Ctrl+C: stop cleanly, the last state file stays
        print("Live feed stopped.")
        return 0


if __name__ == "__main__":
    sys.exit(main())
