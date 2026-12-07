"""Command line: python -m soc_engine.correlation FILE [FILE ...] [--json] [--window-hours H]

Parses the files TOGETHER (for example the Security and Sysmon logs of one lab), runs the
detection rules, correlates the alerts and prints each incident with its stages and timeline.
Only give files from one environment: unrelated logs would be joined. The workload summary
("7 alerts -> 2 incidents") goes to stderr, so --json output stays clean.
"""

import argparse
import json
import sys
from datetime import timedelta

from soc_engine.correlation.incidents import DEFAULT_SESSION_WINDOW, DEFAULT_WINDOW, correlate, workload_summary
from soc_engine.parser import parse_file
from soc_engine.rules import run_rules
from soc_engine.rules.base import iso_utc


def print_incident(incident) -> None:
    print(f"{incident.incident_id}  {incident.title}")
    print(f"  {iso_utc(incident.first_seen)} .. {iso_utc(incident.last_seen)}, {len(incident.alerts)} alert(s)")
    print(f"  hosts: {', '.join(incident.hosts) or '-'}; accounts: {', '.join(incident.accounts) or '-'}")
    print(f"  stages: {' -> '.join(stage.tactic for stage in incident.stages)}")
    for match in incident.sequences:
        print(f"  sequence: {match.pattern.name}: {match.pattern.meaning}")
    for alert in incident.alerts:
        print(f"  {incident.ref(alert):<4} {alert.rule_id:<12} {alert.base_severity:<9} {alert.summary}")
    print("  timeline:")
    for entry in incident.timeline:
        cited = ", ".join(entry.rule_ids) or "context"
        print(f"    {iso_utc(entry.time)}  {entry.event:<14} {entry.description}  [{cited}]")
    print()


def main(argv: list[str] | None = None) -> int:
    arg_parser = argparse.ArgumentParser(
        prog="python -m soc_engine.correlation",
        description="Detect and correlate alerts into incidents (files from one environment).",
    )
    arg_parser.add_argument("files", nargs="+", help=".evtx, or OTRF .json/.jsonl/.zip files")
    arg_parser.add_argument("--json", action="store_true", help="print one JSON object per incident")
    arg_parser.add_argument(
        "--window-hours", type=float, default=DEFAULT_WINDOW.total_seconds() / 3600,
        help="largest gap for weak links: same account or source address (default: %(default)s)",
    )
    arg_parser.add_argument(
        "--session-window-hours", type=float, default=DEFAULT_SESSION_WINDOW.total_seconds() / 3600,
        help="largest gap for strong links: same logon session or process (default: %(default)s)",
    )
    args = arg_parser.parse_args(argv)
    # Log text is attacker-controlled: print characters the console cannot display as backslash
    # escapes (an en dash becomes backslash-u-2013) instead of crashing. hasattr: some test
    # captures lack reconfigure.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")

    events = []
    for file_name in args.files:
        try:
            events.extend(parse_file(file_name))
        except (OSError, ValueError) as error:
            print(f"error: {file_name}: {error}", file=sys.stderr)
            return 1
    alerts = run_rules(events)
    incidents = correlate(
        alerts,
        events,
        window=timedelta(hours=args.window_hours),
        session_window=timedelta(hours=args.session_window_hours),
    )
    for incident in incidents:
        if args.json:
            print(json.dumps(incident.to_dict()))
        else:
            print_incident(incident)
    print(workload_summary(len(alerts), incidents), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
