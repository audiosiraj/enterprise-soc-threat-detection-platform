"""Command line: python -m soc_engine.severity FILE [FILE ...] [--environment PATH] [--json]

The triage queue: parses the files together (one environment), detects, correlates, scores each
incident and prints them most urgent first, with every factor behind both scores.
"""

import argparse
import json
import sys
from pathlib import Path

from soc_engine.correlation import correlate
from soc_engine.parser import parse_file
from soc_engine.rules import run_rules
from soc_engine.rules.base import iso_utc
from soc_engine.severity.environment import DEFAULT_ENVIRONMENT_PATH, Environment, load_environment
from soc_engine.severity.scoring import assess_incident


def triage_queue(incidents, environment: Environment) -> list[tuple]:
    """(incident, assessment) pairs, most urgent first: priority, then severity, then confidence."""
    scored = [(incident, assess_incident(incident, environment)) for incident in incidents]
    scored.sort(
        key=lambda pair: (pair[1].priority, -pair[1].severity.points, -pair[1].confidence.points, pair[0].first_seen)
    )
    return scored


def main(argv: list[str] | None = None) -> int:
    arg_parser = argparse.ArgumentParser(
        prog="python -m soc_engine.severity",
        description="Score correlated incidents and print them most urgent first.",
    )
    arg_parser.add_argument("files", nargs="+", help=".evtx, or OTRF .json/.jsonl/.zip files (one environment)")
    arg_parser.add_argument(
        "--environment", type=Path, default=None,
        help=f"asset inventory and privileged accounts (default: {DEFAULT_ENVIRONMENT_PATH.name} if present)",
    )
    arg_parser.add_argument("--json", action="store_true", help="print one JSON object per incident")
    args = arg_parser.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):  # log text may hold characters a console cannot show
        sys.stdout.reconfigure(errors="backslashreplace")

    try:
        if args.environment is not None:
            environment = load_environment(args.environment)
        elif DEFAULT_ENVIRONMENT_PATH.is_file():
            environment = load_environment(DEFAULT_ENVIRONMENT_PATH)
        else:
            environment = Environment()
        events = [event for file_name in args.files for event in parse_file(file_name)]
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1

    alerts = run_rules(events)
    for incident, assessment in triage_queue(correlate(alerts, events), environment):
        if args.json:
            print(json.dumps({"incident_id": incident.incident_id, "title": incident.title,
                              "first_seen": iso_utc(incident.first_seen), **assessment.to_dict()}))
            continue
        severity, confidence = assessment.severity, assessment.confidence
        print(f"{assessment.priority}  severity {severity.band} ({severity.points}), "
              f"confidence {confidence.band} ({confidence.points})  {incident.incident_id}  {incident.title}")
        print("    severity:")
        print("\n".join(f"      {line}" for line in severity.explain()))
        print("    confidence:")
        print("\n".join(f"      {line}" for line in confidence.explain()))
        print(f"    -> {assessment.priority_meaning}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
