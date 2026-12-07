"""Command line: python -m soc_engine.reports FILE... [options]

Runs the whole engine over the files (one environment) and writes one Markdown report per
incident to investigation-reports/generated/ (git-ignored), or prints it with --stdout or --json.

    --incident ID --verdict V --decision D --analyst NAME --notes TEXT
        record the analyst conclusion for one incident (all five together)
    --baseline PATH         a baseline from python -m soc_engine.falsepositives baseline
    --include-suppressed    also report incidents the allowlist suppressed
    --generated-at TIME     a fixed generation time (UTC, ISO 8601), for reproducible examples
"""

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path

from soc_engine.falsepositives import load_allowlist, load_baseline
from soc_engine.parser import parse_file
from soc_engine.reports.content import DECISIONS, VERDICTS, Conclusion, build_report, investigate
from soc_engine.reports.render import DEFAULT_OUTPUT_DIR, render_markdown, write_report
from soc_engine.severity import DEFAULT_ENVIRONMENT_PATH, Environment, load_environment
from soc_engine.threatintel import load_feeds

CONCLUSION_OPTIONS = ("verdict", "decision", "analyst", "notes")


def main(argv: list[str] | None = None) -> int:
    arg_parser = argparse.ArgumentParser(prog="python -m soc_engine.reports",
                                         description="Write an incident report (spec Module 6) per incident.")
    arg_parser.add_argument("files", nargs="+", help=".evtx, or OTRF .json/.jsonl/.zip files (one environment)")
    arg_parser.add_argument("--out", type=Path, default=DEFAULT_OUTPUT_DIR, help="folder for the .md reports")
    output = arg_parser.add_mutually_exclusive_group()  # at most one of these two options
    output.add_argument("--stdout", action="store_true", help="print the Markdown instead of writing files")
    output.add_argument("--json", action="store_true", help="print one JSON report per line")
    arg_parser.add_argument("--baseline", type=Path, help="a baseline file for the false-positive review")
    arg_parser.add_argument("--include-suppressed", action="store_true", help="also report suppressed incidents")
    arg_parser.add_argument("--generated-at", help="fixed generation time, e.g. 2026-01-12T13:00:00Z")
    arg_parser.add_argument("--incident", help="the incident ID the conclusion is for")
    arg_parser.add_argument("--verdict", choices=VERDICTS)
    arg_parser.add_argument("--decision", choices=DECISIONS)
    arg_parser.add_argument("--analyst", help="your name")
    arg_parser.add_argument("--notes", help="the evidence your decision rests on")
    args = arg_parser.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):  # log text may hold characters a console cannot show
        sys.stdout.reconfigure(errors="backslashreplace")

    try:
        conclusion = read_conclusion(args)
        generated_at = datetime.fromisoformat(args.generated_at.replace("Z", "+00:00")) if args.generated_at else None
        if generated_at is not None and generated_at.utcoffset() is None:
            raise ValueError("--generated-at needs a time zone, e.g. 2026-01-12T13:00:00Z")
        environment = load_environment(DEFAULT_ENVIRONMENT_PATH) if DEFAULT_ENVIRONMENT_PATH.is_file() else Environment()
        baseline = load_baseline(args.baseline) if args.baseline else None
        events = [event for file_name in args.files for event in parse_file(file_name)]
        investigations = investigate(events, environment, load_allowlist(), baseline, load_feeds())
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1

    if args.incident and not any(item.incident.incident_id == args.incident for item in investigations):
        print(f"error: no incident {args.incident} in these files", file=sys.stderr)
        return 1
    sources = [Path(name).name for name in args.files]  # names only: a path can show a user name
    skipped = 0
    for investigation in investigations:
        incident_id = investigation.incident.incident_id
        if args.incident and incident_id != args.incident:
            continue
        if investigation.review.outcome == "suppressed" and not args.include_suppressed and not args.incident:
            skipped += 1
            continue
        report = build_report(investigation, environment, sources,
                              conclusion if incident_id == args.incident else None, generated_at)
        if args.json:
            print(json.dumps(report))
        elif args.stdout:
            print(render_markdown(report))
        else:
            path = write_report(report, args.out)
            print(f"{report['priority']}  {incident_id}  {report['status']}: {path}")
    if skipped:
        print(f"skipped {skipped} suppressed incident(s); add --include-suppressed to report them", file=sys.stderr)
    return 0


def read_conclusion(args: argparse.Namespace) -> Conclusion | None:
    given = [name for name in CONCLUSION_OPTIONS if getattr(args, name)]
    if not given:
        return None
    if len(given) < len(CONCLUSION_OPTIONS) or not args.incident:
        raise ValueError("a conclusion needs --incident, --verdict, --decision, --analyst and --notes together")
    return Conclusion(args.verdict, args.decision, args.analyst, args.notes)


if __name__ == "__main__":
    sys.exit(main())
