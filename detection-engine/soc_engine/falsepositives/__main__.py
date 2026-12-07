"""Command line:
    python -m soc_engine.falsepositives analyse FILE... [--allowlist PATH] [--baseline PATH] [--json]
    python -m soc_engine.falsepositives baseline FILE... [--out PATH]
    python -m soc_engine.falsepositives tuning

analyse   detects and correlates, then reviews each incident: suppressed, down-scored or kept,
          with the reasons and the effect on Phase 5's confidence and priority
baseline  records the behaviour in log files from a trusted period, and lists the rules that
          fired on that data (a threshold review)
tuning    lists the tuning records
"""

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from soc_engine.falsepositives.allowlist import DEFAULT_ALLOWLIST_PATH, load_allowlist
from soc_engine.falsepositives.analyser import IncidentReview, analyse, workload
from soc_engine.falsepositives.baseline import DEFAULT_BASELINE_PATH, build_baseline, load_baseline, save_baseline
from soc_engine.falsepositives.tuning import load_tuning_records
from soc_engine.parser import parse_file
from soc_engine.rules import run_rules
from soc_engine.severity import DEFAULT_ENVIRONMENT_PATH, Assessment, Environment, assess_incident, load_environment

LABELS = {"kept": "KEPT", "downscored": "DOWN-SCORED", "suppressed": "SUPPRESSED"}


def read_events(files: list[str]) -> list:
    return [event for file_name in files for event in parse_file(file_name)]


def main(argv: list[str] | None = None) -> int:
    arg_parser = argparse.ArgumentParser(
        prog="python -m soc_engine.falsepositives",
        description="False-positive analysis: allowlist, baseline and tuning records.",
    )
    # Sub-commands: the first word chooses which set of options applies, as in "git commit".
    commands = arg_parser.add_subparsers(dest="command", required=True)
    review = commands.add_parser("analyse", help="review the incidents in log files")
    review.add_argument("files", nargs="+", help=".evtx, or OTRF .json/.jsonl/.zip files (one environment)")
    review.add_argument("--allowlist", type=Path, default=DEFAULT_ALLOWLIST_PATH, help="the allowlist to use")
    review.add_argument("--baseline", type=Path, help="a baseline file made by the baseline command")
    review.add_argument("--json", action="store_true", help="print one JSON object per incident")
    baseline = commands.add_parser("baseline", help="build a baseline from known-good log files")
    baseline.add_argument("files", nargs="+", help="log files from a period you trust to be clean")
    baseline.add_argument("--out", type=Path, default=DEFAULT_BASELINE_PATH, help="where to write it")
    commands.add_parser("tuning", help="list the tuning records")
    args = arg_parser.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):  # log text may hold characters a console cannot show
        sys.stdout.reconfigure(errors="backslashreplace")

    try:
        if args.command == "analyse":
            return analyse_command(args)
        if args.command == "baseline":
            return baseline_command(args)
        return tuning_command()
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1


def analyse_command(args: argparse.Namespace) -> int:
    allowlist = load_allowlist(args.allowlist)
    baseline = load_baseline(args.baseline) if args.baseline else None
    environment = load_environment(DEFAULT_ENVIRONMENT_PATH) if DEFAULT_ENVIRONMENT_PATH.is_file() else Environment()
    events = read_events(args.files)
    today = datetime.now(timezone.utc).date()
    for entry in allowlist.expired(today):
        print(f"warning: allowlist {entry.entry_id} expired on {entry.expires}: review it, then renew or "
              "remove it", file=sys.stderr)

    rows = []
    for review in analyse(run_rules(events), events, allowlist, baseline):
        before = assess_incident(review.incident, environment)
        after = assess_incident(review.incident, environment, known_benign=review.known_benign)
        rows.append((review, before, after))
    if args.json:
        for review, before, after in rows:
            print(json.dumps({
                **review.to_dict(),  # ** copies the dict's keys into this one
                "confidence_before": before.confidence.points, "confidence_after": after.confidence.points,
                "priority_before": before.priority, "priority_after": after.priority,
            }))
        return 0

    print(workload([review for review, _, _ in rows]))
    used = f"baseline {baseline.period} ({baseline.event_count} events)" if baseline else "no baseline"
    print(f"allowlist: {allowlist.source} ({len(allowlist.entries)} entries); {used}")
    queue = [row for row in rows if row[0].outcome != "suppressed"]
    queue.sort(key=lambda row: (row[2].priority, -row[2].severity.points, -row[2].confidence.points))
    print("\nTriage queue after review (most urgent first):")
    for review, before, after in queue:
        show(review, before, after)
    suppressed = [row for row in rows if row[0].outcome == "suppressed"]
    if suppressed:
        print("\nSuppression log (out of the queue, kept for audit):")
        for review, before, after in suppressed:
            show(review, before, after)
    return 0


def show(review: IncidentReview, before: Assessment, after: Assessment) -> None:
    print(f"\n  {after.priority}  {LABELS[review.outcome]:<11} {review.incident.incident_id}  {review.incident.title}")
    print(f"      confidence {before.confidence.band} {before.confidence.points} -> "
          f"{after.confidence.band} {after.confidence.points}; priority {before.priority} -> {after.priority}")
    for alert_review in review.reviews:
        print(f"      {review.label(alert_review):<16} {alert_review.action}")
        for reason in alert_review.reasons:
            print(f"          because: {reason}")
    for note in review.notes:
        print(f"      note: {note}")


def baseline_command(args: argparse.Namespace) -> int:
    events = read_events(args.files)
    alerts = run_rules(events)
    baseline = build_baseline(events, [Path(name).name for name in args.files], alerts)
    path = save_baseline(baseline, args.out)
    print(f"baseline: {baseline.event_count} events, {baseline.period}, {len(baseline.facts)} behaviours")
    print(f"written to {path}")
    print("it holds account names, addresses and command lines from the logs: keep it out of git")
    if not baseline.rule_hits:
        print("threshold review: no rule fired on this data")
        return 0
    print("\nthreshold review: rules that fired on this known-good data (false positives if it is clean)")
    for rule_id, count in baseline.rule_hits.items():
        example = next(alert for alert in alerts if alert.rule_id == rule_id)
        print(f"  {rule_id:<12} {count} alert(s), e.g. {example.summary}")
    print("tune each rule (and add a tuning record) or add an allowlist entry; if any alert is real, "
          "the period was not clean: build the baseline from another one")
    return 0


def tuning_command() -> int:
    for record in load_tuning_records():
        print(f"{record.record_id}  {record.rule_id}  {record.day}")
        print(f"  problem:  {record.problem}")
        print(f"  change:   {record.change}")
        print(f"  risk:     {record.risk}")
        print(f"  evidence: {', '.join(record.evidence)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
