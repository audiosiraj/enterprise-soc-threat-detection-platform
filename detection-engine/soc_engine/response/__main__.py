"""Command line: python -m soc_engine.response COMMAND ...

    playbooks                    list the playbooks, the rules they cover and their steps
    dry-run FILE... --requested-by NAME [--approvals FILE] [--incident ID] [--audit-log PATH]
                                 plan the response for each incident and simulate it
    verify [--audit-log PATH]    check the audit log's hash chain

Everything is a dry run: nothing on any system is changed. The audit log defaults to
incident-response/audit/audit-log.jsonl (git-ignored: it holds incident data).
"""

import argparse
import sys
from datetime import datetime
from pathlib import Path

from soc_engine.falsepositives import load_allowlist, load_baseline
from soc_engine.parser import parse_file
from soc_engine.reports import build_report, investigate
from soc_engine.response.audit import DEFAULT_AUDIT_LOG, AuditLog, verify_audit_log
from soc_engine.response.dryrun import dry_run, load_approvals, rollback_plan
from soc_engine.response.playbooks import load_playbooks
from soc_engine.response.planner import plan_response
from soc_engine.severity import DEFAULT_ENVIRONMENT_PATH, Environment, load_environment
from soc_engine.threatintel import load_feeds


def main(argv: list[str] | None = None) -> int:
    arg_parser = argparse.ArgumentParser(prog="python -m soc_engine.response",
                                         description="Response playbooks, dry run only: nothing is changed.")
    commands = arg_parser.add_subparsers(dest="command", required=True)
    commands.add_parser("playbooks", help="list the playbooks")
    run_parser = commands.add_parser("dry-run", help="plan and simulate the response for each incident")
    run_parser.add_argument("files", nargs="+", help=".evtx, or OTRF .json/.jsonl/.zip files (one environment)")
    run_parser.add_argument("--requested-by", required=True, help="your name: the person requesting the run")
    run_parser.add_argument("--approvals", type=Path, help="YAML file with approvals given by another person")
    run_parser.add_argument("--incident", help="only this incident ID")
    run_parser.add_argument("--audit-log", type=Path, default=DEFAULT_AUDIT_LOG)
    run_parser.add_argument("--baseline", type=Path, help="a baseline file for the false-positive review")
    run_parser.add_argument("--at", help="fixed time (UTC, ISO 8601), for reproducible audit entries")
    verify_parser = commands.add_parser("verify", help="check the audit log's hash chain")
    verify_parser.add_argument("--audit-log", type=Path, default=DEFAULT_AUDIT_LOG)
    args = arg_parser.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")

    try:
        if args.command == "playbooks":
            return show_playbooks()
        if args.command == "verify":
            return verify(args.audit_log)
        return run_dry(args)
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1


def show_playbooks() -> int:
    for playbook in load_playbooks():
        triggers = list(playbook.rules) + (["any multi-stage incident"] if playbook.multi_stage else [])
        print(f"{playbook.playbook_id}  {playbook.name}  ({playbook.source})")
        print(f"        applies to: {', '.join(triggers)}")
        for step in playbook.steps:
            only = f" (only after {', '.join(step.if_rules)})" if step.if_rules else ""
            if step.do:
                print(f"        {step.step_id}  {step.do}{only}")
            else:
                print(f"        {step.step_id}  action {step.action} for each of {step.for_each}{only}")
    return 0


def verify(path: Path) -> int:
    problems = verify_audit_log(path)
    for problem in problems:
        print(f"{path.name}: {problem}")
    if problems:
        return 1
    print(f"{path.name}: hash chain intact")
    return 0


def run_dry(args: argparse.Namespace) -> int:
    at = datetime.fromisoformat(args.at.replace("Z", "+00:00")) if args.at else None
    if at is not None and at.utcoffset() is None:
        raise ValueError("--at needs a time zone, e.g. 2026-01-12T14:00:00Z")
    approvals = load_approvals(args.approvals) if args.approvals else []
    audit = AuditLog(args.audit_log)  # refuses a damaged log before anything is planned
    playbooks = load_playbooks()
    environment = load_environment(DEFAULT_ENVIRONMENT_PATH) if DEFAULT_ENVIRONMENT_PATH.is_file() else Environment()
    baseline = load_baseline(args.baseline) if args.baseline else None
    events = [event for file_name in args.files for event in parse_file(file_name)]
    investigations = investigate(events, environment, load_allowlist(), baseline, load_feeds())
    if args.incident and not any(item.incident.incident_id == args.incident for item in investigations):
        raise ValueError(f"no incident {args.incident} in these files")

    print(f"DRY RUN: nothing on any system is changed. Requested by {args.requested_by}.")
    sources = [Path(name).name for name in args.files]
    for investigation in investigations:
        if args.incident and investigation.incident.incident_id != args.incident:
            continue
        plan = plan_response(build_report(investigation, environment, sources), playbooks)
        print(f"\n{plan.incident_id}  {plan.priority}  playbooks: {', '.join(plan.playbooks) or 'none'}")
        for note in plan.notes:
            print(f"  note: {note}")
        outcomes = dry_run(plan, approvals, args.requested_by, audit, at)
        for outcome in outcomes:
            step = outcome.step
            if outcome.status == "manual":
                print(f"  manual     {step.ref:<9} {step.text}")
            elif outcome.status == "simulated":
                approved = f" (approved by {outcome.approver})" if outcome.approver else " (read-only)"
                print(f"  simulated  {step.ref:<9} [{step.digest}] {outcome.message}{approved}")
            else:
                print(f"  blocked    {step.ref:<9} [{step.digest}] {step.text}: {outcome.message}")
        rollback = rollback_plan(outcomes)
        if rollback:
            print("  rollback plan (newest first):")
            for line in rollback:
                print(f"    {line}")
    print(f"\naudit log: {args.audit_log} ({audit.count} entries; last hash {audit.last_hash})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
