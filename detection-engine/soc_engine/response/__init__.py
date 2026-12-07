"""Phase 11: incident response playbooks and dry-run automation (spec Part 8).

Typical use:
    from soc_engine.response import AuditLog, dry_run, plan_response
    plan = plan_response(report)  # report: soc_engine.reports.build_report(...)
    outcomes = dry_run(plan, approvals, "alice", AuditLog(path))

Dry run only: no code in this package can change a system. Real actions are Phase 20 (lab).
"""

from soc_engine.response.actions import ACTIONS, SELECTORS, Action, find_targets
from soc_engine.response.audit import DEFAULT_AUDIT_LOG, AuditLog, verify_audit_log
from soc_engine.response.dryrun import MODE, Approval, Outcome, approval_problem, dry_run, load_approvals, rollback_plan
from soc_engine.response.planner import PlannedStep, ResponsePlan, action_digest, plan_response
from soc_engine.response.playbooks import DEFAULT_PLAYBOOK_DIR, Playbook, load_playbooks, parse_playbook

__all__ = [
    "ACTIONS",
    "DEFAULT_AUDIT_LOG",
    "DEFAULT_PLAYBOOK_DIR",
    "MODE",
    "SELECTORS",
    "Action",
    "Approval",
    "AuditLog",
    "Outcome",
    "PlannedStep",
    "Playbook",
    "ResponsePlan",
    "action_digest",
    "approval_problem",
    "dry_run",
    "find_targets",
    "load_approvals",
    "load_playbooks",
    "parse_playbook",
    "plan_response",
    "rollback_plan",
    "verify_audit_log",
]
