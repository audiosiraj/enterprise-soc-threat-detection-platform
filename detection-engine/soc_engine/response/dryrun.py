"""The dry-run executor, the only executor in Phase 11. It cannot change anything.

For each planned action it checks the approvals, then records in the audit log what WOULD
happen. Nothing in this package touches a system: no processes, network, registry or files other
than the audit log (a test checks the imports). Real actions are Phase 20, in the lab.

The approval gate models a SOC's separation of duties: the L1 analyst who requests the run
cannot approve its destructive actions; another person (L2, the IR lead) must, by naming the
exact action (its digest) and giving a reason.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import yaml

from soc_engine.response.audit import AuditLog
from soc_engine.response.planner import PlannedStep, ResponsePlan

MODE = "dry-run"
NOT_PEOPLE = {"engine", "soc_engine", "ai", "assistant", "ai assistant", "system", "automation", "playbook"}
MIN_REASON = 10  # characters
APPROVAL_FIELDS = ("action", "approver", "reason")


@dataclass(frozen=True)
class Approval:
    digest: str  # the planned action's digest
    approver: str
    reason: str


@dataclass(frozen=True)
class Outcome:
    step: PlannedStep
    status: str  # "manual" (for the analyst), "simulated" (would run) or "blocked" (needs approval)
    message: str
    approver: str | None = None


def load_approvals(path: Path) -> list[Approval]:
    """Approvals from YAML: approvals: [{action: DIGEST, approver: NAME, reason: TEXT}, ...]."""
    with path.open(encoding="utf-8") as handle:
        raw = yaml.safe_load(handle)
    if not isinstance(raw, dict) or set(raw) != {"approvals"} or not isinstance(raw["approvals"], list):
        raise ValueError(f"{path.name}: must hold one setting, approvals: a list")
    approvals = []
    for number, item in enumerate(raw["approvals"], 1):
        if not isinstance(item, dict) or set(item) != set(APPROVAL_FIELDS):
            raise ValueError(f"{path.name}: approval {number} needs exactly {', '.join(APPROVAL_FIELDS)}")
        approvals.append(Approval(str(item["action"]).strip(), str(item["approver"]), str(item["reason"])))
    return approvals


def approval_problem(approval: Approval, requested_by: str) -> str | None:
    """Why an approval does not count, or None if it does."""
    approver = approval.approver.strip()
    if not approver:
        return "no approver is named"
    if approver.lower() in NOT_PEOPLE:
        return f"{approver} is not a person: only a person approves an action"
    if approver.lower() == requested_by.strip().lower():
        return f"{approver} requested this run and cannot also approve it (separation of duties)"
    if len(approval.reason.strip()) < MIN_REASON:
        return "the reason is missing or too short"
    return None


def dry_run(
    plan: ResponsePlan,
    approvals: Sequence[Approval],
    requested_by: str,
    audit: AuditLog,
    at: datetime | None = None,
) -> list[Outcome]:
    """Simulate the plan: every action is checked and audit-logged, and none is carried out."""
    if not requested_by.strip() or requested_by.strip().lower() in NOT_PEOPLE:
        raise ValueError("a dry run needs the name of the person who requests it")
    at = at or datetime.now(timezone.utc)
    incident = {"incident_id": plan.incident_id}
    audit.append("dry_run_started", requested_by, at, **incident, priority=plan.priority,
                 playbooks=list(plan.playbooks), planned_actions=len(plan.actions))
    digests = {step.digest for step in plan.actions}
    for approval in approvals:
        if approval.digest not in digests:  # a stale approval: the plan no longer has that action
            audit.append("approval_unused", requested_by, at, **incident, digest=approval.digest,
                         approver=approval.approver, problem="no planned action has this digest")

    outcomes = []
    for step in plan.steps:
        if step.action is None:
            outcomes.append(Outcome(step, "manual", step.text))
            continue
        action = {**incident, "step": step.ref, "action": step.action, "target": step.target, "digest": step.digest}
        if not step.destructive:
            outcomes.append(Outcome(step, "simulated", f"would {step.text}"))
            audit.append("action_simulated", requested_by, at, **action, approval="not needed: read-only")
            continue
        approval = None
        for candidate in approvals:
            if candidate.digest != step.digest:
                continue
            problem = approval_problem(candidate, requested_by)
            if problem:
                audit.append("approval_refused", requested_by, at, **action, approver=candidate.approver,
                             problem=problem)
            elif approval is None:
                approval = candidate
        if approval:
            outcomes.append(Outcome(step, "simulated", f"would {step.text}", approval.approver))
            audit.append("action_simulated", requested_by, at, **action, approver=approval.approver,
                         reason=approval.reason, rollback=step.rollback)
        else:
            outcomes.append(Outcome(step, "blocked", f"needs approval by a person other than {requested_by}"))
            audit.append("action_blocked", requested_by, at, **action, problem="no valid approval")

    rollback = rollback_plan(outcomes)
    if rollback:
        audit.append("rollback_planned", requested_by, at, **incident, steps=rollback)
    audit.append("dry_run_finished", requested_by, at, **incident,
                 simulated=sum(outcome.status == "simulated" for outcome in outcomes),
                 blocked=sum(outcome.status == "blocked" for outcome in outcomes))
    return outcomes


def rollback_plan(outcomes: Sequence[Outcome]) -> list[str]:
    """How to undo the approved actions: newest first, the reverse of the order they would run."""
    approved = [outcome.step for outcome in outcomes if outcome.status == "simulated" and outcome.step.destructive]
    return [f"{step.ref} {step.action}: {step.rollback}" + ("" if step.reversible else " (NOT reversible)")
            for step in reversed(approved)]
