"""The response plan for one incident: which playbooks apply, what each step would do, to which
target, and how to undo it. Planning only reads the incident report; it changes nothing.
"""

import hashlib
import json
from collections.abc import Sequence
from dataclasses import dataclass, field

from soc_engine.correlation.incidents import MULTI_STAGE
from soc_engine.response.actions import ACTIONS, find_targets
from soc_engine.response.playbooks import Playbook, load_playbooks


@dataclass(frozen=True)
class PlannedStep:
    ref: str  # the playbook step it comes from, e.g. "PB-002/S4"
    text: str  # a manual step, or what the action would do
    action: str | None = None  # None: a manual step for the analyst
    target: dict[str, str] = field(default_factory=dict)
    destructive: bool = False
    rollback: str = ""
    reversible: bool = True
    why: str = ""
    digest: str = ""  # names this action on this target in this incident: what an approval refers to


@dataclass(frozen=True)
class ResponsePlan:
    incident_id: str
    priority: str
    playbooks: tuple[str, ...]
    steps: tuple[PlannedStep, ...]
    notes: tuple[str, ...] = ()

    @property
    def actions(self) -> list[PlannedStep]:
        """The planned actions (a property: used like a field, plan.actions, but computed)."""
        return [step for step in self.steps if step.action]


def action_digest(incident_id: str, action: str, target: dict[str, str]) -> str:
    """16 hex characters that identify one action on one target in one incident.

    An approval names this digest, so it cannot be reused for another target or incident.
    """
    text = json.dumps([incident_id, action, sorted(target.items())])
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def is_multi_stage(report: dict) -> bool:
    """The correlation engine's definition: alerts in at least MULTI_STAGE different stages."""
    return len({alert["tactic"] for alert in report["alerts"]}) >= MULTI_STAGE


def plan_response(report: dict, playbooks: Sequence[Playbook] | None = None) -> ResponsePlan:
    """The plan for one incident report (a dict from soc_engine.reports.build_report)."""
    playbooks = load_playbooks() if playbooks is None else playbooks
    incident_id, outcome = report["incident_id"], report["false_positive_review"]["outcome"]
    if outcome == "suppressed":
        return ResponsePlan(incident_id, report["priority"], (), (),
                            ("An approved allowlist entry suppressed this incident: no response is planned.",))

    rule_ids = {alert["rule_id"] for alert in report["alerts"]}
    chosen = [playbook for playbook in playbooks if playbook.applies_to(rule_ids, is_multi_stage(report))]
    notes = []
    if outcome == "downscored":
        notes.append("The false-positive review explains every alert: confirm that explanation before "
                     "approving any action.")
    uncovered = sorted(rule_ids - {rule for playbook in playbooks for rule in playbook.rules})
    if uncovered:
        notes.append(f"No playbook covers {', '.join(uncovered)}: use the report's response steps.")

    steps: list[PlannedStep] = []
    planned: set[str] = set()  # digests already planned: another playbook may plan the same action
    for playbook in chosen:
        for step in playbook.steps:
            ref = f"{playbook.playbook_id}/{step.step_id}"
            if step.if_rules and not rule_ids & set(step.if_rules):
                continue  # the step is for other rules
            if step.do:
                steps.append(PlannedStep(ref, step.do, why=step.why or ""))
                continue
            action = ACTIONS[step.action]
            for target in find_targets(step.for_each, report):
                digest = action_digest(incident_id, action.name, target)
                if digest in planned:
                    continue
                planned.add(digest)
                steps.append(PlannedStep(ref, action.describe(target), action.name, target, action.destructive,
                                         action.undo(target), action.reversible, step.why or "", digest))
    return ResponsePlan(incident_id, report["priority"], tuple(playbook.playbook_id for playbook in chosen),
                        tuple(steps), tuple(notes))
