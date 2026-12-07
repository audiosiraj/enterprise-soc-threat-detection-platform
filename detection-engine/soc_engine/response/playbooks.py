"""Response playbooks: YAML files in incident-response/playbooks/, checked when they are loaded.

A playbook is a procedure a person can read. A manual step ("do") is for the analyst. An action
step names an action from actions.ACTIONS and a selector that finds its targets in the incident.
The planner turns action steps into planned actions; only the dry-run executor ever uses them.
"""

import re
from dataclasses import dataclass
from pathlib import Path

import yaml

from soc_engine.response.actions import ACTIONS, SELECTORS
from soc_engine.rules import ALL_RULES

DEFAULT_PLAYBOOK_DIR = Path(__file__).resolve().parents[3] / "incident-response" / "playbooks"
PLAYBOOK_ID = re.compile(r"PB-\d{3}")
STEP_ID = re.compile(r"S\d+")
PLAYBOOK_FIELDS = ("id", "name", "source", "triggers", "steps")
TRIGGER_FIELDS = ("rules", "multi_stage")
STEP_FIELDS = ("id", "do", "action", "for_each", "if_rules", "why")
RULE_IDS = {rule.rule_id for rule in ALL_RULES}


@dataclass(frozen=True)
class Step:
    step_id: str
    do: str | None = None  # a manual step for the analyst ...
    action: str | None = None  # ... or an action from ACTIONS
    for_each: str | None = None  # the selector that finds the action's targets
    if_rules: tuple[str, ...] = ()  # only when one of these rules fired (empty: always)
    why: str | None = None


@dataclass(frozen=True)
class Playbook:
    playbook_id: str
    name: str
    source: str  # where the procedure comes from
    rules: tuple[str, ...]  # it applies when one of these rules fired ...
    multi_stage: bool  # ... or, if True, when the incident is a multi-stage attack
    steps: tuple[Step, ...]

    def applies_to(self, rule_ids: set[str], multi_stage: bool) -> bool:
        return bool(rule_ids & set(self.rules)) or (self.multi_stage and multi_stage)


def load_playbooks(folder: Path = DEFAULT_PLAYBOOK_DIR) -> list[Playbook]:
    """Every playbook in the folder (*.yml), sorted by file name."""
    playbooks = [read_playbook(path) for path in sorted(folder.glob("*.yml"))]
    if not playbooks:
        raise ValueError(f"no playbooks (*.yml) in {folder}")
    seen: set[str] = set()
    for playbook in playbooks:
        if playbook.playbook_id in seen:
            raise ValueError(f"playbook id {playbook.playbook_id} is used twice")
        seen.add(playbook.playbook_id)
    return playbooks


def read_playbook(path: Path) -> Playbook:
    with path.open(encoding="utf-8") as handle:  # with: the file is closed when the block ends
        raw = yaml.safe_load(handle)  # safe_load: plain data only, never Python objects
    return parse_playbook(raw, path.name)


def parse_playbook(raw: object, where: str) -> Playbook:
    """A Playbook from YAML data; ValueError says exactly what is wrong."""
    _check_fields(raw, PLAYBOOK_FIELDS, PLAYBOOK_FIELDS, where)
    if not isinstance(raw["id"], str) or not PLAYBOOK_ID.fullmatch(raw["id"]):
        raise ValueError(f"{where}: id must look like PB-001")
    where = f"{where} ({raw['id']})"
    for name in ("name", "source"):
        _text(raw[name], f"{where}: {name}")
    _check_fields(raw["triggers"], TRIGGER_FIELDS, (), f"{where}: triggers")
    rules = _rule_ids(raw["triggers"].get("rules", []), f"{where}: triggers.rules")
    multi_stage = raw["triggers"].get("multi_stage", False)
    if not isinstance(multi_stage, bool):
        raise ValueError(f"{where}: triggers.multi_stage must be true or false")
    if not rules and not multi_stage:
        raise ValueError(f"{where}: triggers needs rules or multi_stage: true")
    if not isinstance(raw["steps"], list) or not raw["steps"]:
        raise ValueError(f"{where}: steps must be a non-empty list")
    steps = [_step(item, f"{where}: step {number}") for number, item in enumerate(raw["steps"], 1)]
    step_ids = [step.step_id for step in steps]
    if len(set(step_ids)) != len(step_ids):
        raise ValueError(f"{where}: step ids must be unique")
    return Playbook(raw["id"], raw["name"].strip(), raw["source"].strip(), tuple(rules), multi_stage, tuple(steps))


def _step(raw: object, where: str) -> Step:
    _check_fields(raw, STEP_FIELDS, ("id",), where)
    if not isinstance(raw["id"], str) or not STEP_ID.fullmatch(raw["id"]):
        raise ValueError(f"{where}: id must look like S1")
    where = f"{where} ({raw['id']})"
    why = _text(raw["why"], f"{where}: why") if "why" in raw else None
    if ("do" in raw) == ("action" in raw):
        raise ValueError(f"{where}: a step has either do (a manual step) or action, not both or neither")
    if_rules = _rule_ids(raw.get("if_rules", []), f"{where}: if_rules")
    if "do" in raw:
        if "for_each" in raw:
            raise ValueError(f"{where}: for_each belongs to action steps")
        return Step(raw["id"], do=_text(raw["do"], f"{where}: do"), if_rules=tuple(if_rules), why=why)
    action = ACTIONS.get(raw["action"])
    if action is None:
        raise ValueError(f"{where}: unknown action {raw['action']!r}; known: {', '.join(ACTIONS)}")
    selector = raw.get("for_each")
    if selector not in SELECTORS:
        raise ValueError(f"{where}: for_each must be one of {', '.join(SELECTORS)}")
    if SELECTORS[selector] != action.fields:
        raise ValueError(f"{where}: {selector} gives {', '.join(SELECTORS[selector])}, but {action.name} "
                         f"needs {', '.join(action.fields)}")
    return Step(raw["id"], action=action.name, for_each=selector, if_rules=tuple(if_rules), why=why)


def _check_fields(raw: object, allowed: tuple[str, ...], required: tuple[str, ...], where: str) -> None:
    if not isinstance(raw, dict):
        raise ValueError(f"{where}: must be a mapping of settings")
    unknown = [str(name) for name in raw if name not in allowed]
    if unknown:
        raise ValueError(f"{where}: unknown setting(s) {', '.join(unknown)}")
    missing = [name for name in required if name not in raw]
    if missing:
        raise ValueError(f"{where}: missing {', '.join(missing)}")


def _text(value: object, where: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{where} must be text")
    return value.strip()


def _rule_ids(value: object, where: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValueError(f"{where} must be a list of rule IDs")
    unknown = [item for item in value if item not in RULE_IDS]
    if unknown:
        raise ValueError(f"{where}: unknown rule ID(s) {', '.join(unknown)}")
    return value
