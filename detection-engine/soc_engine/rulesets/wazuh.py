"""Offline checks for Wazuh rule files: a loader and a simplified model of Wazuh's rule tree.

Wazuh cannot run on the development laptop, so the custom rules are checked here instead:

- load_rules() reads Wazuh rule XML into WazuhRule objects.
- RuleTree mimics how Wazuh 4.14 picks the rule for an event (facts checked in its source,
  src/analysisd/rules_list.c and decoder.c):
  - a rule is a child of every rule named in its <if_sid>, or of every rule in its <if_group>
  - after a parent matches, its children are tried in order: level-0 rules first, then
    highest level first, and the rule loaded first when levels are equal; the first child
    that matches wins. Level 0 first was found in the lab (2026-12-14): a level-12 child of
    60106 lost to the built-in level-0 child 92651. rules_list.c alone sorts by level only,
    so the level-0 step happens elsewhere in Wazuh; Wazuh's rule classification table says
    level-0 rules "are scanned before all the others".
  - if no child matches, the parent is the final rule
  - field names are compared case-insensitively
- wazuh_fields() turns one of our events into the field names and values Wazuh would decode.

It is a model, not Wazuh: rules that need history (frequency, if_matched_sid, first-time-seen)
are never matched here, and only <field> conditions are evaluated. The real test is live
events in the lab: wazuh-logtest cannot test Windows eventchannel rules, because its input
gets the generic json decoder instead of the built-in windows_eventchannel one.
"""

import functools
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

from soc_engine.parser import NormalisedEvent

REPO_ROOT = Path(__file__).resolve().parents[3]
CUSTOM_RULES_PATH = REPO_ROOT / "wazuh" / "custom-rules" / "soc_custom_rules.xml"
CUSTOM_ID_RANGE = range(100100, 100200)  # this project's block inside Wazuh's 100000-120000

# Elements the model understands. Anything else makes a rule "not modelled" (never matches).
METADATA = {"description", "info", "mitre", "group", "options", "if_sid", "if_group"}
STATEFUL = {"if_matched_sid", "if_matched_group", "same_field", "different_field", "if_fts"}
ALWAYS_TRUE = {"decoded_as", "category"}  # true for every Windows eventchannel event


@dataclass(frozen=True)
class FieldCheck:
    name: str
    pattern: str  # as written in the rule file
    pcre2: bool  # type="pcre2"; otherwise Wazuh's own OS_Regex syntax
    negate: bool

    # re.Pattern is the type of a compiled regular expression.
    def compiled(self) -> re.Pattern:
        return _compile(self.pattern, self.pcre2)

    def matches(self, fields: dict[str, str]) -> bool:
        name = self.name.lower()
        value = fields.get(name)
        if value is None:  # Wazuh compares field names case-insensitively
            value = next((v for key, v in fields.items() if key.lower() == name), None)
        if value is None:  # a missing field never matches, negated or not
            return False
        found = self.compiled().search(value) is not None
        return found != self.negate  # != on two booleans is "exclusive or"


@dataclass(frozen=True)
class WazuhRule:
    rule_id: int
    level: int
    description: str
    source_file: str
    if_sid: tuple[int, ...] = ()
    if_group: tuple[str, ...] = ()
    if_matched_sid: int | None = None
    frequency: int | None = None
    timeframe: int | None = None
    groups: tuple[str, ...] = ()
    fields: tuple[FieldCheck, ...] = ()
    same_fields: tuple[str, ...] = ()
    different_fields: tuple[str, ...] = ()
    mitre: tuple[str, ...] = ()
    info: tuple[str, ...] = ()
    other_elements: tuple[str, ...] = ()  # element names the model does not evaluate

    @property
    def stateful(self) -> bool:
        """Needs earlier events (frequency, if_matched_sid...): never matched by the model."""
        return self.frequency is not None or bool(set(self.other_elements) & STATEFUL)

    @property
    def modelled(self) -> bool:
        unknown = set(self.other_elements) - STATEFUL - ALWAYS_TRUE
        return not self.stateful and not unknown

    def matches(self, fields: dict[str, str]) -> bool:
        return self.modelled and all(check.matches(fields) for check in self.fields)


# ---------------------------------------------------------------- regex dialects


# functools.cache remembers each result, so every pattern is compiled only once.
@functools.cache
def _compile(pattern: str, pcre2: bool) -> re.Pattern:
    # Wazuh compiles PCRE2 as written (case-sensitive unless "(?i)"), and OS_Regex
    # case-insensitively (src/shared/expression.c and src/os_regex).
    if pcre2:
        return re.compile(pcre2_to_python(pattern))
    return re.compile(osregex_to_python(pattern), re.IGNORECASE)


def pcre2_to_python(pattern: str) -> str:
    """Translate the few PCRE2-only constructs our rules use into Python's re syntax.

    (*UTF) only switches PCRE2 to Unicode mode, which Python's re always uses.
    \\x{2013} and \\N{U+2013} write a character by its Unicode number.
    """
    pattern = pattern.removeprefix("(*UTF)")
    pattern = re.sub(r"\\x\{([0-9A-Fa-f]+)\}", lambda m: f"\\u{int(m.group(1), 16):04x}", pattern)
    return re.sub(r"\\N\{U\+([0-9A-Fa-f]+)\}", lambda m: f"\\u{int(m.group(1), 16):04x}", pattern)


OSREGEX_CLASSES = {
    "w": r"[A-Za-z0-9@_\-]", "d": r"[0-9]", "s": r"[ ]", "t": r"\t", ".": r".",
    "p": r"""[()*+,\-.:;<=>?\[\]!"'#$%&|{}]""",
    "W": r"[^A-Za-z0-9@_\-]", "D": r"[^0-9]", "S": r"[^ ]",
}


def osregex_to_python(pattern: str) -> str:
    """Translate Wazuh's OS_Regex syntax (the default for <field>) into Python's re syntax.

    OS_Regex has character classes (\\w \\d \\s \\p \\. ...), the + and * repeaters, ^, $ and |.
    Every other character is literal. Example: "^S-1-5-\\S+-512$".
    """
    parts = []
    position = 0
    while position < len(pattern):
        char = pattern[position]
        if char == "\\" and position + 1 < len(pattern):
            escaped = pattern[position + 1]
            parts.append(OSREGEX_CLASSES.get(escaped, re.escape(escaped)))
            position += 2
            continue
        parts.append(char if char in "^$|+*()" else re.escape(char))
        position += 1
    return "".join(parts)


# ---------------------------------------------------------------- loading


def load_rules(path: Path) -> list[WazuhRule]:
    """All rules in one Wazuh rule file, in file order."""
    text = path.read_text(encoding="utf-8")
    text = re.sub(r"<\?xml[^>]*\?>", "", text)  # a declaration may only appear at the very start
    # Wazuh files have several top-level elements; one wrapper makes them a single document.
    root = ET.fromstring(f"<root>{text}</root>")
    variables = {var.get("name"): (var.text or "") for var in root.iter("var")}
    rules = []
    for group in root.iter("group"):
        if group.get("name") is None:  # a rule's own <group> element, handled in _read_rule
            continue
        for element in group.findall("rule"):
            rules.append(_read_rule(element, group.get("name"), variables, path.name))
    return rules


def _substitute(text: str, variables: dict[str, str]) -> str:
    for name, value in variables.items():
        text = text.replace(f"${name}", value)
    return text


def _numbers(text: str | None) -> tuple[int, ...]:
    return tuple(int(item) for item in re.split(r"[,\s]+", text or "") if item)


def _names(text: str | None) -> tuple[str, ...]:
    return tuple(item.strip() for item in (text or "").split(",") if item.strip())


def _read_rule(element: ET.Element, group_names: str, variables: dict, file_name: str) -> WazuhRule:
    def attribute(name):
        value = element.get(name)
        return None if value is None else int(_substitute(value, variables))

    fields, other = [], []
    for child in element:
        if child.tag == "field":
            fields.append(FieldCheck(
                name=child.get("name", ""),
                pattern=_substitute(child.text or "", variables),
                pcre2=child.get("type") == "pcre2",
                negate=child.get("negate") == "yes",
            ))
        elif child.tag not in METADATA:
            other.append(child.tag)

    own_groups = [_names(item.text) for item in element.findall("group")]
    matched = element.findtext("if_matched_sid")
    return WazuhRule(
        rule_id=int(element.get("id")),
        level=attribute("level") or 0,
        description=" ".join((element.findtext("description") or "").split()),
        source_file=file_name,
        if_sid=_numbers(element.findtext("if_sid")),
        if_group=_names(element.findtext("if_group")),
        if_matched_sid=int(matched) if matched else None,
        frequency=attribute("frequency"),
        timeframe=attribute("timeframe"),
        groups=_names(group_names) + tuple(name for names in own_groups for name in names),
        fields=tuple(fields),
        same_fields=tuple(item.text or "" for item in element.findall("same_field")),
        different_fields=tuple(item.text or "" for item in element.findall("different_field")),
        mitre=tuple(item.text or "" for item in element.iter("id")),
        info=tuple(" ".join((item.text or "").split()) for item in element.findall("info")),
        other_elements=tuple(other),
    )


# ---------------------------------------------------------------- the rule tree


@dataclass
class RuleNode:
    rule: WazuhRule
    children: list["RuleNode"] = field(default_factory=list)  # a quoted name: defined later


class RuleTree:
    """Wazuh's rule tree, built in load order (load the built-in files first, then ours)."""

    def __init__(self) -> None:
        self.top: list[RuleNode] = []
        self.nodes: dict[int, list[RuleNode]] = {}  # rule ID -> every node of that rule

    def add(self, rule: WazuhRule) -> None:
        parents: list[RuleNode] = []
        if rule.if_sid:
            for parent_id in rule.if_sid:
                parents.extend(self.nodes.get(parent_id, []))
        elif rule.if_group:
            for nodes in self.nodes.values():
                parents.extend(n for n in nodes if set(rule.if_group) & set(n.rule.groups))
        elif rule.if_matched_sid is not None:  # Wazuh uses the matched rule as the parent
            parents.extend(self.nodes.get(rule.if_matched_sid, []))

        if not (rule.if_sid or rule.if_group or rule.if_matched_sid):
            node = RuleNode(rule)
            _insert_by_level(self.top, node)
            self.nodes.setdefault(rule.rule_id, []).append(node)
            return
        if not parents:
            raise ValueError(f"rule {rule.rule_id}: no parent rule loaded for it")
        for parent in parents:
            node = RuleNode(rule)
            _insert_by_level(parent.children, node)
            self.nodes.setdefault(rule.rule_id, []).append(node)

    def add_all(self, rules: list[WazuhRule]) -> None:
        for rule in rules:
            self.add(rule)

    def evaluate(self, fields: dict[str, str]) -> list[int]:
        """The path of rule IDs Wazuh would follow for an event; the last one is the final rule."""
        return _first_match(self.top, {name.lower(): value for name, value in fields.items()})


def _try_order(level: int) -> tuple[int, int]:
    """Sort key for siblings: level-0 rules first, then highest level first.
    Python compares tuples item by item, so (0, 0) sorts before any (1, -level)."""
    return (0, 0) if level == 0 else (1, -level)


def _insert_by_level(siblings: list[RuleNode], node: RuleNode) -> None:
    """Before the first sibling that is tried later, else at the end, so equal keys keep
    load order (Wazuh's _OS_AddRule, plus the level-0-first rule seen in the lab)."""
    key = _try_order(node.rule.level)
    for position, sibling in enumerate(siblings):
        if key < _try_order(sibling.rule.level):
            siblings.insert(position, node)
            return
    siblings.append(node)


def _first_match(candidates: list[RuleNode], fields: dict[str, str]) -> list[int]:
    for node in candidates:
        if node.rule.matches(fields):
            return [node.rule.rule_id] + _first_match(node.children, fields)
    return []


# ---------------------------------------------------------------- events as Wazuh sees them

FAILURE_EVENT_IDS = {4625}  # Security events written as audit failures in our rules' scope


def wazuh_fields(event: NormalisedEvent, doubled_backslashes: bool = True) -> dict[str, str]:
    """The fields Wazuh's eventchannel decoder would give this event.

    Wazuh names them win.system.* and win.eventdata.<name>, and its alerts show every
    backslash in a value doubled (C:\\\\Windows), which is why rules write paths as \\\\+.
    Tests run both forms.
    """
    if event.source == "security":
        severity = "AUDIT_FAILURE" if event.event_id in FAILURE_EVENT_IDS else "AUDIT_SUCCESS"
    elif event.source == "powershell":
        severity = "VERBOSE"  # how 4104 script blocks are normally logged
    else:
        severity = "INFORMATION"
    fields = {
        "win.system.channel": event.channel or "",
        "win.system.providerName": event.provider or "",
        "win.system.eventID": str(event.event_id),
        "win.system.severityValue": severity,
        "win.system.computer": event.host or "",
    }
    for name, value in event.event_data.items():
        if doubled_backslashes:
            value = value.replace("\\", "\\\\")
        fields[f"win.eventdata.{name[:1].lower()}{name[1:]}"] = value
    return fields
