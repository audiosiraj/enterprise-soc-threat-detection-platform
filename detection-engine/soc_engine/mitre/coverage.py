"""ATT&CK checks and coverage across the three detection layers: Python, Wazuh and Sigma.

check_all() validates every mapping in the project against the pinned ATT&CK data:
- Python rules: each technique is current in ATT&CK (not revoked or deprecated), has a reviewed
  rationale whose tactic the technique really has, and the rule's attack stage (its tactic) is
  a tactic of at least one of its techniques.
- Wazuh and Sigma rules: each technique is current in ATT&CK and is one their Python counterpart
  maps (or that technique's parent), so the three layers never disagree. Sigma tactic tags must
  be real tactics, each backed by one of the rule's technique tags.

detection_coverage() lists, per technique, the rules of each layer that detect it; the
Navigator coverage layer is drawn from it.

Sigma files are read with yaml.safe_load, not pySigma: pySigma is a development tool only, and
the tags are plain YAML.
"""

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path

import yaml

from soc_engine.mitre.attack import TECHNIQUE_ID, AttackCatalogue, load_catalogue
from soc_engine.mitre.mapper import RATIONALE, reviewed_mapping
from soc_engine.rules import ALL_RULES, Rule
from soc_engine.rulesets.wazuh import CUSTOM_RULES_PATH, load_rules

REPO_ROOT = Path(__file__).resolve().parents[3]
SIGMA_RULES_DIR = REPO_ROOT / "sigma" / "rules"
PY_RULE_ID = re.compile(r"PY-[A-Z]+-\d{3}")
LAYERS = ("Python", "Wazuh", "Sigma")


@dataclass(frozen=True)
class RuleTags:
    """The ATT&CK techniques (and, for Sigma, tactics) one rule is tagged with."""

    layer: str  # one of LAYERS
    rule: str  # PY-AUTH-001, Wazuh rule 100100, or a Sigma file name
    counterparts: tuple[str, ...]  # the Python rules it implements (a Python rule: itself)
    techniques: tuple[str, ...]
    tactics: tuple[str, ...] = ()  # tactic shortnames (Sigma tags only)
    pending_lab_validation: bool = False


# ---------------------------------------------------------------- reading the tags


def python_tags(rules: Sequence[Rule] = ALL_RULES) -> list[RuleTags]:
    return [RuleTags("Python", rule.rule_id, (rule.rule_id,), tuple(rule.mitre)) for rule in rules]


def wazuh_tags(path: Path = CUSTOM_RULES_PATH) -> list[RuleTags]:
    """Every custom Wazuh rule with a <mitre> block; the counterpart is named in its <info>."""
    tags = []
    for rule in load_rules(path):
        if rule.mitre:
            tags.append(RuleTags(
                layer="Wazuh",
                rule=str(rule.rule_id),
                counterparts=tuple(dict.fromkeys(PY_RULE_ID.findall(" ".join(rule.info)))),
                techniques=rule.mitre,
                pending_lab_validation="pending_lab_validation" in rule.groups,
            ))
    return tags


def sigma_tags(folder: Path = SIGMA_RULES_DIR) -> list[RuleTags]:
    """Every Sigma rule file; the counterpart is named in its description."""
    tags = []
    for path in sorted(folder.glob("*.yml")):
        # safe_load_all reads every YAML document in the file and never builds Python objects.
        for document in yaml.safe_load_all(path.read_text(encoding="utf-8")):
            if not isinstance(document, dict):
                continue
            techniques, tactics = [], []
            for tag in document.get("tags") or []:
                namespace, _, name = str(tag).partition(".")
                if namespace != "attack":
                    continue
                if TECHNIQUE_ID.fullmatch(name.upper()):
                    techniques.append(name.upper())
                elif not re.fullmatch(r"[gs]\d{4}", name):  # group and software tags are not tactics
                    tactics.append(name)
            description = str(document.get("description") or "")
            tags.append(RuleTags(
                layer="Sigma",
                rule=path.name,
                counterparts=tuple(dict.fromkeys(PY_RULE_ID.findall(description))),
                techniques=tuple(techniques),
                tactics=tuple(tactics),
                pending_lab_validation="Pending lab validation" in description,
            ))
    return tags


def all_rule_tags() -> list[RuleTags]:
    return python_tags() + wazuh_tags() + sigma_tags()


# ---------------------------------------------------------------- checks


def check_python_rules(
    rules: Sequence[Rule] = ALL_RULES,
    catalogue: AttackCatalogue | None = None,
    rationale=RATIONALE,
) -> list[str]:
    """Problems with the Python rules' mappings; an empty list means all is well."""
    catalogue = catalogue or load_catalogue()
    problems = []
    mapped = set()
    for rule in rules:
        stages = set()  # every tactic the rule's techniques belong to
        for technique_id in rule.mitre:
            mapped.add((rule.rule_id, technique_id))
            try:
                technique, _, _ = reviewed_mapping(rule.rule_id, technique_id, catalogue, rationale)
            except ValueError as error:
                problems.append(str(error))
                continue
            stages.update(technique.tactics)
        try:
            stage = catalogue.tactic(rule.tactic)
        except ValueError as error:
            problems.append(f"{rule.rule_id}: {error}")
            continue
        if stages and stage.shortname not in stages:
            problems.append(f"{rule.rule_id}: its tactic {rule.tactic} is not a tactic of any of its techniques")
    rule_ids = {rule.rule_id for rule in rules}
    for rule_id, technique_id in rationale:
        if rule_id in rule_ids and (rule_id, technique_id) not in mapped:
            problems.append(f"RATIONALE has {rule_id} / {technique_id}, but the rule does not map it")
    return problems


def check_ruleset_tags(
    tags: Iterable[RuleTags],
    rules: Sequence[Rule] = ALL_RULES,
    catalogue: AttackCatalogue | None = None,
) -> list[str]:
    """Problems with Wazuh and Sigma tags; an empty list means all is well."""
    catalogue = catalogue or load_catalogue()
    by_id = {rule.rule_id: rule for rule in rules}
    problems = []
    for item in tags:
        name = f"{item.layer} {item.rule}"
        unknown = [rule_id for rule_id in item.counterparts if rule_id not in by_id]
        if not item.counterparts or unknown:
            problems.append(f"{name}: no known Python counterpart named ({', '.join(unknown) or 'none'})")
            continue
        allowed = set()  # what the counterparts map, and the parents of those techniques
        for rule_id in item.counterparts:
            for technique_id in by_id[rule_id].mitre:
                allowed.update({technique_id, technique_id.split(".")[0]})
        supported = set()  # tactics of the rule's techniques
        for technique_id in item.techniques:
            if technique_id not in catalogue.techniques:
                problems.append(f"{name}: {technique_id} is not a current technique in ATT&CK v{catalogue.version}")
                continue
            supported.update(catalogue.technique(technique_id).tactics)
            if technique_id not in allowed:
                problems.append(f"{name}: {technique_id} is not mapped by {', '.join(item.counterparts)}")
        for shortname in item.tactics:
            try:
                catalogue.tactic(shortname)
            except ValueError:
                problems.append(f"{name}: attack.{shortname} is not an ATT&CK v{catalogue.version} tactic")
                continue
            if shortname not in supported:
                problems.append(f"{name}: attack.{shortname} is not a tactic of any of its technique tags")
    return problems


def check_all(catalogue: AttackCatalogue | None = None) -> list[str]:
    """Every mapping in the project, checked against the pinned ATT&CK data."""
    catalogue = catalogue or load_catalogue()
    return check_python_rules(ALL_RULES, catalogue) + check_ruleset_tags(wazuh_tags() + sigma_tags(), ALL_RULES, catalogue)


# ---------------------------------------------------------------- coverage


@dataclass(frozen=True)
class Coverage:
    """The rules of each detection layer that detect one technique."""

    technique_id: str
    rules: dict[str, tuple[str, ...]]  # layer -> rule names; every layer is present

    @property
    def layers(self) -> tuple[str, ...]:
        """The layers with at least one rule for the technique."""
        return tuple(layer for layer in LAYERS if self.rules[layer])


def detection_coverage(tags: Iterable[RuleTags]) -> list[Coverage]:
    """One Coverage per technique any rule maps, sorted by technique ID."""
    found: dict[str, dict[str, list[str]]] = {}
    for item in tags:
        for technique_id in item.techniques:
            per_layer = found.setdefault(technique_id, {layer: [] for layer in LAYERS})
            if item.rule not in per_layer[item.layer]:
                per_layer[item.layer].append(item.rule)
    return [
        Coverage(technique_id, {layer: tuple(names) for layer, names in found[technique_id].items()})
        for technique_id in sorted(found)
    ]
