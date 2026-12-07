"""MITRE ATT&CK Navigator layers: detection coverage and per-incident techniques.

A layer is a JSON file that the ATT&CK Navigator (a web app) draws on top of the ATT&CK
matrix. In the Navigator, open it with "Open Existing Layer" and then "Upload from local".
The format is the Navigator's layer format v4.5; validate_layer() checks the parts of it these
layers use, and rejects fields the format does not define.

- coverage_layer(): every technique the project's rules map, scored by how many detection
  layers (Python, Wazuh, Sigma) have a rule for it. Committed as
  mitre-attack/coverage-layer.json.
- incident_layer(): the techniques one incident shows, each under the tactic its evidence
  supports, with the rules, the alerts and the evidence events. The layer holds only our own
  text and references, never raw log text: log content is attacker-controlled.
"""

import json
import re
from collections.abc import Sequence
from numbers import Real
from pathlib import Path

from soc_engine.correlation.incidents import Incident
from soc_engine.mitre.attack import DOMAIN, TECHNIQUE_ID, AttackCatalogue
from soc_engine.mitre.coverage import LAYERS, Coverage
from soc_engine.mitre.mapper import TechniqueFinding

REPO_ROOT = Path(__file__).resolve().parents[3]
COVERAGE_LAYER_PATH = REPO_ROOT / "mitre-attack" / "coverage-layer.json"
LAYER_FORMAT = "4.5"
NAVIGATOR_VERSION = "5.3.2"  # the latest Navigator release when this was written
MAX_EVIDENCE = 10  # evidence references listed per technique in an incident layer

COVERAGE_COLORS = ("#c6dbef", "#6baed6", "#2171b5")  # 1, 2 or 3 detection layers: light to dark
INCIDENT_COLOR = "#fc8d59"
COLOR = re.compile(r"#[0-9a-fA-F]{6}")

# Every field the v4.5 format defines, so a typo is reported instead of silently ignored.
LAYER_FIELDS = {
    "versions", "name", "description", "domain", "customDataURL", "filters", "sorting", "layout",
    "hideDisabled", "techniques", "gradient", "legendItems", "showTacticRowBackground",
    "tacticRowBackground", "selectTechniquesAcrossTactics", "selectSubtechniquesWithParent",
    "selectVisibleTechniques", "metadata", "links",
}
TECHNIQUE_FIELDS = {
    "techniqueID", "tactic", "comment", "enabled", "score", "color", "metadata", "links",
    "showSubtechniques",
}
LAYOUT_FIELDS = {"layout", "showID", "showName", "showAggregateScores", "countUnscored", "aggregateFunction"}
DOMAINS = {"enterprise-attack", "mobile-attack", "ics-attack"}


# ---------------------------------------------------------------- building layers


def base_layer(name: str, description: str, catalogue: AttackCatalogue) -> dict:
    """The settings both layers share."""
    return {
        "name": name,
        "versions": {
            "attack": catalogue.version.split(".")[0],  # the major version, as in the format's example
            "navigator": NAVIGATOR_VERSION,
            "layer": LAYER_FORMAT,
        },
        "domain": DOMAIN,
        "description": description,
        "filters": {"platforms": ["Windows"]},  # every detection here reads Windows logs
        "sorting": 3,  # highest score first within each tactic
        "layout": {"layout": "side", "showID": True, "showName": True},
        "hideDisabled": False,
        "techniques": [],
        "metadata": [
            {"name": "ATT&CK data", "value": f"Enterprise v{catalogue.version} (modified {catalogue.modified[:10]})"},
            {"name": "Copyright", "value": catalogue.copyright},
        ],
    }


def show_parents(entries: list[dict], catalogue: AttackCatalogue) -> list[dict]:
    """Make the Navigator open the parent of every listed sub-technique, so it is visible."""
    by_key = {(entry["techniqueID"], entry.get("tactic")): entry for entry in entries}
    extra = []
    for entry in entries:
        parent_id = catalogue.technique(entry["techniqueID"]).parent_id
        if parent_id is None:
            continue
        key = (parent_id, entry.get("tactic"))
        if key in by_key:
            by_key[key]["showSubtechniques"] = True
        else:
            parent = {"techniqueID": parent_id, "showSubtechniques": True}
            if entry.get("tactic"):
                parent["tactic"] = entry["tactic"]
            by_key[key] = parent
            extra.append(parent)
    return entries + extra


def coverage_layer(coverage: Sequence[Coverage], catalogue: AttackCatalogue) -> dict:
    layer = base_layer(
        "SOC platform: detection coverage",
        "Techniques the project's detection rules map, scored by the number of detection layers "
        "with a rule for each (Python engine, Wazuh, Sigma). Python rules are tested on public "
        "datasets and synthetic events; Wazuh and Sigma rules are checked offline only and are "
        "pending lab validation (Phase 17). Coverage means a rule exists, not that every variant "
        "of the technique is detected.",
        catalogue,
    )
    entries = []
    for item in coverage:
        technique = catalogue.technique(item.technique_id)
        metadata = []
        for name in LAYERS:
            if item.rules[name]:
                label = name if name == "Python" else f"{name} (pending lab validation)"
                metadata.append({"name": label, "value": ", ".join(item.rules[name])})
        entries.append({
            "techniqueID": technique.technique_id,
            "score": len(item.layers),
            "comment": f"Detected by {len(item.layers)} of 3 layers: {', '.join(item.layers)}",
            "metadata": metadata,
            "links": [{"label": f"ATT&CK {technique.technique_id}", "url": technique.url}],
        })
    layer["techniques"] = show_parents(entries, catalogue)
    layer["gradient"] = {"colors": list(COVERAGE_COLORS), "minValue": 1, "maxValue": 3}
    layer["legendItems"] = [
        {"label": "1 layer", "color": COVERAGE_COLORS[0]},
        {"label": "2 layers", "color": COVERAGE_COLORS[1]},
        {"label": "3 layers: Python, Wazuh and Sigma", "color": COVERAGE_COLORS[2]},
    ]
    layer["metadata"].insert(0, {"name": "Generated by", "value": "python -m soc_engine.mitre.build"})
    return layer


def incident_layer(incident: Incident, findings: Sequence[TechniqueFinding], catalogue: AttackCatalogue) -> dict:
    layer = base_layer(
        incident.incident_id,
        f"{incident.title}. Each technique is shown under the tactic its evidence supports, with "
        "the rules, alerts and evidence events behind it (deterministic mapping, soc_engine.mitre).",
        catalogue,
    )
    entries = []
    for finding in findings:
        evidence = list(finding.evidence[:MAX_EVIDENCE])
        if len(finding.evidence) > MAX_EVIDENCE:
            evidence.append(f"... and {len(finding.evidence) - MAX_EVIDENCE} more")
        entries.append({
            "techniqueID": finding.technique.technique_id,
            "tactic": finding.tactic.shortname,
            "score": len(finding.alert_refs),
            "color": INCIDENT_COLOR,
            "comment": " ".join(finding.rationales),
            "metadata": [
                {"name": "Rules", "value": ", ".join(finding.rule_ids)},
                {"name": "Alerts", "value": ", ".join(finding.alert_refs)},
                {"divider": True},
                *({"name": "Evidence", "value": ref} for ref in evidence),
            ],
            "links": [{"label": f"ATT&CK {finding.technique.technique_id}", "url": finding.technique.url}],
        })
    layer["techniques"] = show_parents(entries, catalogue)
    layer["legendItems"] = [{"label": "Technique with evidence in this incident", "color": INCIDENT_COLOR}]
    layer["metadata"].insert(0, {"name": "Incident", "value": incident.incident_id})
    return layer


def layer_json(layer: dict) -> str:
    """The exact text written to a layer file (tests compare the committed file byte for byte)."""
    return json.dumps(layer, indent=2, ensure_ascii=True) + "\n"


# ---------------------------------------------------------------- validation


def validate_layer(layer: object, catalogue: AttackCatalogue | None = None) -> list[str]:
    """Problems with a layer against the v4.5 format; an empty list means valid.

    With a catalogue, technique IDs and tactics are also checked against the ATT&CK data.
    """
    if not isinstance(layer, dict):
        return ["a layer must be a JSON object"]
    problems = [f"unknown layer field {name!r}" for name in sorted(set(layer) - LAYER_FIELDS)]
    if not isinstance(layer.get("name"), str) or not layer.get("name"):
        problems.append("name is required and must be text")
    if layer.get("domain") not in DOMAINS:
        problems.append(f"domain must be one of {sorted(DOMAINS)}")
    versions = layer.get("versions")
    if not isinstance(versions, dict):
        problems.append("versions is required by Navigator 4.9 and later")
    else:
        if versions.get("layer") != LAYER_FORMAT:
            problems.append(f'versions.layer must be "{LAYER_FORMAT}"')
        if not _at_least(versions.get("navigator"), (4, 9, 0)):
            problems.append('versions.navigator must be a version of at least "4.9.0"')
    problems += _check_optional(layer)
    techniques = layer.get("techniques", [])
    if not isinstance(techniques, list):
        return problems + ["techniques must be a list"]
    for position, entry in enumerate(techniques):
        problems += [f"technique {position}: {problem}" for problem in _check_technique(entry, catalogue)]
    return problems


def _at_least(version: object, minimum: tuple[int, ...]) -> bool:
    if not isinstance(version, str) or not re.fullmatch(r"\d+(\.\d+)*", version):
        return False
    return tuple(int(part) for part in version.split(".")) >= minimum


def _is_number(value: object) -> bool:
    # bool is a subclass of int in Python (True == 1), so it is excluded on purpose.
    return isinstance(value, Real) and not isinstance(value, bool)


def _check_named_items(items: object, field: str, key: str) -> list[str]:
    """Metadata ({name, value}) or links ({label, url}), either of which may be a divider."""
    if not isinstance(items, list):
        return [f"{field} must be a list"]
    problems = []
    value_key = "value" if key == "name" else "url"
    for item in items:
        if isinstance(item, dict) and set(item) == {"divider"} and isinstance(item["divider"], bool):
            continue
        if not isinstance(item, dict) or set(item) != {key, value_key} or not all(isinstance(v, str) for v in item.values()):
            problems.append(f"{field} items need exactly {key} and {value_key} as text (or a divider)")
        elif value_key == "url" and not item["url"].startswith(("https://", "http://")):
            problems.append(f"{field} URLs must start with a protocol such as https://")
    return problems


def _check_optional(layer: dict) -> list[str]:
    problems = []
    if "description" in layer and not isinstance(layer["description"], str):
        problems.append("description must be text")
    if "sorting" in layer and layer["sorting"] not in (0, 1, 2, 3):
        problems.append("sorting must be 0, 1, 2 or 3")
    if "hideDisabled" in layer and not isinstance(layer["hideDisabled"], bool):
        problems.append("hideDisabled must be true or false")
    filters = layer.get("filters", {})
    platforms = filters.get("platforms", []) if isinstance(filters, dict) else None
    if not isinstance(platforms, list) or not all(isinstance(p, str) for p in platforms):
        problems.append("filters.platforms must be a list of platform names")
    layout = layer.get("layout", {})
    if not isinstance(layout, dict) or set(layout) - LAYOUT_FIELDS:
        problems.append(f"layout may only hold {sorted(LAYOUT_FIELDS)}")
    elif layout.get("layout", "side") not in ("side", "flat", "mini"):
        problems.append('layout.layout must be "side", "flat" or "mini"')
    gradient = layer.get("gradient")
    if gradient is not None:
        colors = gradient.get("colors") if isinstance(gradient, dict) else None
        if not isinstance(colors, list) or len(colors) < 2 or not all(isinstance(c, str) and COLOR.fullmatch(c) for c in colors):
            problems.append("gradient.colors needs at least two #rrggbb colors")
        low, high = (gradient.get("minValue"), gradient.get("maxValue")) if isinstance(gradient, dict) else (None, None)
        if not (_is_number(low) and _is_number(high) and high > low):
            problems.append("gradient needs numbers minValue and maxValue, with maxValue > minValue")
    legend = layer.get("legendItems", [])
    if not isinstance(legend, list) or not all(
        isinstance(item, dict) and isinstance(item.get("label"), str) and isinstance(item.get("color"), str)
        for item in legend
    ):
        problems.append("legendItems must be a list of items with a label and a color")
    if "metadata" in layer:
        problems += _check_named_items(layer["metadata"], "metadata", "name")
    if "links" in layer:
        problems += _check_named_items(layer["links"], "links", "label")
    return problems


def _check_technique(entry: object, catalogue: AttackCatalogue | None) -> list[str]:
    if not isinstance(entry, dict):
        return ["must be a JSON object"]
    problems = [f"unknown field {name!r}" for name in sorted(set(entry) - TECHNIQUE_FIELDS)]
    technique_id = entry.get("techniqueID")
    if not isinstance(technique_id, str) or not TECHNIQUE_ID.fullmatch(technique_id):
        return problems + [f"techniqueID {technique_id!r} must look like T1234 or T1234.001"]
    if "score" in entry and not _is_number(entry["score"]):
        problems.append(f"{technique_id}: score must be a number")
    if "color" in entry and not (entry["color"] == "" or (isinstance(entry["color"], str) and COLOR.fullmatch(entry["color"]))):
        problems.append(f"{technique_id}: color must be #rrggbb")
    for field in ("enabled", "showSubtechniques"):
        if field in entry and not isinstance(entry[field], bool):
            problems.append(f"{technique_id}: {field} must be true or false")
    if "comment" in entry and not isinstance(entry["comment"], str):
        problems.append(f"{technique_id}: comment must be text")
    if "metadata" in entry:
        problems += [f"{technique_id}: {p}" for p in _check_named_items(entry["metadata"], "metadata", "name")]
    if "links" in entry:
        problems += [f"{technique_id}: {p}" for p in _check_named_items(entry["links"], "links", "label")]
    if catalogue is not None:
        technique = catalogue.techniques.get(technique_id)
        if technique is None:
            problems.append(f"{technique_id} is not in the ATT&CK v{catalogue.version} subset")
        elif "tactic" in entry and entry["tactic"] not in technique.tactics:
            problems.append(f"{technique_id} is not a {entry['tactic']} technique")
    return problems
