"""Write the Wazuh and Sigma part of the detection register (spec Part 10).

Run from detection-engine/ after downloading the datasets and the pinned Wazuh rules:
    python -m soc_engine.rulesets.register
It rewrites ../test-results/wazuh-sigma-register.md. tests/test_rulesets_register.py fails when
the committed file differs from what this module generates.
"""

import sys
from collections import Counter
from pathlib import Path

from sigma.correlations import SigmaCorrelationRule

from soc_engine.datasets import MANIFEST, SOURCES, WAZUH_RULESET
from soc_engine.mitre.attack import load_catalogue
from soc_engine.parser import parse_file
from soc_engine.rules import ALL_RULES
from soc_engine.rules.register import cell
from soc_engine.rulesets.sigma import load_sigma_rules, python_counterpart, run_sigma
from soc_engine.rulesets.wazuh import (
    CUSTOM_ID_RANGE,
    CUSTOM_RULES_PATH,
    RuleTree,
    WazuhRule,
    load_rules,
    wazuh_fields,
)

REGISTER_PATH = Path(__file__).resolve().parents[3] / "test-results" / "wazuh-sigma-register.md"

# Detections that neither Wazuh rules nor Sigma can express, and why.
NOT_EXPRESSIBLE = {
    "PY-NET-001": (
        "Beaconing needs the spread (jitter) of the gaps between connections. Wazuh rules and "
        "Sigma correlations can count events, but cannot calculate that statistic."
    ),
}

# Final custom Wazuh rules the offline model should reach on each public file (decided from the
# Python results and the raw events). The UserHunter file's PowerShell LDAP connections end on
# the built-in rule 92103 by design (see rule 100140), so it expects no custom rule.
WAZUH_EXPECTED_ON_PUBLIC_DATASETS = {
    "temp_scheduled_task_4698_4699.evtx": {100123: 1},
    "schtask_create.zip": {100123: 1},
    "cmd_userinitmprlogonscript_batch.zip": {100127: 1},
    "Network_Service_Guest_added_to_admins_4732.evtx": {100151: 2},
}
SIGMA_EXPECTED_ON_PUBLIC_DATASETS = {
    "temp_scheduled_task_4698_4699.evtx": {"Suspicious Scheduled Task Created": 1},
    "schtask_create.zip": {"Suspicious Scheduled Task Created": 1},
    "cmd_userinitmprlogonscript_batch.zip": {
        "Autostart Registry Value Set (Run Keys, Logon Script, Winlogon)": 1
    },
    "Network_Service_Guest_added_to_admins_4732.evtx": {"Member Added to a Privileged Group": 2},
    "discovery_sysmon_3_Invoke_UserHunter_SourceMachine.evtx": {
        "Script Interpreter or Proxy Binary Makes an Outbound Connection": 2
    },
}

# What each built-in parent rule stands for, for the register's "data source" column.
PARENT_SOURCES = {
    60103: "Security log, any audit-success event",
    60106: "Security 4624 (logon success)",
    60109: "Security 4720/4722 (account created or enabled)",
    60122: "Security 4625 (logon failure)",
    60141: "Security 4728 (member added to a global group)",
    60144: "Security 4732 (member added to a local group)",
    60151: "Security 4756 (member added to a universal group)",
    60154: "Security 4732 to Administrators",
    60159: "Security 4728 to Domain Admins",
    60228: "Security 4698 (scheduled task created)",
    61138: "System 7045 (service installed)",
    61603: "Sysmon 1 (process creation)",
    61605: "Sysmon 3 (network connection)",
    61613: "Sysmon 11 (file created)",
    61615: "Sysmon 13 (registry value set)",
    61650: "Sysmon 22 (DNS query)",
    91802: "PowerShell 4104 (script block)",
    92047: "Sysmon 1: Office started mshta",
    92101: "Sysmon 3: PowerShell over TCP",
}



LAB_VALIDATED = "Lab-validated"  # how a rule's <info> text starts once it has passed live tests


def _wazuh_result(rule: WazuhRule, modelled: str) -> str:
    """The lab result from the rule's <info> text when it has one, else the offline status."""
    status = rule.info[0].split(" | ", 1)[1]
    if status.startswith(LAB_VALIDATED):
        return cell(status.split(" Evidence:")[0])
    return f"Pending lab validation; {modelled}"


def _wazuh_evidence(rule: WazuhRule) -> str:
    status = rule.info[0].split(" | ", 1)[1]
    if status.startswith(LAB_VALIDATED):
        return "`tests/test_wazuh_rules.py`; live events: [scenario 1 report](../scenarios/brute-force/README.md)"
    return "`tests/test_wazuh_rules.py`"


def wazuh_tree() -> tuple[RuleTree, list[WazuhRule]]:
    """The built-in Windows rules of Wazuh 4.14.11 followed by ours, in Wazuh's load order."""
    tree = RuleTree()
    for item in WAZUH_RULESET:
        if not item.local_path.is_file():
            raise FileNotFoundError(f"{item.local_path.name} is missing: run python -m soc_engine.datasets")
        tree.add_all(load_rules(item.local_path))
    custom = load_rules(CUSTOM_RULES_PATH)
    tree.add_all(custom)
    return tree, custom


def wazuh_public_results(tree: RuleTree) -> dict[str, Counter]:
    """{file name: Counter({custom rule ID: events whose final rule it is})} for each public file."""
    results = {}
    for item in MANIFEST:
        finals = Counter()
        for event in parse_file(item.local_path):
            path = tree.evaluate(wazuh_fields(event))
            if path and path[-1] in CUSTOM_ID_RANGE:
                finals[path[-1]] += 1
        results[item.local_path.name] = finals
    return results


def sigma_public_results(collection) -> dict[str, Counter]:
    """{file name: Counter({Sigma rule title: alerts})} for each public file."""
    return {
        item.local_path.name: Counter(hit.title for hit in run_sigma(collection, list(parse_file(item.local_path))))
        for item in MANIFEST
    }


def _data_source(rule: WazuhRule, by_id: dict[int, WazuhRule]) -> str:
    parents = rule.if_sid or ((rule.if_matched_sid,) if rule.if_matched_sid else ())
    names = []
    for parent in parents:
        if parent in by_id:
            names.append(f"custom {parent}")
        else:
            names.append(f"{parent}: {PARENT_SOURCES.get(parent, 'built-in rule')}")
    return "; ".join(names)


def _threshold(rule: WazuhRule) -> str:
    if rule.frequency:
        return f"{rule.frequency} events within {rule.timeframe} s"
    if rule.timeframe:
        return f"after the earlier rule, within {rule.timeframe} s"
    return "single event"


def _verdict(expected: dict, actual: Counter) -> str:
    return "matches" if dict(actual) == expected else "**DOES NOT MATCH**"


def render_register(custom: list[WazuhRule], collection, wazuh_results, sigma_results) -> str:
    python_names = {rule.rule_id: rule.name for rule in ALL_RULES}
    by_id = {rule.rule_id: rule for rule in custom}
    pins = (
        f"Wazuh built-in rules: {SOURCES['wazuh'][0]} @ `{SOURCES['wazuh'][1][:7]}` (tag v4.14.11, "
        f"{SOURCES['wazuh'][2]}), downloaded at test time and never committed"
    )
    lines = [
        "# Detection register: Wazuh and Sigma rules",
        "",
        "Generated by `python -m soc_engine.rulesets.register` (run in `detection-engine/`).",
        "Do not edit by hand: `tests/test_rulesets_register.py` fails when this file is out of date.",
        "",
        "- **Status:** Scenario 1 Wazuh rules (100100-100102) are **lab-validated** with live events",
        "  (2026-12-14, [scenario 1 report](../scenarios/brute-force/README.md)). Every other rule is",
        "  **pending lab validation**: its \"Actual result\" is the result of the offline checks only.",
        "- **Wazuh rules** (`wazuh/custom-rules/soc_custom_rules.xml`) are checked by a simplified",
        "  model of Wazuh's rule tree (`soc_engine/rulesets/wazuh.py`): parents exist, sibling",
        "  order by level, first matching child wins, case-insensitive field names. Rules that need",
        "  earlier events (frequency, if_matched_sid) cannot be modelled and are checked only for",
        f"  structure and thresholds. {pins}.",
        "- **Sigma rules** (`sigma/rules/`) pass `sigma check --fail-on-issues` (sigma-cli, pySigma)",
        "  and run on events through a small evaluator (`soc_engine/rulesets/sigma.py`).",
        "- **Samples:** `tests/rule_samples.py` holds true-positive and benign events. The Python",
        "  rules, the Wazuh model and the Sigma evaluator are all tested on them",
        "  (`tests/test_wazuh_rules.py`, `tests/test_sigma_rules.py`).",
        "- Expected results, false-positive considerations and limitations are those of the Python",
        "  counterpart in [detection-register.md](detection-register.md).",
        "",
        "## Coverage by detection",
        "",
        "| Python rule | Name | Wazuh rules | Sigma rules |",
        "|---|---|---|---|",
    ]
    sigma_by_python: dict[str, list[str]] = {}
    # pySigma returns rules in directory order, which differs between Windows and macOS;
    # sorting by file name keeps the register identical on every OS.
    for rule in sorted(collection.rules, key=lambda r: r.source.path.name):
        for python_id in python_counterpart(rule):
            sigma_by_python.setdefault(python_id, []).append(rule.title)
    for python_rule in ALL_RULES:
        wazuh_ids = [str(r.rule_id) for r in custom if r.info and r.info[0].startswith(python_rule.rule_id)]
        sigma_titles = sigma_by_python.get(python_rule.rule_id, [])
        reason = NOT_EXPRESSIBLE.get(python_rule.rule_id, "none")
        lines.append(
            f"| {python_rule.rule_id} | {cell(python_rule.name)} | "
            f"{', '.join(wazuh_ids) or 'none: ' + cell(reason)} | "
            f"{cell('; '.join(sigma_titles)) or 'none: ' + cell(reason)} |"
        )

    lines += [
        "",
        "## Results on the public datasets (offline)",
        "",
        "| File | Wazuh model: final custom rules (expected / actual) | Sigma alerts (expected / actual) |",
        "|---|---|---|",
    ]
    for item in MANIFEST:
        name = item.local_path.name
        wazuh_expected = WAZUH_EXPECTED_ON_PUBLIC_DATASETS.get(name, {})
        sigma_expected = SIGMA_EXPECTED_ON_PUBLIC_DATASETS.get(name, {})
        wazuh_actual, sigma_actual = wazuh_results[name], sigma_results[name]

        def show(counts):
            return ", ".join(f"{key} x{value}" for key, value in sorted(counts.items(), key=str)) or "none"

        lines.append(
            f"| {name} | {cell(show(wazuh_expected))} / {cell(show(wazuh_actual))}: "
            f"{_verdict(wazuh_expected, wazuh_actual)} | {cell(show(sigma_expected))} / "
            f"{cell(show(sigma_actual))}: {_verdict(sigma_expected, sigma_actual)} |"
        )

    lines += [
        "",
        "## Wazuh rules",
        "",
        "| Rule ID | Name | Data source (parent rules) | Condition | Threshold | Level | MITRE ATT&CK | "
        "Counterpart | Actual result | Validation evidence |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for rule in custom:
        condition = "; ".join(
            f"{'NOT ' if check.negate else ''}{check.name.removeprefix('win.eventdata.')} ~ `{check.pattern}`"
            for check in rule.fields
        ) or (
            f"same {', '.join(f.removeprefix('win.eventdata.') for f in rule.same_fields)}"
            + (f"; different {', '.join(f.removeprefix('win.eventdata.') for f in rule.different_fields)}"
               if rule.different_fields else "")
        )
        modelled = "offline model and sample tests pass" if rule.modelled else "structure and threshold tests pass (needs history: not modelled)"
        lines.append(
            f"| {rule.rule_id} | {cell(rule.description)} | {cell(_data_source(rule, by_id))} | "
            f"{cell(condition)} | {_threshold(rule)} | {rule.level} | "
            f"{cell(', '.join(f'{t} {load_catalogue().technique(t).full_name}' for t in rule.mitre) or 'none (see rule comment)')} | "
            f"{rule.info[0].split(' |')[0]} {cell(python_names[rule.info[0].split(' |')[0]])} | "
            f"{_wazuh_result(rule, modelled)} | {_wazuh_evidence(rule)} |"
        )

    lines += [
        "",
        "## Sigma rules",
        "",
        "| Title | File | Kind | Data source | Level | Tags | Counterpart | Actual result | Validation evidence |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for rule in sorted(collection.rules, key=lambda r: r.source.path.name):
        if isinstance(rule, SigmaCorrelationRule):
            kind = f"correlation: {rule.type.name.lower()} over {rule.timespan.spec}"
            source = ", ".join(reference.reference for reference in rule.rules)
        else:
            kind = "detection"
            logsource = rule.logsource
            source = f"{logsource.product or ''} {logsource.category or logsource.service or ''}".strip()
        tags = ", ".join(f"{tag.namespace}.{tag.name}" for tag in rule.tags)
        lines.append(
            f"| {cell(rule.title)} | `{rule.source.path.name}` | {cell(kind)} | {cell(source)} | "
            f"{rule.level.name.lower() if rule.level else ''} | {cell(tags)} | "
            f"{cell(', '.join(python_counterpart(rule)))} | Pending lab validation; sigma check and "
            f"sample tests pass | `tests/test_sigma_rules.py` |"
        )
    return "\n".join(lines) + "\n"


def main() -> int:
    try:
        tree, custom = wazuh_tree()
        collection = load_sigma_rules()
        text = render_register(custom, collection, wazuh_public_results(tree), sigma_public_results(collection))
    except FileNotFoundError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    REGISTER_PATH.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {REGISTER_PATH}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
