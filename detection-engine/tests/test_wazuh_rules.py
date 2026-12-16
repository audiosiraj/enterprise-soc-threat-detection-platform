"""Offline checks of the custom Wazuh rules. A rule stays "pending lab validation" until it has
fired on live lab events (wazuh-logtest cannot run Windows eventchannel rules); these tests only
make that step unlikely to find silly mistakes."""

import re
import xml.etree.ElementTree as ET
from collections import Counter

import pytest
from rule_samples import MODELLED_SAMPLES

from soc_engine.datasets import MANIFEST
from soc_engine.mitre import load_catalogue
from soc_engine.parser import parse_file
from soc_engine.rules import ALL_RULES
from soc_engine.rules.accounts import NewAccountMadePrivileged
from soc_engine.rules.authentication import BruteForce, PasswordSpray, SuccessAfterFailures
from soc_engine.rules.network import PortScan
from soc_engine.rulesets.register import (
    NOT_EXPRESSIBLE,
    WAZUH_EXPECTED_ON_PUBLIC_DATASETS,
    wazuh_tree,
)
from soc_engine.rulesets.wazuh import (
    CUSTOM_ID_RANGE,
    CUSTOM_RULES_PATH,
    RuleTree,
    WazuhRule,
    load_rules,
    osregex_to_python,
    pcre2_to_python,
    wazuh_fields,
)

CUSTOM = load_rules(CUSTOM_RULES_PATH)
BY_ID = {rule.rule_id: rule for rule in CUSTOM}


def counterpart(rule: WazuhRule) -> str:
    return rule.info[0].split(" |")[0]


# ---------------------------------------------------------------- structure (no downloads)


def test_file_is_well_formed_xml():
    # Wazuh rule files may hold several top-level <group> elements, so wrap them in one root
    # (as load_rules does). ET.fromstring raises ParseError if the file is not well-formed.
    ET.fromstring("<root>" + CUSTOM_RULES_PATH.read_text(encoding="utf-8") + "</root>")


def test_rule_ids_are_unique_and_in_the_project_block():
    ids = [rule.rule_id for rule in CUSTOM]
    assert len(ids) == len(set(ids))
    assert all(rule_id in CUSTOM_ID_RANGE for rule_id in ids)
    assert CUSTOM_ID_RANGE.start >= 100000 and CUSTOM_ID_RANGE.stop <= 120001  # Wazuh's custom range


LAB_VALIDATED_IDS = {100100, 100101, 100102, 100110, 100111, 100112, 100113, 100114, 100140,
                     100120, 100121, 100122, 100123, 100124, 100127, 100128, 100129, 100130,
                     100150, 100151, 100152, 100141, 100142, 100145}  # Scenarios 1-5 (live, 2026-12-14/16)


def test_every_rule_has_a_lab_status_and_names_its_python_rule():
    python_ids = {rule.rule_id for rule in ALL_RULES}
    for rule in CUSTOM:
        assert len(rule.info) == 1, rule.rule_id
        assert counterpart(rule) in python_ids, rule.rule_id
        if rule.rule_id in LAB_VALIDATED_IDS:
            # A validated rule must say so, point at its evidence and leave the pending group.
            assert " | Lab-validated 20" in rule.info[0], rule.rule_id
            assert "Evidence: scenarios/" in rule.info[0], rule.rule_id
            assert "lab_validated" in rule.groups and "pending_lab_validation" not in rule.groups
        else:
            assert "Pending lab validation (Phase 17)" in rule.info[0], rule.rule_id
            assert "pending_lab_validation" in rule.groups, rule.rule_id


def test_every_python_rule_has_a_wazuh_rule_unless_not_expressible():
    covered = {counterpart(rule) for rule in CUSTOM}
    for python_rule in ALL_RULES:
        assert (python_rule.rule_id in covered) != (python_rule.rule_id in NOT_EXPRESSIBLE)


def test_levels_descriptions_and_mitre_ids_are_valid():
    for rule in CUSTOM:
        assert 0 <= rule.level <= 15, rule.rule_id
        assert rule.description, rule.rule_id
        assert set(rule.mitre) <= set(load_catalogue().techniques), rule.rule_id


def test_fields_are_eventchannel_fields_and_patterns_compile():
    for rule in CUSTOM:
        for check in rule.fields:
            assert check.name.startswith(("win.system.", "win.eventdata.")), rule.rule_id
            check.compiled()  # raises re.error if Python cannot compile the pattern


# A group followed by a large {m,n} bound, e.g. "(...){0,1000}". Python compiles it, but PCRE2
# copies the group once per allowed repeat, so the pattern grows past PCRE2's size limit.
# Found in the lab (2026-12-14): wazuh-analysisd -t rejected rule 100120 with error 5107.
# re.compile turns this pattern text into a reusable regex object, built once at import time.
_GROUP_WITH_BIG_BOUND = re.compile(r"\)\{\d*,?(\d+)\}")


def test_no_large_bounded_repeat_of_a_group():
    for rule in CUSTOM:
        for check in rule.fields:
            for match in _GROUP_WITH_BIG_BOUND.finditer(check.pattern):
                assert int(match.group(1)) <= 500, (rule.rule_id, match.group(0))


def test_custom_parents_are_defined_before_their_children():
    seen = set()
    for rule in CUSTOM:
        parents = set(rule.if_sid) | ({rule.if_matched_sid} if rule.if_matched_sid else set())
        for parent in parents:
            if parent in CUSTOM_ID_RANGE:
                assert parent in seen, f"{rule.rule_id} uses {parent} before it is defined"
        seen.add(rule.rule_id)


def test_history_rules_use_the_python_thresholds():
    def seconds(delta):
        return int(delta.total_seconds())

    brute, spray, success = BruteForce(), PasswordSpray(), SuccessAfterFailures()
    scan, new_admin = PortScan(), NewAccountMadePrivileged()
    assert (BY_ID[100100].frequency, BY_ID[100100].timeframe) == (brute.failures, seconds(brute.window))
    assert (BY_ID[100101].frequency, BY_ID[100101].timeframe) == (spray.accounts, seconds(spray.window))
    assert BY_ID[100102].timeframe == seconds(success.window)
    # 100145 is calibrated live (2026-12-16): Wazuh stored about two events per connection,
    # so frequency is twice the Python port count. See scenarios/network-investigation/README.md.
    assert (BY_ID[100145].frequency, BY_ID[100145].timeframe) == (2 * scan.ports, seconds(scan.window))
    assert BY_ID[100152].timeframe == seconds(new_admin.window)
    for rule_id in (100100, 100101, 100102, 100145, 100152):
        assert not BY_ID[rule_id].modelled  # they need history: never matched by the model


def wazuh_same_fields_match(rule: WazuhRule, earlier: dict, current: dict) -> bool:
    """Wazuh's same_field check: every listed field equal in the earlier and current event.

    With if_matched_sid, the earlier event is the one that raised the matched rule (100100).
    This models that comparison only. The live re-test on 2026-12-15 agreed with it.
    """
    return all(earlier.get(name) == current.get(name) for name in rule.same_fields)


def test_success_after_brute_force_is_scoped_to_the_same_account_and_source():
    rule, burst = BY_ID[100102], BY_ID[100100]
    scope = {"win.eventdata.targetUserName", "win.eventdata.ipAddress"}
    assert rule.if_matched_sid == 100100 and rule.timeframe == 600
    assert scope <= set(rule.same_fields) and scope <= set(burst.same_fields)
    assert "live re-test 2026-12-15 passed" in rule.info[0]

    alert = {"win.eventdata.targetUserName": "scen1user", "win.eventdata.ipAddress": "10.10.10.10"}
    other_user = {**alert, "win.eventdata.targetUserName": "alice"}
    other_source = {**alert, "win.eventdata.ipAddress": "10.10.10.30"}

    assert wazuh_same_fields_match(rule, alert, dict(alert))
    assert not wazuh_same_fields_match(rule, alert, other_user)
    assert not wazuh_same_fields_match(rule, alert, other_source)


def test_regex_dialect_translation():
    en_dash = chr(0x2013)  # chr turns a Unicode number into the character
    assert re.search(pcre2_to_python(r"(*UTF)[\x{2013}]enc"), en_dash + "enc")
    assert re.fullmatch(pcre2_to_python(r"\N{U+202E}"), chr(0x202E))
    # OS_Regex: \S+ is "one or more non-space characters", other characters are literal.
    pattern = re.compile(osregex_to_python(r"^S-1-5-\S+-512$"), re.IGNORECASE)
    assert pattern.search("S-1-5-21-1-2-3-512")
    assert not pattern.search("S-1-5-21-1-2-3-513")


@pytest.mark.parametrize("doubled", [True, False], ids=["doubled-backslashes", "single-backslashes"])
@pytest.mark.parametrize(
    "sample", [s for s in MODELLED_SAMPLES if s.wazuh in CUSTOM_ID_RANGE], ids=lambda s: s.name
)
def test_rule_patterns_match_their_true_positive_samples(sample, doubled):
    # Only the expected rule's own fields; the full path is checked with the built-in rules below.
    assert BY_ID[sample.wazuh].matches(wazuh_fields(sample.events[-1], doubled))


# ---------------------------------------------------------------- with Wazuh's own rules


@pytest.fixture(scope="module")  # built once and shared by every test in this file
def tree() -> RuleTree:
    try:
        return wazuh_tree()[0]
    except FileNotFoundError as error:
        pytest.skip(str(error))


def test_built_in_parents_exist_in_wazuh_4_14_11(tree):
    for rule in CUSTOM:
        for parent in (*rule.if_sid, *([rule.if_matched_sid] if rule.if_matched_sid else [])):
            assert parent in tree.nodes, f"{rule.rule_id}: parent {parent} is not in the ruleset"


def test_no_level_zero_built_in_sibling_is_tried_before_a_custom_rule(tree):
    # Wazuh tries level-0 children first (seen live in the lab, 2026-12-14). A built-in level-0
    # sibling that matches the same event would take over, and our rule would never be tried,
    # so each such sibling must also be one of the rule's <if_sid> parents.
    # Rules without <if_sid> hang under their if_matched_sid rule; that case is noted in the XML.
    custom_ids = set(BY_ID)
    stack = list(tree.top)
    while stack:
        node = stack.pop()
        for child in node.children:
            rule = BY_ID.get(child.rule.rule_id)
            if rule is None or not rule.if_sid:
                continue
            for sibling in node.children:
                if sibling.rule.level == 0 and sibling.rule.rule_id not in custom_ids:
                    assert sibling.rule.rule_id in rule.if_sid, (rule.rule_id, sibling.rule.rule_id)
        stack.extend(node.children)


@pytest.mark.parametrize("doubled", [True, False], ids=["doubled-backslashes", "single-backslashes"])
@pytest.mark.parametrize("sample", MODELLED_SAMPLES, ids=lambda s: s.name)
def test_offline_model_reaches_the_expected_rule(tree, sample, doubled):
    path = tree.evaluate(wazuh_fields(sample.events[-1], doubled))

    if sample.wazuh is None:
        assert not [rule_id for rule_id in path if rule_id in CUSTOM_ID_RANGE], path
    else:
        assert path[-1] == sample.wazuh, path  # no built-in rule catches the event first


@pytest.mark.parametrize("file_name", [item.local_path.name for item in MANIFEST])
def test_offline_model_on_public_datasets(tree, dataset_file, file_name):
    # Also the false-positive check: no custom rule may be the final rule of any other event.
    finals = Counter()
    for event in parse_file(dataset_file(file_name)):
        path = tree.evaluate(wazuh_fields(event))
        if path and path[-1] in CUSTOM_ID_RANGE:
            finals[path[-1]] += 1

    assert dict(finals) == WAZUH_EXPECTED_ON_PUBLIC_DATASETS.get(file_name, {})
