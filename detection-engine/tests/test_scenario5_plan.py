"""Scenario 5 test plan (scenarios/account-monitoring/s5-tests.json), checked offline.

Each planned test is turned into the Security events Windows should log for it (4720 account
created, 4732 / 4733 added to / removed from a local group), and both engines must give the
result the plan expects. The Wazuh model cannot evaluate correlation rules such as 100152 (they
need earlier events), so the plan keeps the single-event result ("wazuh_model") apart from the
alert expected live ("wazuh_live").
"""

import json
from pathlib import Path

import pytest
from builders import group_change, user_created

from soc_engine.rules import run_rules
from soc_engine.rulesets.register import wazuh_tree
from soc_engine.rulesets.wazuh import CUSTOM_ID_RANGE, CUSTOM_RULES_PATH, load_rules, wazuh_fields

PLAN = json.loads(
    (Path(__file__).resolve().parents[2] / "scenarios" / "account-monitoring" / "s5-tests.json")
    .read_text(encoding="utf-8")
)
TESTS = PLAN["tests"]
HOST = "win11-ep01"
MACHINE_SID = "S-1-5-21-1544536776-2019179273-1083978240"  # win11-ep01's local accounts
SIDS = {"s5a1": MACHINE_SID + "-1101", "s5a4": MACHINE_SID + "-1102", "s5b1": MACHINE_SID + "-1103",
        "Guest": MACHINE_SID + "-501"}
GROUPS = {"Administrators": "S-1-5-32-544", "Users": "S-1-5-32-545"}


def lab_events(test: dict) -> list:
    """The account and group events one test should make Windows log, one second apart."""
    events = []
    for at, step in enumerate(test["steps"]):
        action, name = step[0], step[1] if len(step) > 1 else None
        if action == "create":
            events.append(user_created(at=at, user=name, sid=SIDS[name], domain="WIN11-EP01", host=HOST))
        elif action in ("add", "remove"):
            group = step[2]
            events.append(group_change(at=at, member_sid=SIDS[name], group_sid=GROUPS[group],
                                       group_name=group, event_id=4732 if action == "add" else 4733,
                                       host=HOST))
    return events


@pytest.fixture(scope="module")  # the Wazuh model is built once for this file
def tree():
    try:
        return wazuh_tree()[0]
    except FileNotFoundError as error:
        pytest.skip(str(error))


def test_plan_is_complete_and_safe():
    ids = [test["id"] for test in TESTS]
    custom = {rule.rule_id: rule for rule in load_rules(CUSTOM_RULES_PATH)}

    assert len(ids) == len(set(ids))
    created = {step[1] for test in TESTS for step in test["steps"] if step[0] == "create"}
    deleted = {step[1] for test in TESTS for step in test["steps"] if step[0] == "delete"}
    assert created == deleted  # every test account is deleted again
    assert all(name.startswith("s5") for name in created)  # only lab test accounts are created
    for test in TESTS:
        assert test["kind"] in ("attack-sim", "benign", "setup", "cleanup")
        for rule_id in (test["wazuh_model"], test["wazuh_live"]):
            assert rule_id is None or "scenario_5" in custom[rule_id].groups, test["id"]
        if test["kind"] != "attack-sim":
            assert not test["python"] and test["wazuh_live"] is None, test["id"]


@pytest.mark.parametrize("test", TESTS, ids=lambda t: t["id"])
def test_python_engine_gives_the_planned_alerts(test):
    alerts = run_rules(lab_events(test))

    assert {alert.rule_id: alert.base_severity for alert in alerts} == test["python"]


@pytest.mark.parametrize("test", TESTS, ids=lambda t: t["id"])
def test_wazuh_model_reaches_the_planned_rule(tree, test):
    reached = set()
    for event in lab_events(test):
        if event.event_id == 4732:  # only additions can reach the Scenario 5 rules
            path = tree.evaluate(wazuh_fields(event))
            reached.update(rule_id for rule_id in path if rule_id in CUSTOM_ID_RANGE)
    last = max(reached) if reached else None  # 100151 is a child of 100150

    assert last == test["wazuh_model"]


def test_a4_shows_the_session_difference_between_the_engines():
    # A4a and A4b are separate sessions: Wazuh's 100152 needs the same logon session, while
    # PY-ACCT-002 only needs the creation within 60 minutes, so Python still links them.
    a4 = [test for test in TESTS if test["id"] in ("A4a", "A4b")]
    events = lab_events(a4[0]) + [
        group_change(at=60, member_sid=SIDS["s5a4"], host=HOST)  # A4b, a minute later
    ]

    assert {alert.rule_id for alert in run_rules(events)} == {"PY-ACCT-001", "PY-ACCT-002"}


# Found live on 2026-12-16 (test Z): removing a member (4733) also reached 100150, 100151 and
# 100152, because the built-in parents 60154/60159/60161 cover "removed" as well as "added".
# parametrize runs the same test once per Event ID listed.
@pytest.mark.parametrize("event_id, group_sid, group_name", [
    (4733, GROUPS["Administrators"], "Administrators"),   # local group member removed
    (4729, MACHINE_SID + "-512", "Domain Admins"),        # global group member removed
    (4757, MACHINE_SID + "-519", "Enterprise Admins"),    # universal group member removed
])
@pytest.mark.parametrize("member", ["s5a1", "Guest"])
def test_wazuh_member_removal_is_not_a_privileged_addition(tree, event_id, group_sid, group_name, member):
    event = group_change(at=0, member_sid=SIDS[member],
                         group_sid=group_sid, group_name=group_name, event_id=event_id)
    path = tree.evaluate(wazuh_fields(event))
    assert not set(path) & {100150, 100151, 100152}, path
