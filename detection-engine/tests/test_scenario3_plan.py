"""Scenario 3 test plan (scenarios/persistence/s3-tests.json), checked offline before the lab run.

Each planned test creates one persistence artefact on win11-ep01. Here the same plan is turned
into the event Windows should log for it (Security 4698, Sysmon 13, Sysmon 11 or System 7045),
and both engines must give the result the plan expects. Nothing here touches Windows.
"""

import json
from pathlib import Path

import pytest
from builders import POWERSHELL, SYSTEM_SID, file_created, registry_set, service_7045, task_created, task_xml

from soc_engine.rules import run_rules
from soc_engine.rulesets.register import wazuh_tree
from soc_engine.rulesets.wazuh import CUSTOM_ID_RANGE, CUSTOM_RULES_PATH, load_rules, wazuh_fields

SCENARIO_DIR = Path(__file__).resolve().parents[2] / "scenarios" / "persistence"
PLAN = json.loads((SCENARIO_DIR / "s3-tests.json").read_text(encoding="utf-8"))
TESTS = PLAN["tests"]
HOST = "win11-ep01"
LABADMIN_SID = "S-1-5-21-1544536776-2019179273-1083978240-1000"  # labadmin on win11-ep01
RUN_KEY = "HKU\\" + LABADMIN_SID + "\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\"
STARTUP = "C:\\Users\\labadmin\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\"


def lab_event(test: dict):
    """The one event a test should make Windows log (the runner uses PowerShell cmdlets)."""
    method = test["method"]
    if method == "task":
        user_id = SYSTEM_SID if test["run_as"] == "system" else LABADMIN_SID
        xml = task_xml(test["execute"], test["arguments"], user_id=user_id, hidden=test["hidden"])
        return task_created(at=0, name="\\SOC-LAB-S3-" + test["id"], xml=xml, user="labadmin",
                            user_sid=LABADMIN_SID, host=HOST)
    if method == "registry":
        return registry_set(at=0, target_object=RUN_KEY + test["value_name"], details=test["value"],
                            image=POWERSHELL, host=HOST)
    if method == "startup":
        return file_created(at=0, path=STARTUP + test["file_name"], image=POWERSHELL, host=HOST)
    if method == "service":
        return service_7045(at=0, name=test["service_name"], image_path=test["image_path"], host=HOST)
    raise ValueError(f"unknown method {method}")


@pytest.fixture(scope="module")  # the Wazuh model is built once for this file
def tree():
    try:
        return wazuh_tree()[0]
    except FileNotFoundError as error:
        pytest.skip(str(error))


def last_rule(tree, event) -> int | None:
    """The rule Wazuh would alert with: the last rule on the model's path."""
    path = tree.evaluate(wazuh_fields(event))
    return path[-1] if path else None


def test_plan_is_complete_and_safe():
    ids = [test["id"] for test in TESTS]
    custom = {rule.rule_id: rule for rule in load_rules(CUSTOM_RULES_PATH)}

    assert len(ids) == len(set(ids))
    for test in TESTS:
        assert test["kind"] in ("attack-sim", "benign")
        assert test["method"] in ("task", "registry", "startup", "service")
        if test["kind"] == "benign":
            assert not test["python"] and test["wazuh_custom"] is None, test["id"]
        else:
            # Every expected custom rule exists and belongs to Scenario 3.
            assert "scenario_3" in custom[test["wazuh_custom"]].groups, test["id"]
        # Nothing the tests create can do harm: only markers, notepad or Defender's own tool.
        text = json.dumps(test).lower()  # .lower(): file names may use lower case
        assert PLAN["marker"].lower() in text or "mpcmdrun.exe" in text or "notepad.exe" in text, test["id"]


@pytest.mark.parametrize("test", TESTS, ids=lambda t: t["id"])
def test_python_engine_gives_the_planned_alerts(test):
    alerts = run_rules([lab_event(test)])

    assert {alert.rule_id: alert.base_severity for alert in alerts} == test["python"]


@pytest.mark.parametrize("test", TESTS, ids=lambda t: t["id"])
def test_wazuh_model_reaches_the_planned_rule(tree, test):
    rule_id = last_rule(tree, lab_event(test))
    custom = rule_id if rule_id in CUSTOM_ID_RANGE else None

    assert custom == test["wazuh_custom"]
    assert rule_id == test["wazuh_last"] or (test["wazuh_last"] is None and custom is None)
