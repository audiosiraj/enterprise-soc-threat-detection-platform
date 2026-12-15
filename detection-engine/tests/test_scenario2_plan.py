"""Scenario 2 test plan (scenarios/powershell/s2-tests.json), checked offline before the lab run.

The lab script s2-run-tests.ps1 runs each test as a new powershell.exe process. Here the same
plan is turned into the events Windows should log for it (Sysmon 1, Security 4688, PowerShell
4104), and both engines must give the result the plan expects. If a rule or the plan changes,
these tests show it before the live run. Nothing here runs PowerShell.
"""

import base64
import json
import re
from pathlib import Path

import pytest
from builders import CMD, POWERSHELL, process, process_4688, script_block

from soc_engine.rules import run_rules
from soc_engine.rulesets.register import wazuh_tree
from soc_engine.rulesets.wazuh import CUSTOM_ID_RANGE, CUSTOM_RULES_PATH, load_rules, wazuh_fields

SCENARIO_DIR = Path(__file__).resolve().parents[2] / "scenarios" / "powershell"
PLAN = json.loads((SCENARIO_DIR / "s2-tests.json").read_text(encoding="utf-8"))
TESTS = PLAN["tests"]
HOST = "win11-ep01"


def fill(text: str, test: dict) -> str:
    """Put the real values where the plan has placeholders, as s2-run-tests.ps1 does."""
    text = text.replace("{PAYLOAD_URL}", PLAN["payload_url"])
    if text == "{ENCODED}":  # -EncodedCommand takes Base64 of UTF-16LE text
        text = base64.b64encode(test["encode"].encode("utf-16-le")).decode("ascii")
    return text


def command_line(test: dict) -> str:
    """The command line Windows records: arguments with spaces are wrapped in double quotes."""
    words = [fill(arg, test) for arg in test["args"]]
    quoted = [f'"{word}"' if any(c.isspace() for c in word) else word for word in words]
    return " ".join([f'"{POWERSHELL}"', *quoted])


def lab_events(test: dict) -> tuple[list, list]:
    """(process-start events, script-block events) one test should produce on the endpoint."""
    line = command_line(test)
    parent = CMD if test["parent"] == "cmd" else POWERSHELL  # the runner script is powershell.exe
    starts = [
        process(at=0, image=POWERSHELL, command_line=line, parent_image=parent,
                user="labadmin", host=HOST),
        process_4688(at=0, image=POWERSHELL, command_line=line, parent_image=parent,
                     user="labadmin", host=HOST),
    ]
    blocks = [script_block(at=1, text=fill(text, test), host=HOST) for text in test["script_blocks"]]
    return starts, blocks


def payload_text(test: dict) -> str:
    """Everything a test runs, with Base64 literals decoded, to look for the marker."""
    text = test.get("encode", "") + " ".join(test["script_blocks"])
    for literal in re.findall(r"FromBase64String\('([A-Za-z0-9+/=]+)'\)", text):
        text += " " + base64.b64decode(literal).decode("utf-8")
    return text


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


def custom_rule_reached(tree, event) -> int | None:
    """The last rule on the Wazuh model's path if it is one of ours, else None."""
    rule_id = last_rule(tree, event)
    return rule_id if rule_id in CUSTOM_ID_RANGE else None


def test_plan_is_complete_and_safe():
    ids = [test["id"] for test in TESTS]
    custom_ids = {rule.rule_id for rule in load_rules(CUSTOM_RULES_PATH)}

    assert len(ids) == len(set(ids))
    assert {test["parent"] for test in TESTS} <= {"powershell", "cmd"}
    assert PLAN["payload_url"].startswith("http://10.10.10.10:")  # lab network only
    for test in TESTS:
        assert test["kind"] in ("attack-sim", "benign")
        assert len(test["script_blocks"]) == len(test["wazuh_script_blocks"])
        assert len(test["script_blocks"]) == len(test["wazuh_script_blocks_last"])
        expected = [test["wazuh_process"], *test["wazuh_script_blocks"]]
        assert all(rule_id is None or rule_id in custom_ids for rule_id in expected)
        if test["kind"] == "benign":
            assert not test["python"] and not any(expected), test["id"]
        # Every payload only prints the marker (T2's comes from s2-hello.ps1, checked below).
        payload = payload_text(test)
        assert PLAN["marker"] in payload or "{PAYLOAD_URL}" in payload, test["id"]


@pytest.mark.parametrize("test", TESTS, ids=lambda t: t["id"])
def test_python_engine_gives_the_planned_alerts(test):
    starts, blocks = lab_events(test)

    fired = sorted({alert.rule_id for alert in run_rules(starts + blocks)})

    assert fired == sorted(test["python"])


@pytest.mark.parametrize("test", TESTS, ids=lambda t: t["id"])
def test_wazuh_model_reaches_the_planned_rules(tree, test):
    starts, blocks = lab_events(test)

    assert custom_rule_reached(tree, starts[0]) == test["wazuh_process"]  # Sysmon 1
    assert [custom_rule_reached(tree, block) for block in blocks] == test["wazuh_script_blocks"]


@pytest.mark.parametrize("test", TESTS, ids=lambda t: t["id"])
def test_wazuh_model_alert_including_built_in_rules(tree, test):
    # What the analyst sees in Wazuh: a built-in rule can be tried before ours. In T1 the
    # built-in 92057 (level 12) takes the encoded command because the parent is powershell.exe.
    starts, blocks = lab_events(test)

    assert last_rule(tree, starts[0]) == test["wazuh_process_last"]
    assert [last_rule(tree, block) for block in blocks] == test["wazuh_script_blocks_last"]


def test_downloaded_payload_is_quiet(tree):
    # When T2's cradle runs the payload, 4104 logs the payload's own text too.
    text = (SCENARIO_DIR / "s2-hello.ps1").read_text(encoding="utf-8")
    block = script_block(at=0, text=text, host=HOST)

    assert PLAN["marker"] in text
    assert run_rules([block]) == []
    assert custom_rule_reached(tree, block) is None
