"""Offline check of the Scenario 4 (network) lab plan, scenarios/network-investigation/s4-tests.json.

Builds the Sysmon 3 and 22 events each planned test should make win11-ep01 log, then checks
that the Python engine and the Wazuh model give the result the plan expects. The Wazuh model
never matches stateful rules such as 100145 (port scan); only the live run can test those.
"""

import ipaddress
import json
from pathlib import Path

import pytest
from builders import connection, dns_query

from soc_engine.rules import run_rules
from soc_engine.rulesets.register import wazuh_tree
from soc_engine.rulesets.wazuh import wazuh_fields

PLAN = json.loads(
    (Path(__file__).resolve().parents[2] / "scenarios" / "network-investigation" / "s4-tests.json")
    .read_text(encoding="utf-8")
)
IMAGES = {
    "cscript": r"C:\Windows\System32\cscript.exe",
    "powershell": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
}
ENDPOINT_IP = "10.10.10.20"
RUN_TESTS = [test for test in PLAN["tests"] if test["kind"] != "setup"]


def lab_events(test: dict, pid: int = 4100) -> list:
    """The Sysmon events one test should produce, all from one process (one pid)."""
    events = []
    for item in test.get("connections", []):
        for n in range(item["count"]):
            port = item["port"] + n if item["count"] > 1 and item["gap"] < 1 else item["port"]
            events.append(connection(at=n * item["gap"], dst_ip=item["ip"], dst_port=port,
                                     image=IMAGES[item["image"]], guid=f"{{lab-{pid}}}", pid=pid,
                                     src_ip=ENDPOINT_IP, host="win11-ep01"))
    for item in test.get("dns", []):
        events.append(dns_query(at=0, name=item["name"], image=IMAGES[item["image"]],
                                guid=f"{{lab-{pid}}}", pid=pid, host="win11-ep01"))
    return events


# A fixture is set up once by pytest and handed to every test that names it as a parameter.
@pytest.fixture(scope="module")
def tree():
    try:
        return wazuh_tree()[0]
    except FileNotFoundError as missing:
        pytest.skip(str(missing))


def test_plan_stays_inside_the_lab():
    lab = ipaddress.ip_network("10.10.10.0/24")
    test_net_3 = ipaddress.ip_network("203.0.113.0/24")  # RFC 5737: documentation only
    for test in RUN_TESTS:
        for item in test.get("connections", []):
            address = ipaddress.ip_address(item["ip"])
            assert address in lab or address in test_net_3, (test["id"], item["ip"])
        for item in test.get("dns", []):
            # RFC 2606 reserved TLDs never resolve. (.invalid is answered locally by Windows'
            # resolver without sending a query, so Sysmon logs no event 22 for it.)
            assert item["name"].endswith((".invalid", ".example")), item["name"]
    assert {"N1", "N2", "N3", "N4", "N5", "N6", "B1"} <= {test["id"] for test in RUN_TESTS}
    assert any(test["kind"] == "benign" for test in RUN_TESTS)


@pytest.mark.parametrize("test", RUN_TESTS, ids=lambda test: test["id"])
def test_python_engine_gives_the_planned_alerts(test):
    alerts = run_rules(lab_events(test))
    assert {alert.rule_id: alert.base_severity for alert in alerts} == test["python"]


@pytest.mark.parametrize("test", RUN_TESTS, ids=lambda test: test["id"])
def test_wazuh_model_reaches_the_planned_rule(tree, test):
    finals = {tree.evaluate(wazuh_fields(event))[-1] for event in lab_events(test)}
    assert finals == {test["wazuh_model"]}


def test_scan_threshold_separates_n6_from_b1():
    by_id = {test["id"]: test for test in RUN_TESTS}
    assert "PY-NET-003" in {a.rule_id for a in run_rules(lab_events(by_id["N6"]))}
    assert "PY-NET-003" not in {a.rule_id for a in run_rules(lab_events(by_id["B1"]))}
