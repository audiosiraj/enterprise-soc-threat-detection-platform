"""Response playbooks and dry-run automation (Phase 11).

Acceptance (project plan, Phase 11): the dry run produces the planned actions and audit
entries, and no real action is possible in dry-run.
"""

import ast
import copy
import json
from datetime import datetime, timezone

import pytest
import yaml
from fp_dataset import BASELINE_PATH, REVIEW_PATH
from scenario6_dataset import DATASET_PATH, POWERSHELL

import soc_engine.response
from soc_engine.falsepositives import build_baseline, load_allowlist
from soc_engine.parser import parse_file
from soc_engine.reports import build_report, investigate
from soc_engine.response import (
    ACTIONS,
    DEFAULT_AUDIT_LOG,
    DEFAULT_PLAYBOOK_DIR,
    MODE,
    SELECTORS,
    Approval,
    AuditLog,
    action_digest,
    approval_problem,
    dry_run,
    load_playbooks,
    parse_playbook,
    plan_response,
    verify_audit_log,
)
from soc_engine.response import __main__ as cli
from soc_engine.response.actions import addresses, is_service_account
from soc_engine.rules import ALL_RULES
from soc_engine.severity import DEFAULT_ENVIRONMENT_PATH, load_environment
from soc_engine.threatintel import load_feeds

ENVIRONMENT = load_environment(DEFAULT_ENVIRONMENT_PATH)
AT = datetime(2026, 1, 12, 14, 0, tzinfo=timezone.utc)
ATTACK_ID, CAROL_ID = "INC-20260112-bf6c1137", "INC-20260112-9d86472f"
FRANK_ID, WS11_ID, SCANNER_ID = "INC-20261109-f9c09bf1", "INC-20261109-9d3cf49c", "INC-20261109-25bf7948"
VALID_PLAYBOOK = {
    "id": "PB-900", "name": "Test", "source": "a test", "triggers": {"rules": ["PY-AUTH-001"]},
    "steps": [{"id": "S1", "do": "Look at the logs."}, {"id": "S2", "action": "block_ip", "for_each": "external_sources"}],
}


def reports_for(path, baseline=None) -> dict[str, dict]:
    investigations = investigate(list(parse_file(path)), ENVIRONMENT, load_allowlist(), baseline, load_feeds())
    return {item.incident.incident_id: build_report(item, ENVIRONMENT, [path.name]) for item in investigations}


def actions_of(plan) -> list[tuple[str, dict]]:
    return [(step.action, step.target) for step in plan.actions]


def entries_in(path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


@pytest.fixture(scope="module")
def scenario6():
    return reports_for(DATASET_PATH)


@pytest.fixture(scope="module")
def review_day():
    return reports_for(REVIEW_PATH, build_baseline(list(parse_file(BASELINE_PATH))))


@pytest.fixture(scope="module")
def attack_plan(scenario6):
    return plan_response(scenario6[ATTACK_ID])


# ---------------------------------------------------------------- playbooks and actions


def test_four_playbooks_load_and_cover_every_rule():
    playbooks = load_playbooks()
    assert [playbook.playbook_id for playbook in playbooks] == ["PB-001", "PB-002", "PB-003", "PB-004"]
    assert {rule for playbook in playbooks for rule in playbook.rules} == {rule.rule_id for rule in ALL_RULES}
    assert [playbook.playbook_id for playbook in playbooks if playbook.multi_stage] == ["PB-004"]
    assert all(playbook.source.startswith("PROJECT_SPEC Part 8") for playbook in playbooks)
    assert DEFAULT_PLAYBOOK_DIR.parts[-2:] == ("incident-response", "playbooks")


def test_every_action_says_what_it_changes_and_how_to_undo_it():
    assert [name for name, action in ACTIONS.items() if not action.destructive] == ["collect_evidence"]
    for action in ACTIONS.values():
        assert action.does and action.rollback
        assert any(fields == action.fields for fields in SELECTORS.values()), action.name
    assert [name for name, action in ACTIONS.items() if not action.reversible] == ["stop_process"]


@pytest.mark.parametrize("change, problem", [
    (lambda raw: raw.update(id="PB-1"), "test.yml: id must look like PB-001"),
    (lambda raw: raw.update(extra=1), "unknown setting(s) extra"),
    (lambda raw: raw.pop("source"), "missing source"),
    (lambda raw: raw.update(triggers={}), "triggers needs rules or multi_stage: true"),
    (lambda raw: raw["triggers"].update(rules=["PY-XXX-001"]), "unknown rule ID(s) PY-XXX-001"),
    (lambda raw: raw["triggers"].update(multi_stage="yes"), "triggers.multi_stage must be true or false"),
    (lambda raw: raw.update(steps=[]), "steps must be a non-empty list"),
    (lambda raw: raw["steps"].append({"id": "S1", "do": "Again."}), "step ids must be unique"),
    (lambda raw: raw["steps"][0].update(id="Step1"), "id must look like S1"),
    (lambda raw: raw["steps"][0].update(do="  "), "do must be text"),
    (lambda raw: raw["steps"][0].update(action="block_ip"), "either do (a manual step) or action"),
    (lambda raw: raw["steps"][0].update(for_each="accounts"), "for_each belongs to action steps"),
    (lambda raw: raw["steps"][1].update(action="format_disk"), "unknown action 'format_disk'"),
    (lambda raw: raw["steps"][1].update(for_each="everything"), "for_each must be one of"),
    (lambda raw: raw["steps"][1].update(for_each="incident_hosts"), "incident_hosts gives host, but block_ip needs ip"),
    (lambda raw: raw["steps"][1].update(if_rules="PY-AUTH-001"), "if_rules must be a list of rule IDs"),
])
def test_bad_playbooks_are_refused(change, problem):
    raw = copy.deepcopy(VALID_PLAYBOOK)
    change(raw)
    with pytest.raises(ValueError) as error:
        parse_playbook(raw, "test.yml")
    assert problem in str(error.value)


def test_a_playbook_folder_needs_playbooks_with_unique_ids(tmp_path):
    with pytest.raises(ValueError, match="no playbooks"):
        load_playbooks(tmp_path)
    for name in ("a.yml", "b.yml"):
        (tmp_path / name).write_text(yaml.safe_dump(VALID_PLAYBOOK), encoding="utf-8")
    with pytest.raises(ValueError, match="PB-900 is used twice"):
        load_playbooks(tmp_path)


def test_target_helpers():
    assert addresses("10.10.40.30:443, 198.51.100.77:443, cdn.example.net, -") == ["10.10.40.30", "198.51.100.77"]
    assert addresses(None) == []
    for account in ("NT AUTHORITY\\SYSTEM", "LOCAL SERVICE", "LAB\\WS01$", "-"):
        assert is_service_account(account), account
    assert not is_service_account("LAB\\bob")


# ---------------------------------------------------------------- planning


def test_the_multi_stage_attack_gets_every_playbook_and_one_action_per_target(attack_plan):
    assert attack_plan.playbooks == ("PB-001", "PB-002", "PB-003", "PB-004")
    assert actions_of(attack_plan) == [
        ("collect_evidence", {"host": "WS01.lab.local"}),  # planned once, though four playbooks ask for it
        ("block_ip", {"ip": "203.0.113.50"}),
        ("disable_account", {"user": "LAB\\bob"}),
        ("stop_process", {"host": "WS01.lab.local", "process": POWERSHELL, "process_id": "5400"}),
        ("disable_task", {"host": "WS01.lab.local", "task": "\\Updater"}),
        ("block_ip", {"ip": "203.0.113.80"}),
        ("isolate_host", {"host": "WS01.lab.local"}),
    ]
    assert [step.ref for step in attack_plan.actions] == [
        "PB-001/S3", "PB-001/S4", "PB-001/S5", "PB-002/S4", "PB-002/S5", "PB-003/S5", "PB-004/S5"]
    assert all(step.digest == action_digest(ATTACK_ID, step.action, step.target) for step in attack_plan.actions)
    refs = [step.ref for step in attack_plan.steps]
    assert "PB-003/S6" not in refs and "PB-001/S6" not in refs  # steps for rules that did not fire


def test_carols_run_key_gets_the_process_playbook_only(scenario6):
    plan = plan_response(scenario6[CAROL_ID])
    assert plan.playbooks == ("PB-002",)
    assert [action for action, _target in actions_of(plan)] == ["collect_evidence", "remove_autostart"]


def test_plans_respect_internal_addresses_service_accounts_and_the_false_positive_review(review_day):
    plans = {incident_id: plan_response(report) for incident_id, report in review_day.items()}

    # frank's guessed password came from an internal workstation: investigated, never blocked.
    assert actions_of(plans[FRANK_ID]) == [("collect_evidence", {"host": "FS01.lab.local"}),
                                            ("disable_account", {"user": "LAB\\frank"})]
    # WS11 reached an internal server and a new external address: only the external one is blocked.
    assert [target for action, target in actions_of(plans[WS11_ID]) if action == "block_ip"] == [{"ip": "198.51.100.77"}]
    for plan in plans.values():
        assert all("SYSTEM" not in json.dumps(target) for _action, target in actions_of(plan))
    assert (plans[SCANNER_ID].steps, plans[SCANNER_ID].playbooks) == ((), ())
    assert plans[SCANNER_ID].notes == ("An approved allowlist entry suppressed this incident: no response is planned.",)
    assert plans[FRANK_ID].notes[0].startswith("The false-positive review explains every alert")
    assert plans[WS11_ID].notes == ()


# ---------------------------------------------------------------- the dry run


def test_a_dry_run_produces_the_planned_actions_and_audit_entries(attack_plan, tmp_path):
    path = tmp_path / "audit.jsonl"
    outcomes = dry_run(attack_plan, [], "alice", AuditLog(path), AT)

    assert [(outcome.step.action, outcome.status) for outcome in outcomes if outcome.step.action] == [
        ("collect_evidence", "simulated"), ("block_ip", "blocked"), ("disable_account", "blocked"),
        ("stop_process", "blocked"), ("disable_task", "blocked"), ("block_ip", "blocked"), ("isolate_host", "blocked")]
    assert sum(outcome.status == "manual" for outcome in outcomes) == len(attack_plan.steps) - len(attack_plan.actions)
    entries = entries_in(path)
    assert [entry["event"] for entry in entries] == (
        ["dry_run_started", "action_simulated"] + ["action_blocked"] * 6 + ["dry_run_finished"])
    assert all((entry["mode"], entry["actor"], entry["incident_id"], entry["time"]) ==
               (MODE, "alice", ATTACK_ID, "2026-01-12T14:00:00Z") for entry in entries)
    assert entries[1]["approval"] == "not needed: read-only"
    assert (entries[-1]["simulated"], entries[-1]["blocked"]) == (1, 6)
    assert verify_audit_log(path) == []


def test_approvals_need_another_person_the_exact_action_and_a_reason(attack_plan, tmp_path):
    steps = {step.ref: step for step in attack_plan.actions}
    approvals = [
        Approval(steps["PB-003/S5"].digest, "dana", "C2 address confirmed: threat intel and beaconing."),
        Approval(steps["PB-004/S5"].digest, "Dana", "P1 multi-stage attack in progress on WS01."),
        Approval(steps["PB-002/S4"].digest, "ALICE", "I am sure this process is malicious."),
        Approval(steps["PB-001/S5"].digest, "AI assistant", "The assistant recommends it."),
        Approval(steps["PB-001/S4"].digest, "erin", "ok"),
        Approval(action_digest(CAROL_ID, "isolate_host", {"host": "WS01.lab.local"}), "dana", "Another incident."),
    ]
    path = tmp_path / "audit.jsonl"
    outcomes = dry_run(attack_plan, approvals, "alice", AuditLog(path), AT)

    assert {outcome.step.ref: (outcome.status, outcome.approver) for outcome in outcomes if outcome.step.action} == {
        "PB-001/S3": ("simulated", None), "PB-001/S4": ("blocked", None), "PB-001/S5": ("blocked", None),
        "PB-002/S4": ("blocked", None), "PB-002/S5": ("blocked", None), "PB-003/S5": ("simulated", "dana"),
        "PB-004/S5": ("simulated", "Dana")}
    entries = entries_in(path)
    assert [(entry["step"], entry["problem"]) for entry in entries if entry["event"] == "approval_refused"] == [
        ("PB-001/S4", "the reason is missing or too short"),
        ("PB-001/S5", "AI assistant is not a person: only a person approves an action"),
        ("PB-002/S4", "ALICE requested this run and cannot also approve it (separation of duties)"),
    ]
    assert [entry["digest"] for entry in entries if entry["event"] == "approval_unused"] == [approvals[-1].digest]
    simulated = [entry for entry in entries if entry["event"] == "action_simulated" and "approver" in entry]
    assert [(entry["approver"], entry["reason"]) for entry in simulated] == [
        ("dana", approvals[0].reason), ("Dana", approvals[1].reason)]
    rollback = next(entry for entry in entries if entry["event"] == "rollback_planned")["steps"]
    assert rollback == ["PB-004/S5 isolate_host: end the isolation of WS01.lab.local",
                        "PB-003/S5 block_ip: delete the firewall rule that blocks 203.0.113.80"]


def test_an_irreversible_action_is_marked_in_the_rollback_plan(attack_plan, tmp_path):
    stop = next(step for step in attack_plan.actions if step.action == "stop_process")
    dry_run(attack_plan, [Approval(stop.digest, "dana", "Beaconing process; memory already captured.")],
            "alice", AuditLog(tmp_path / "audit.jsonl"), AT)
    rollback = next(entry for entry in entries_in(tmp_path / "audit.jsonl") if entry["event"] == "rollback_planned")
    assert rollback["steps"] == ["PB-002/S4 stop_process: a stopped process cannot be resumed: if it was "
                                 "legitimate, start the program again (NOT reversible)"]


@pytest.mark.parametrize("requested_by", ["", "  ", "engine", "AI assistant"])
def test_a_dry_run_needs_a_person_to_request_it(attack_plan, tmp_path, requested_by):
    with pytest.raises(ValueError, match="needs the name of the person"):
        dry_run(attack_plan, [], requested_by, AuditLog(tmp_path / "audit.jsonl"), AT)
    assert not (tmp_path / "audit.jsonl").exists()  # refused before anything was written


def test_approval_rules():
    assert approval_problem(Approval("x", "dana", "Confirmed by the IR lead."), "alice") is None
    assert approval_problem(Approval("x", " ", "Confirmed by the IR lead."), "alice") == "no approver is named"
    assert "not a person" in approval_problem(Approval("x", "System", "Confirmed by the IR lead."), "alice")


# ---------------------------------------------------------------- the audit log


def test_the_audit_log_shows_changed_removed_and_reordered_entries(attack_plan, tmp_path):
    path = tmp_path / "audit.jsonl"
    dry_run(attack_plan, [], "alice", AuditLog(path), AT)
    lines = path.read_text(encoding="utf-8").splitlines()

    def problems_after(new_lines: list[str]) -> list[str]:
        path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
        return verify_audit_log(path)

    changed = lines.copy()
    changed[2] = changed[2].replace("action_blocked", "action_simulated")
    assert problems_after(changed) == ["line 3: changed after it was written"]
    assert problems_after(lines[:2] + lines[3:]) == [
        "line 3: entry number 4, expected 3 (an entry is missing or out of order)",
        "line 3: does not follow the entry before it (removed, added or reordered)"]
    assert problems_after([lines[0], lines[2], lines[1], *lines[3:]])[0].startswith("line 2: entry number 3")
    assert problems_after(lines[:-1]) == []  # cutting off the newest entries needs the last hash kept elsewhere
    problems_after(changed)
    with pytest.raises(ValueError, match="is damaged"):
        AuditLog(path)  # never appends to a damaged log


def test_the_response_package_cannot_touch_a_system():
    """No module imports anything that runs programs, opens connections or edits the registry,
    and no module writes or deletes files, except the audit log, which is only appended to."""
    allowed = {"argparse", "ast", "collections.abc", "dataclasses", "datetime", "hashlib", "ipaddress", "json",
               "pathlib", "re", "sys", "yaml"}
    forbidden_calls = {"write_text", "write_bytes", "unlink", "rmdir", "rename", "chmod", "system", "popen",
                       "kill", "terminate", "eval", "exec", "__import__"}
    for path in sorted(Path_of_package().glob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            else:
                names = []
            for name in names:
                assert name in allowed or name.startswith("soc_engine."), f"{path.name} imports {name}"
            if isinstance(node, ast.Call):
                called = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
                assert called not in forbidden_calls, f"{path.name} calls {called}"
                if called == "open":  # only reading, or appending to the audit log
                    modes = [arg.value for arg in node.args if isinstance(arg, ast.Constant)]
                    assert modes in ([], ["a"]), f"{path.name} opens a file with mode {modes}"
    assert MODE == "dry-run"


def Path_of_package():
    from pathlib import Path

    return Path(soc_engine.response.__file__).parent


# ---------------------------------------------------------------- CLI


def test_cli_dry_run_applies_approvals_and_verify_finds_tampering(tmp_path, capsys, attack_plan):
    log = tmp_path / "audit.jsonl"
    run = ["dry-run", str(DATASET_PATH), "--requested-by", "alice", "--audit-log", str(log),
           "--at", "2026-01-12T14:00:00Z"]
    assert cli.main(run) == 0
    output = capsys.readouterr().out
    assert output.startswith("DRY RUN: nothing on any system is changed. Requested by alice.")
    assert output.count("  blocked    ") == 7  # six in the attack, one (the Run key) for carol
    assert f"({len(entries_in(log))} entries; last hash {entries_in(log)[-1]['hash']})" in output

    isolate = next(step for step in attack_plan.actions if step.action == "isolate_host")
    approvals = tmp_path / "approvals.yml"
    approvals.write_text(yaml.safe_dump({"approvals": [
        {"action": isolate.digest, "approver": "dana", "reason": "P1 multi-stage attack: isolate now."}]}),
        encoding="utf-8")
    assert cli.main([*run, "--approvals", str(approvals), "--incident", ATTACK_ID]) == 0
    output = capsys.readouterr().out
    assert (f"simulated  PB-004/S5 [{isolate.digest}] would isolate WS01.lab.local from the network, keeping "
            "only the SOC's management connection (approved by dana)") in output
    assert "rollback plan (newest first):\n    PB-004/S5 isolate_host: end the isolation of WS01.lab.local" in output

    assert cli.main(["verify", "--audit-log", str(log)]) == 0
    assert "hash chain intact" in capsys.readouterr().out
    lines = log.read_text(encoding="utf-8").splitlines()
    lines[1] = lines[1].replace("alice", "mallory")
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert cli.main(["verify", "--audit-log", str(log)]) == 1
    assert "line 2: changed after it was written" in capsys.readouterr().out
    assert cli.main(run) == 1
    assert "is damaged" in capsys.readouterr().err


def test_cli_lists_playbooks_and_rejects_bad_input(tmp_path, capsys):
    assert cli.main(["playbooks"]) == 0
    listed = [line.split()[0] for line in capsys.readouterr().out.splitlines() if line.startswith("PB-")]
    assert listed == ["PB-001", "PB-002", "PB-003", "PB-004"]

    with pytest.raises(SystemExit):  # argparse: --requested-by is required
        cli.main(["dry-run", str(DATASET_PATH)])
    run = ["dry-run", str(DATASET_PATH), "--requested-by", "alice", "--audit-log", str(tmp_path / "audit.jsonl")]
    assert cli.main([*run, "--incident", "INC-20990101-00000000"]) == 1
    assert "no incident INC-20990101-00000000" in capsys.readouterr().err
    bad = tmp_path / "bad.yml"
    bad.write_text("approvals: [{action: x}]\n", encoding="utf-8")
    assert cli.main([*run, "--approvals", str(bad)]) == 1
    assert "approval 1 needs exactly action, approver, reason" in capsys.readouterr().err
    assert DEFAULT_AUDIT_LOG.parts[-3:] == ("incident-response", "audit", "audit-log.jsonl")  # git-ignored
