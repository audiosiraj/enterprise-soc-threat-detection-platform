"""False-positive analyser (Phase 8): allowlist, baseline, per-incident decisions, tuning records,
fixtures and CLI. The benign cases come from tests/fp_dataset.py (a known-good week and a review
day) and from the builders; scenario 6 and the public datasets prove real attacks stay visible."""

import dataclasses
import hashlib
import json
import re
from datetime import date, datetime, timedelta

import pytest
import yaml
from builders import (
    C2_IP, DOMAIN_SID, EXPLORER, POWERSHELL, WORKSTATION_IP, connection, dns_query, failed_logon,
    file_created, group_change, logon, only, process, registry_set, script_block, service_4697,
    service_7045, task_created, task_xml, user_created,
)
from fp_dataset import BASELINE_PATH, FS01, REVIEW_PATH, WS11, WS12, WS13, render
from rule_samples import SAMPLES
from scenario6_dataset import DATASET_PATH
from scenario6_dataset import T0 as SCENARIO6_T0

from soc_engine.datasets import MANIFEST
from soc_engine.falsepositives import (
    Allowlist,
    Fact,
    analyse,
    build_baseline,
    check_alert,
    load_allowlist,
    load_baseline,
    load_tuning_records,
    review_alert,
    save_baseline,
)
from soc_engine.falsepositives import __main__ as cli
from soc_engine.falsepositives.allowlist import ENTITY_NAMES, PER_OCCURRENCE, read_entry, value_matches
from soc_engine.falsepositives.baseline import event_facts
from soc_engine.parser import parse_file
from soc_engine.rules import ALL_RULES, run_rules
from soc_engine.rules.authentication import BruteForce
from soc_engine.rules.network import InterpreterNetworkActivity
from soc_engine.severity import DEFAULT_ENVIRONMENT_PATH, assess_incident, load_environment

ALLOWLIST = load_allowlist()
RULES = {rule.rule_id: rule for rule in ALL_RULES}
PS = POWERSHELL.lower()
GOOD_ENTRY = {
    "id": "AL-101",
    "rules": ["PY-NET-003"],
    "match": {"src_ip": "10.10.40.5"},
    "action": "suppress",
    "justification": "The approved scanner scans the server network every month.",
    "owner": "soc-team-lead",
    "created": date(2026, 11, 1),
    "expires": date(2027, 4, 30),
}


# ---------------------------------------------------------------- shared data


@pytest.fixture(scope="module")
def baseline():
    return build_baseline(parse_file(BASELINE_PATH), [BASELINE_PATH.name])


@pytest.fixture(scope="module")
def day_events():
    return list(parse_file(REVIEW_PATH))


@pytest.fixture(scope="module")
def day_alerts(day_events):
    return run_rules(day_events)


@pytest.fixture(scope="module")
def review_day(day_events, day_alerts, baseline):
    return analyse(day_alerts, day_events, ALLOWLIST, baseline)


def find(reviews, rule_id, host):
    """The incident review whose alerts include `rule_id` on `host`."""
    return only([review for review in reviews
                 if any(alert.rule_id == rule_id and alert.host == host for alert in review.incident.alerts)])


def entry(**changes):
    return read_entry({**GOOD_ENTRY, **changes}, "test entry")


def write_allowlist(tmp_path, *entries):
    path = tmp_path / "allowlist.yml"
    path.write_text(yaml.safe_dump({"entries": list(entries)}), encoding="utf-8")
    return path


# ---------------------------------------------------------------- allowlist


def test_sample_allowlist_entries_are_complete():
    assert [item.entry_id for item in ALLOWLIST.entries] == ["AL-001", "AL-002"]
    for item in ALLOWLIST.entries:
        assert item.justification.endswith(".") and item.owner and item.reference
        assert timedelta(0) <= item.expires - item.created <= timedelta(days=365)


@pytest.mark.parametrize(
    ("change", "problem"),
    [
        ({"id": "AL-1"}, "id 'AL-1' must look like AL-001"),
        ({"rules": ["PY-XXX-999"]}, "unknown rule PY-XXX-999"),
        ({"rules": "PY-NET-003"}, "rules must be a list of rule IDs"),
        ({"action": "ignore"}, "action must be one of downscore, suppress"),
        ({"justification": "known tool"}, "the justification must explain why"),
        ({"match": {"logon_id": "0x3e7"}}, "logon_id changes every time"),
        ({"match": {"src-ip": "10.10.40.5"}}, "unknown entity 'src-ip'"),
        ({"match": {"host": "*"}}, "'*' matches everything"),
        ({"match": {"src_ip": "10.10.40.300"}}, "'10.10.40.300' is not an IP address or network"),
        ({"match": {"src_ip": "10.0.0.0/8"}}, "10.0.0.0/8 is too broad"),
        ({"match": {}}, "missing match"),
        ({"match": ["src_ip"]}, "match must map entity names to values"),
        ({"expires": date(2026, 10, 1)}, "expires (2026-10-01) is before created (2026-11-01)"),
        ({"expires": date(2027, 12, 1)}, "an entry may last at most 365 days"),
        ({"created": "first of November"}, "created must be a date (YYYY-MM-DD)"),
        ({"created": datetime(2026, 11, 1, 9, 0)}, "created must be a date (YYYY-MM-DD) without a time"),
        ({"owner": None}, "missing owner"),
        ({"colour": "red"}, "unknown setting colour"),
    ],
)
def test_invalid_allowlist_entries_are_refused(tmp_path, change, problem):
    path = write_allowlist(tmp_path, {**GOOD_ENTRY, **change})

    with pytest.raises(ValueError, match=re.escape(problem)):
        load_allowlist(path)


def test_allowlist_file_shape_and_duplicate_ids_are_checked(tmp_path):
    shapeless = tmp_path / "list.yml"
    shapeless.write_text("- AL-001\n", encoding="utf-8")

    with pytest.raises(ValueError, match="must hold one setting, entries"):
        load_allowlist(shapeless)
    with pytest.raises(ValueError, match="AL-101 is used twice"):
        load_allowlist(write_allowlist(tmp_path, GOOD_ENTRY, GOOD_ENTRY))
    with pytest.raises(ValueError, match="entry 1: must be a set of settings"):
        load_allowlist(write_allowlist(tmp_path, "AL-101"))
    assert load_allowlist(write_allowlist(tmp_path)).entries == ()


@pytest.mark.parametrize(
    ("name", "pattern", "value", "expected"),
    [
        ("host", "ws1?.LAB.local", "WS12.lab.local", True),
        ("host", "ws1?.lab.local", "WS120.lab.local", False),
        ("user", "lab\\it*", "LAB\\itadmin", True),
        ("process", "*\\labinventory\\*", "C:\\Program Files\\LabInventory\\agent.exe", True),
        ("src_ip", "10.10.40.0/24", "10.10.40.5", True),
        ("src_ip", "10.10.40.5", "10.10.40.6", False),
        ("dst_ip", "2001:db8::/64", "10.10.40.5", False),  # an IPv4 address is never in an IPv6 network
        ("src_ip", "10.10.40.5", "WS13", False),  # not an address
        ("host", "ws12.lab.local", None, False),  # the alert has no such entity
    ],
)
def test_matching_is_case_insensitive_with_wildcards_and_networks(name, pattern, value, expected):
    assert value_matches(name, pattern, value) is expected


def test_an_entry_needs_its_rule_and_every_condition(day_alerts):
    scan = only([alert for alert in day_alerts if alert.rule_id == "PY-NET-003"])

    assert entry().matches(scan)
    assert entry(match={"src_ip": "10.10.40.5", "host": FS01.lower()}).matches(scan)
    assert not entry(match={"src_ip": "10.10.40.5", "host": WS11}).matches(scan)
    assert not entry(rules=["PY-NET-001"]).matches(scan)


def test_allowlist_knows_every_entity_the_rules_emit(day_alerts):
    alerts = [alert for sample in SAMPLES for alert in run_rules(sample.events)]
    alerts += run_rules(parse_file(DATASET_PATH)) + list(day_alerts)

    assert {alert.rule_id for alert in alerts} == set(RULES)  # every rule is represented
    assert {name for alert in alerts for name in alert.entities} <= ENTITY_NAMES | PER_OCCURRENCE
    assert not ENTITY_NAMES & PER_OCCURRENCE


@pytest.mark.parametrize(
    ("created", "expires", "action", "note"),
    [
        (date(2026, 11, 1), date(2026, 11, 9), "suppress", None),  # the last valid day
        (date(2026, 1, 1), date(2026, 11, 8), "keep", "allowlist AL-101 matches but expired on 2026-11-08"),
        (date(2026, 11, 10), date(2026, 12, 31), "keep", "allowlist AL-101 matches but applies only from 2026-11-10"),
    ],
)
def test_entry_dates_are_judged_on_the_day_of_the_activity(day_alerts, created, expires, action, note):
    scan = only([alert for alert in day_alerts if alert.rule_id == "PY-NET-003"])  # 9 November 2026
    allowlist = Allowlist((entry(created=created, expires=expires),))

    review = review_alert(scan, allowlist)

    assert review.action == action
    assert review.notes == ((f"{note}: not applied",) if note else ())
    assert allowlist.expired(date(2026, 12, 7)) == ([] if expires == date(2026, 12, 31) else list(allowlist.entries))


def test_the_strongest_matching_entry_wins_and_every_reason_is_kept(day_alerts):
    scan = only([alert for alert in day_alerts if alert.rule_id == "PY-NET-003"])
    allowlist = Allowlist((entry(id="AL-101", action="downscore"), entry(id="AL-102")))

    review = review_alert(scan, allowlist)

    assert review.action == "suppress"
    assert [reason.split(" (")[0] for reason in review.reasons] == ["allowlist AL-101", "allowlist AL-102"]


# ---------------------------------------------------------------- baseline facts


@pytest.mark.parametrize(
    ("event", "expected"),
    [
        (logon(at=0, user="Bob", src_ip=WORKSTATION_IP), [Fact("logon", "bob", WORKSTATION_IP)]),
        # a failure is compared with successful logons of the same account from the same source
        (failed_logon(at=0, user="bob", src_ip=WORKSTATION_IP), [Fact("logon", "bob", WORKSTATION_IP)]),
        (process(at=0, image=POWERSHELL, command_line="powershell.exe -NoProfile -File C:\\Tools\\Run.ps1"),
         [Fact("process", EXPLORER.lower(), PS), Fact("command", PS, "powershell.exe -NoProfile -File C:\\Tools\\Run.ps1")]),
        (script_block(at=0, text="Get-Date", path="C:\\Tools\\Run.ps1"),
         [Fact("script", "c:\\tools\\run.ps1", hashlib.sha256(b"Get-Date").hexdigest()[:16])]),
        (task_created(at=0, name="\\Backup", xml=task_xml("C:\\Tools\\backup.exe", "/quiet")),
         [Fact("task", "\\backup", "c:\\tools\\backup.exe /quiet")]),
        (service_7045(at=0, name="BackupSvc", image_path="C:\\Tools\\backup.exe"),
         [Fact("service", "backupsvc", "c:\\tools\\backup.exe")]),
        (service_4697(at=0, name="BackupSvc", file_name="C:\\Tools\\backup.exe"),
         [Fact("service", "backupsvc", "c:\\tools\\backup.exe")]),
        (registry_set(at=0, target_object="HKLM\\Software\\Run\\Tool", details="C:\\Tools\\Tool.exe"),
         [Fact("autostart", "hklm\\software\\run\\tool", "C:\\Tools\\Tool.exe")]),
        (file_created(at=0, path="C:\\Temp\\Notes.txt"),
         [Fact("file", "c:\\windows\\system32\\cmd.exe", "c:\\temp\\notes.txt")]),
        (connection(at=0, dst_ip=C2_IP, dst_port=443), [Fact("connection", PS, "203.0.113.80:443")]),
        (dns_query(at=0, name="Example.COM"), [Fact("dns", PS, "example.com")]),
        (group_change(at=0, member_sid=DOMAIN_SID + "-1199"), [Fact("group", "alice", "administrators")]),
        (user_created(at=0, user="eve", sid=DOMAIN_SID + "-1199"), []),  # a new account is never "normal"
    ],
)
def test_each_kind_of_event_gives_its_behaviour(event, expected):
    assert event_facts(event) == expected


def test_baseline_counts_hosts_and_skips_failed_logons():
    built = build_baseline([
        logon(at=0, src_ip=WORKSTATION_IP),
        logon(at=60, src_ip=WORKSTATION_IP, host="WS02.lab.local"),
        failed_logon(at=120, user="carol", src_ip=WORKSTATION_IP),
    ])

    assert list(built.facts) == [Fact("logon", "bob", WORKSTATION_IP)]  # carol's failure is not "normal"
    seen = built.facts[Fact("logon", "bob", WORKSTATION_IP)]
    assert (seen.count, seen.hosts, seen.describe()) == (2, ("ws01.lab.local", "ws02.lab.local"), "2 times on 2 hosts")
    assert built.event_count == 3 and dict(built.rule_hits) == {}
    with pytest.raises(ValueError, match="needs events"):
        build_baseline([])


def test_baseline_checks_say_what_was_seen_before():
    built = build_baseline([logon(at=-86400 + 60 * n, src_ip=WORKSTATION_IP) for n in range(3)]
                           + [connection(at=-80000, dst_ip="10.10.10.11", dst_port=389)])
    stale_device = only(BruteForce().detect([failed_logon(at=s, src_ip=WORKSTATION_IP) for s in range(0, 60, 10)]))
    attacker = only(BruteForce().detect([failed_logon(at=s) for s in range(0, 60, 10)]))  # from 203.0.113.50
    mixed = only(InterpreterNetworkActivity().detect([
        connection(at=0, dst_ip="10.10.10.11", dst_port=389), connection(at=5, dst_ip=C2_IP, dst_port=443)]))
    new_account = dataclasses.replace(stale_device, evidence=(user_created(at=0, user="eve", sid=DOMAIN_SID + "-1199"),))

    established = check_alert(stale_device, built)
    assert established.status == "established"
    assert f"bob logged on from {WORKSTATION_IP} (3 times on 1 host)" in established.note
    assert check_alert(attacker, built).status == "new"
    partly = check_alert(mixed, built)
    assert partly.status == "partly seen"
    assert partly.unseen == (Fact("connection", PS, "203.0.113.80:443"),)
    assert check_alert(new_account, built).status == "not comparable"


def test_a_baseline_that_contains_the_activity_is_not_used():
    events = list(parse_file(DATASET_PATH))
    poisoned = build_baseline(events)  # the attack itself is inside the "known-good" period

    reviews = analyse(run_rules(events), events, Allowlist(), poisoned)

    assert {review.outcome for review in reviews} == {"kept"}
    for review in reviews:
        for alert_review in review.reviews:
            assert alert_review.notes[0].startswith(f"baseline {poisoned.period} not used")


def test_baseline_survives_save_and_load(tmp_path, baseline):
    path = save_baseline(baseline, tmp_path / "folder" / "baseline.json")
    loaded = load_baseline(path)

    assert dict(loaded.facts) == dict(baseline.facts)
    assert dict(loaded.rule_hits) == dict(baseline.rule_hits) == {"PY-NET-002": 15, "PY-PS-001": 15}
    assert (loaded.start, loaded.end, loaded.event_count, loaded.sources) == (
        baseline.start, baseline.end, 45, ("fp_baseline_week.jsonl",))
    assert b"\r\n" not in path.read_bytes()


@pytest.mark.parametrize(
    ("text", "problem"),
    [
        ("not json", "not a valid baseline file"),
        ('{"format": "other/1"}', "format is 'other/1', expected 'soc-engine-baseline/1'"),
        ('{"format": "soc-engine-baseline/1"}', "not a valid baseline file ('facts')"),
        ('{"format": "soc-engine-baseline/1", "facts": [{"kind": "smell", "subject": "a", "detail": "b", '
         '"count": 1, "hosts": []}]}', "unknown fact kind smell"),
    ],
)
def test_invalid_baseline_files_are_refused(tmp_path, text, problem):
    path = tmp_path / "baseline.json"
    path.write_text(text, encoding="utf-8")

    with pytest.raises(ValueError, match=re.escape(problem)):
        load_baseline(path)


# ---------------------------------------------------------------- the review day


def test_false_positives_are_suppressed_or_down_scored_with_a_recorded_reason(review_day):
    outcomes = {(review.incident.alerts[0].rule_id, review.incident.alerts[0].host): review.outcome
                for review in review_day}

    assert outcomes == {
        ("PY-AUTH-001", FS01): "downscored",  # frank's PC with an old password
        ("PY-PS-001", WS11): "kept",  # the agent, plus a destination never seen before
        ("PY-PS-001", WS12): "downscored",  # the inventory agent, as every day
        ("PY-PS-001", WS13): "downscored",
        ("PY-ACCT-001", WS12): "downscored",  # approved change, allowlist AL-002
        ("PY-NET-003", FS01): "suppressed",  # approved scanner, allowlist AL-001
    }
    for review in review_day:
        for alert_review in review.reviews:
            assert bool(alert_review.reasons) == (alert_review.action != "keep")  # no decision without a reason


def test_each_benign_case_names_its_evidence(review_day):
    frank = find(review_day, "PY-AUTH-001", FS01)
    admin = find(review_day, "PY-ACCT-001", WS12)
    scan = find(review_day, "PY-NET-003", FS01)
    agent = find(review_day, "PY-PS-001", WS12)

    for reason in frank.known_benign:
        assert "established behaviour" in reason and "frank logged on from 10.10.40.13 (5 times on 1 host)" in reason
    assert [reason[:30] for reason in admin.known_benign] == ["A1 PY-ACCT-001: allowlist AL-0"]
    assert "CHG-1002" in admin.known_benign[0] and "approved by it-service-desk" in admin.known_benign[0]
    assert "itadmin changed the members of administrators" in admin.notes[0]  # new, but approved
    assert scan.known_benign[0].startswith("A1 PY-NET-003: allowlist AL-001 (suppress; approved by soc-team-lead")
    assert "(15 times on 3 hosts)" in agent.known_benign[0]
    assert "PY-PS-001 fired 15 time(s) on the known-good baseline data" in " ".join(agent.notes)


def test_an_explained_alert_linked_to_an_unexplained_one_stays_at_full_confidence(review_day):
    ws11 = find(review_day, "PY-PS-001", WS11)

    assert [review.action for review in ws11.reviews] == ["downscore", "keep"]
    assert ws11.known_benign == ()
    assert ws11.notes[0] == ("A1 PY-PS-001 looks benign, but A2 PY-NET-002 is not explained: the incident "
                             "keeps its full confidence")
    assert any("new: c:\\windows\\system32\\windowspowershell\\v1.0\\powershell.exe connected to "
               "198.51.100.77:443" in note for note in ws11.notes)


def test_down_scoring_lowers_confidence_never_severity(review_day):
    environment = load_environment(DEFAULT_ENVIRONMENT_PATH)
    for review in review_day:
        before = assess_incident(review.incident, environment)
        after = assess_incident(review.incident, environment, known_benign=review.known_benign)
        factor = only([item for item in after.confidence.factors if item.name == "known benign activity"])

        assert after.severity == before.severity
        if review.outcome == "kept":
            assert factor.points == 0 and after == before
        else:
            assert factor.points == -30 and factor.reason == "; ".join(review.known_benign)
            assert after.confidence.points == max(before.confidence.points - 30, 0)
    frank = find(review_day, "PY-AUTH-001", FS01)
    after = assess_incident(frank.incident, environment, known_benign=frank.known_benign)
    # high severity with low confidence stays P2: check it, but do not escalate it
    assert (after.severity.band, after.confidence.band, after.priority) == ("high", "low", "P2")


def test_a_baseline_alone_never_suppresses(day_events, day_alerts, baseline):
    reviews = analyse(day_alerts, day_events, Allowlist(), baseline)

    assert "suppressed" not in {review.outcome for review in reviews}
    assert find(reviews, "PY-NET-003", FS01).outcome == "kept"
    assert find(reviews, "PY-ACCT-001", WS12).outcome == "kept"


def test_suppressed_incidents_stay_in_the_results_for_audit(review_day):
    scan = find(review_day, "PY-NET-003", FS01).to_dict()

    assert scan["outcome"] == "suppressed"
    assert scan["alerts"][0]["action"] == "suppress" and scan["alerts"][0]["reasons"]
    assert json.loads(json.dumps(scan)) == scan  # JSON-ready


def test_every_sample_entry_is_used_by_the_review_day(day_alerts):
    for item in ALLOWLIST.entries:
        assert any(item.matches(alert) and item.active_on(alert.last_seen.date()) for alert in day_alerts), item.entry_id


# ---------------------------------------------------------------- real attacks stay visible


def test_the_scenario6_attack_is_never_explained_away():
    events = list(parse_file(DATASET_PATH))
    normal_morning = build_baseline([event for event in events if event.timestamp_utc < SCENARIO6_T0])

    reviews = analyse(run_rules(events), events, ALLOWLIST, normal_morning)

    assert [review.outcome for review in reviews] == ["kept", "kept"]
    assert {check_alert(alert, normal_morning).status for review in reviews for alert in review.incident.alerts} == {"new"}
    attack = reviews[0]
    assessment = assess_incident(attack.incident, load_environment(DEFAULT_ENVIRONMENT_PATH),
                                 known_benign=attack.known_benign)
    assert assessment.priority == "P1" and attack.known_benign == ()


@pytest.mark.parametrize("file_name", [item.local_path.name for item in MANIFEST])
def test_sample_allowlist_matches_nothing_in_real_public_data(dataset_file, file_name):
    for alert in run_rules(parse_file(dataset_file(file_name))):
        assert ALLOWLIST.matching(alert) == [], alert.summary


# ---------------------------------------------------------------- tuning records

GOOD_RECORD = {
    "id": "TR-101",
    "rule": "PY-AUTH-001",
    "date": date(2026, 12, 7),
    "problem": "People mistype their password two or three times.",
    "change": "Fire only at 5 failures within 5 minutes.",
    "evidence": ["test_rules_authentication.py::test_brute_force_quiet_below_threshold"],
    "risk": "Slow guessing under the threshold is missed.",
}


def test_tuning_records_cite_tests_from_the_detection_register():
    records = load_tuning_records()

    assert [record.record_id for record in records] == [f"TR-00{number}" for number in range(1, 7)]
    for record in records:
        assert set(record.evidence) <= set(RULES[record.rule_id].tests)
        assert record.risk.endswith(".") and record.problem.endswith(".")


@pytest.mark.parametrize(
    ("change", "problem"),
    [
        ({"rule": "PY-XXX-999"}, "unknown rule PY-XXX-999"),
        ({"evidence": ["test_rules_network.py::test_made_up"]},
         "test_rules_network.py::test_made_up is not in PY-AUTH-001's register entry"),
        ({"evidence": []}, "evidence must list at least one test"),
        ({"risk": "none"}, "risk must be a sentence or more"),
        ({"id": "T1"}, "id 'T1' must look like TR-001"),
        ({"date": "soon"}, "date must be a date"),
        ({"owner": "me"}, "needs exactly these settings"),
    ],
)
def test_invalid_tuning_records_are_refused(tmp_path, change, problem):
    path = tmp_path / "tuning.yml"
    path.write_text(yaml.safe_dump({"records": [{**GOOD_RECORD, **change}]}), encoding="utf-8")

    with pytest.raises(ValueError, match=re.escape(problem)):
        load_tuning_records(path)


# ---------------------------------------------------------------- fixtures and CLI


def test_fp_fixtures_match_their_generator():
    week, day = render()

    assert BASELINE_PATH.read_text(encoding="utf-8") == week, "run python tests/fp_dataset.py"
    assert REVIEW_PATH.read_text(encoding="utf-8") == day, "run python tests/fp_dataset.py"


def test_cli_builds_a_baseline_then_reviews_the_day(tmp_path, capsys):
    saved = tmp_path / "baseline.json"

    assert cli.main(["baseline", str(BASELINE_PATH), "--out", str(saved)]) == 0
    text = capsys.readouterr().out
    assert "baseline: 45 events, 2026-11-02 to 2026-11-06, 6 behaviours" in text
    assert "PY-PS-001    15 alert(s), e.g. PowerShell on WS11.lab.local" in text

    assert cli.main(["analyse", str(REVIEW_PATH), "--baseline", str(saved)]) == 0
    text = capsys.readouterr().out
    assert "10 alert(s) in 6 incident(s): 1 suppressed, 4 down-scored, 1 kept" in text
    assert text.index("Triage queue") < text.index("Suppression log") < text.index("because: allowlist AL-001")

    assert cli.main(["analyse", str(REVIEW_PATH), "--baseline", str(saved), "--json"]) == 0
    rows = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert sorted(row["outcome"] for row in rows) == ["downscored"] * 4 + ["kept", "suppressed"]
    frank = only([row for row in rows if row["alerts"][0]["rule_id"] == "PY-AUTH-001"])
    assert (frank["confidence_before"], frank["confidence_after"], frank["priority_after"]) == (55, 25, "P2")


def test_cli_lists_tuning_records_and_reports_bad_input(tmp_path, capsys):
    assert cli.main(["tuning"]) == 0
    assert "TR-006  PY-NET-002  2026-12-07" in capsys.readouterr().out

    bad = tmp_path / "allowlist.yml"
    bad.write_text("entries: 5\n", encoding="utf-8")
    assert cli.main(["analyse", str(REVIEW_PATH), "--allowlist", str(bad)]) == 1
    assert "error: allowlist.yml: must hold one setting, entries" in capsys.readouterr().err
