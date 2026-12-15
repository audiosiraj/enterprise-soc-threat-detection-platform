"""Scenario 1 rules: PY-AUTH-001 brute force, PY-AUTH-002 spraying, PY-AUTH-003 success after failures."""

import pytest
from builders import ATTACKER_IP, failed_logon, logon, only

from soc_engine.rules.authentication import (
    BruteForce,
    PasswordSpray,
    SuccessAfterFailures,
    failure_reason,
)


def test_brute_force_fires_on_five_failures_in_five_minutes():
    events = [failed_logon(at=seconds) for seconds in (0, 30, 60, 90, 120)]

    alert = only(BruteForce().detect(events))

    assert alert.rule_id == "PY-AUTH-001"
    assert alert.mitre == ("T1110.001",)
    assert alert.base_severity == "medium"
    assert len(alert.evidence) == 5
    assert alert.entities["user"] == "LAB\\bob"
    assert alert.entities["src_ip"] == ATTACKER_IP
    assert "failure reasons: wrong password (0xc000006a) x5" in alert.reasons


def test_brute_force_gives_one_alert_per_continuing_attack():
    events = [failed_logon(at=20 * n) for n in range(12)]  # 12 failures, one every 20 s

    alert = only(BruteForce().detect(events))

    assert len(alert.evidence) == 12


def test_brute_force_quiet_below_threshold():
    four = [failed_logon(at=seconds) for seconds in (0, 10, 20, 30)]
    slow = [failed_logon(at=120 * n) for n in range(5)]  # never more than 3 in 5 minutes
    two_sources = [failed_logon(at=s, src_ip="203.0.113.51") for s in (0, 10, 20)] + [
        failed_logon(at=s, src_ip="203.0.113.52") for s in (5, 15, 25)
    ]
    rule = BruteForce()

    assert rule.detect(four) == []
    assert rule.detect(slow) == []
    assert rule.detect(two_sources) == []


def test_password_spray_fires_on_five_accounts_from_one_source():
    users = ["alice", "bob", "carol", "dave", "erin"]
    events = [failed_logon(at=20 * n, user=user) for n, user in enumerate(users)]

    alert = only(PasswordSpray().detect(events))

    assert alert.mitre == ("T1110.003",)
    assert alert.entities["account_count"] == "5"
    assert alert.entities["accounts"] == "alice, bob, carol, dave, erin"
    assert alert.entities["src_ip"] == ATTACKER_IP
    assert BruteForce().detect(events) == []  # one failure per account: not brute force


def test_password_spray_quiet_for_one_account_or_spread_out():
    one_account = [failed_logon(at=10 * n, user="bob") for n in range(8)]
    spread_out = [failed_logon(at=300 * n, user=f"user{n}") for n in range(5)]  # over 20 minutes

    assert PasswordSpray().detect(one_account) == []
    assert PasswordSpray().detect(spread_out) == []


# parametrize runs the test once per (domain, technique) pair.
@pytest.mark.parametrize(("domain", "technique"), [("LAB", "T1078.002"), ("WS01", "T1078.003")])
def test_success_after_failures_fires_with_account_scope(domain, technique):
    events = [failed_logon(at=10 * n, domain=domain) for n in range(5)]
    events.append(logon(at=180, domain=domain))

    alert = only(SuccessAfterFailures().detect(events))

    assert alert.base_severity == "high"
    assert alert.mitre == ("T1110.001", technique)
    assert len(alert.evidence) == 6
    assert alert.evidence[-1].event_id == 4624
    assert alert.entities["logon_id"] == "0x5c6d7e"
    assert alert.entities["user"] == f"{domain}\\bob"


def test_success_after_failures_reports_once_per_attack():
    events = [failed_logon(at=10 * n) for n in range(6)]
    events += [logon(at=100), logon(at=101, logon_id="0x5c6d7f"), logon(at=102, logon_id="0x5c6d80")]

    assert len(SuccessAfterFailures().detect(events)) == 1


def test_success_after_failures_quiet_cases():
    failures = [failed_logon(at=10 * n) for n in range(5)]
    rule = SuccessAfterFailures()

    assert rule.detect(failures + [logon(at=40 + 20 * 60)]) == []  # failures 20 minutes old
    assert rule.detect(failures + [logon(at=60, src_ip="198.51.100.7")]) == []  # other source
    assert rule.detect(failures + [logon(at=60, logon_type=5)]) == []  # service logon
    assert rule.detect(failures[:4] + [logon(at=60)]) == []  # only four failures


def test_success_after_failures_needs_same_account_and_source():
    # A success right after a brute-force burst fires only for the attacked account, from the
    # attacking source, on the attacked host. Anything else is someone else's normal logon.
    failures = [failed_logon(at=10 * n) for n in range(5)]
    rule = SuccessAfterFailures()

    assert rule.detect(failures + [logon(at=60, user="carol")]) == []  # other account
    assert rule.detect(failures + [logon(at=60, src_ip="198.51.100.7")]) == []  # other source
    assert rule.detect(failures + [logon(at=60, host="WS02.lab.local")]) == []  # other host
    assert len(rule.detect(failures + [logon(at=60)])) == 1  # same account, source and host


def test_failure_reason_reads_substatus_then_status():
    assert failure_reason(failed_logon(at=0, sub_status="0xC0000064")) == (
        "user name does not exist (0xc0000064)"
    )
    assert failure_reason(failed_logon(at=0, sub_status="0x0")) == (
        "bad user name or authentication information (0xc000006d)"
    )
