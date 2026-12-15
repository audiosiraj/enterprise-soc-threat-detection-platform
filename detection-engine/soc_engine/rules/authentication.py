"""Scenario 1, brute force: failed-logon thresholds, and a success after many failures.

Windows logs every failed logon as Security 4625 and every successful one as 4624, on the
computer that checked the password. Events are grouped by host, account and source, so one
user mistyping on their own PC never mixes with an attack coming from somewhere else.
"""

from collections import Counter
from collections.abc import Sequence
from datetime import timedelta

from soc_engine.parser import NormalisedEvent
from soc_engine.rules.base import Alert, Rule
from soc_engine.rules.helpers import (
    account_scope,
    by_time,
    format_duration,
    group_by,
    host_key,
    is_event,
    join_account,
    threshold_bursts,
)

# Why a logon failed: Windows writes an NTSTATUS code in SubStatus (or in Status).
FAILURE_REASONS = {
    "0xc0000064": "user name does not exist",
    "0xc000006a": "wrong password",
    "0xc000006d": "bad user name or authentication information",
    "0xc000006f": "outside the allowed logon hours",
    "0xc0000070": "not allowed from this workstation",
    "0xc0000071": "password expired",
    "0xc0000072": "account disabled",
    "0xc0000133": "clock out of sync with the domain controller",
    "0xc000015b": "logon type not granted",
    "0xc0000193": "account expired",
    "0xc0000224": "password must be changed at next logon",
    "0xc0000234": "account locked out",
}

LOGON_TYPES = {
    2: "interactive",
    3: "network",
    4: "batch",
    5: "service",
    7: "unlock",
    8: "network cleartext",
    9: "new credentials",
    10: "remote interactive (RDP)",
    11: "cached interactive",
}


def failure_reason(event: NormalisedEvent) -> str:
    """SubStatus (or Status when SubStatus is empty) with its meaning."""
    code = (event.event_data.get("SubStatus") or "").lower()
    if code in ("", "-", "0x0", "0x00000000"):  # SubStatus is 0x0 when Status says it all
        code = (event.event_data.get("Status") or "").lower()
    if code in ("", "-"):
        return "unknown reason"
    return f"{FAILURE_REASONS.get(code, 'other reason')} ({code})"


def logon_source(event: NormalisedEvent) -> str:
    """Where a logon came from: the IP address, else the workstation name, else "local"."""
    if event.src_ip:
        return event.src_ip
    if event.src_host:
        return event.src_host.lower()
    return "local"


def account_key(event: NormalisedEvent) -> str:
    return (event.target_user or "").lower()  # Windows account names are not case-sensitive


def count_reasons(events: Sequence[NormalisedEvent]) -> str:
    counts = Counter(failure_reason(event) for event in events)
    return ", ".join(f"{reason} x{number}" for reason, number in counts.most_common())


def describe_logon_types(events: Sequence[NormalisedEvent]) -> str:
    types = sorted({event.logon_type for event in events if event.logon_type is not None})
    return ", ".join(f"{number} ({LOGON_TYPES.get(number, 'other')})" for number in types) or "unknown"


class BruteForce(Rule):
    rule_id = "PY-AUTH-001"
    name = "Repeated failed logons for one account"
    scenario = "1 Brute force"
    data_source = "Windows Security log: Audit Logon (Failure)"
    event_ids = "Security 4625"
    condition = (
        "Count failed logons per host, account and source (IP address, else workstation "
        "name). Fire when the count reaches the threshold inside the window; a continuing "
        "attack stays one alert. The alert lists the failure reasons from SubStatus."
    )
    tactic = "Credential Access"
    mitre = ("T1110.001",)
    base_severity = "medium"
    base_confidence = "medium"
    expected_result = (
        "One alert per burst of failed logons against one account from one source, with every "
        "failure as evidence."
    )
    false_positives = (
        "A device or service still using an old password (phone mail client, mapped drive, "
        "scheduled task after a password change) fails again and again. A source that is the "
        "user's own device, with 'wrong password' only after a recent password change, is "
        "usually benign."
    )
    limitations = (
        "Slow attacks that stay under the threshold are missed. Domain controllers log Kerberos "
        "and NTLM failures as 4771/4776, which this rule does not read yet."
    )
    tests = (
        "test_rules_authentication.py::test_brute_force_fires_on_five_failures_in_five_minutes",
        "test_rules_authentication.py::test_brute_force_gives_one_alert_per_continuing_attack",
        "test_rules_authentication.py::test_brute_force_quiet_below_threshold",
        "test_rules_engine.py::test_multi_stage_attack_every_stage_detected",
    )

    def __init__(self, failures: int = 5, window: timedelta = timedelta(minutes=5)):
        self.failures = failures
        self.window = window

    @property
    def threshold(self) -> str:
        return f"{self.failures} or more failures within {format_duration(self.window)}"

    def detect(self, events: Sequence[NormalisedEvent]) -> list[Alert]:
        failures = by_time(event for event in events if is_event(event, "security", 4625))
        groups = group_by(failures, lambda e: (host_key(e), account_key(e), logon_source(e)))
        alerts = []
        for group in groups.values():
            for burst in threshold_bursts(group, self.failures, self.window):
                alerts.append(self.alert_for(burst))
        return alerts

    def alert_for(self, burst: list[NormalisedEvent]) -> Alert:
        first = burst[0]
        account = join_account(first.target_domain, first.target_user) or "(no account name)"
        duration = format_duration(burst[-1].timestamp_utc - first.timestamp_utc)
        return self.make_alert(
            burst,
            summary=(
                f"{len(burst)} failed logons for {account} from {logon_source(first)} "
                f"on {first.host} within {duration}"
            ),
            reasons=(
                f"{len(burst)} failed logons (4625); threshold: {self.threshold}",
                f"failure reasons: {count_reasons(burst)}",
                f"logon types: {describe_logon_types(burst)}",
            ),
            entities={
                "host": first.host,
                "user": account,
                "src_ip": first.src_ip,
                "src_host": first.src_host,
            },
        )


class PasswordSpray(Rule):
    rule_id = "PY-AUTH-002"
    name = "Failed logons for many accounts from one source"
    scenario = "1 Brute force"
    data_source = "Windows Security log: Audit Logon (Failure)"
    event_ids = "Security 4625"
    condition = (
        "Count the distinct accounts with failed logons per host and source. Fire when the "
        "number of accounts reaches the threshold inside the window: one or two guesses for "
        "many accounts avoids account lockout, which is how password spraying works."
    )
    tactic = "Credential Access"
    mitre = ("T1110.003",)
    base_severity = "medium"
    base_confidence = "medium"
    expected_result = (
        "One alert per spraying burst from one source, listing the accounts tried."
    )
    false_positives = (
        "A shared or kiosk computer where several users mistype their passwords, or a "
        "misconfigured application server trying a list of service accounts. Check whether "
        "the source is a known shared device or server."
    )
    limitations = (
        "A spray spread across several source addresses, or slower than the window, is missed. "
        "Domain controller events 4771/4776 are not read yet."
    )
    tests = (
        "test_rules_authentication.py::test_password_spray_fires_on_five_accounts_from_one_source",
        "test_rules_authentication.py::test_password_spray_quiet_for_one_account_or_spread_out",
    )

    def __init__(self, accounts: int = 5, window: timedelta = timedelta(minutes=10)):
        self.accounts = accounts
        self.window = window

    @property
    def threshold(self) -> str:
        return f"{self.accounts} or more different accounts within {format_duration(self.window)}"

    def detect(self, events: Sequence[NormalisedEvent]) -> list[Alert]:
        failures = by_time(event for event in events if is_event(event, "security", 4625))
        groups = group_by(failures, lambda e: (host_key(e), logon_source(e)))

        def count_accounts(burst: Sequence[NormalisedEvent]) -> int:
            return len({account_key(event) for event in burst})

        alerts = []
        for group in groups.values():
            for burst in threshold_bursts(group, self.accounts, self.window, count_accounts):
                alerts.append(self.alert_for(burst))
        return alerts

    def alert_for(self, burst: list[NormalisedEvent]) -> Alert:
        first = burst[0]
        accounts = sorted({event.target_user or "(none)" for event in burst}, key=str.lower)
        duration = format_duration(burst[-1].timestamp_utc - first.timestamp_utc)
        return self.make_alert(
            burst,
            summary=(
                f"Failed logons for {len(accounts)} accounts from {logon_source(first)} "
                f"on {first.host} within {duration}"
            ),
            reasons=(
                f"{len(accounts)} different accounts failed (4625); threshold: {self.threshold}",
                f"accounts tried: {', '.join(accounts[:10])}" + (" ..." if len(accounts) > 10 else ""),
                f"failure reasons: {count_reasons(burst)}",
            ),
            entities={
                "host": first.host,
                "src_ip": first.src_ip,
                "src_host": first.src_host,
                "account_count": len(accounts),
                "accounts": ", ".join(accounts[:10]),
            },
        )


class SuccessAfterFailures(Rule):
    rule_id = "PY-AUTH-003"
    name = "Successful logon after repeated failures"
    scenario = "1 Brute force"
    data_source = "Windows Security log: Audit Logon (Success and Failure)"
    event_ids = "Security 4625, Security 4624"
    condition = (
        "A successful logon (4624) of an interactive, network, unlock, cleartext, RDP or cached "
        "type (2, 3, 7, 8, 10, 11) for the same host, account and source as at least the "
        "threshold number of failed logons in the window before it. Failures used by one alert "
        "are not reused, so a burst of follow-up logons gives one alert. The account is "
        "classed as local or domain from its domain name."
    )
    tactic = "Initial Access"
    mitre = ("T1110.001", "T1078", "T1078.002", "T1078.003")
    base_severity = "high"
    base_confidence = "medium"
    expected_result = (
        "One alert when the guessing seems to have worked: the failures and the success as "
        "evidence, and the new logon ID so later activity in that session can be linked."
    )
    false_positives = (
        "A user who forgot their password, tried several times and then got it right; check the "
        "source, the time of day and what the session did next."
    )
    limitations = (
        "Does not link failures and success across different sources (for example a VPN pool), "
        "or failures on one host with a success on another."
    )
    tests = (
        "test_rules_authentication.py::test_success_after_failures_fires_with_account_scope",
        "test_rules_authentication.py::test_success_after_failures_reports_once_per_attack",
        "test_rules_authentication.py::test_success_after_failures_quiet_cases",
        "test_rules_authentication.py::test_success_after_failures_needs_same_account_and_source",
        "test_rules_engine.py::test_multi_stage_attack_every_stage_detected",
    )

    CHECKED_LOGON_TYPES = (2, 3, 7, 8, 10, 11)

    def __init__(self, failures: int = 5, window: timedelta = timedelta(minutes=10)):
        self.failures = failures
        self.window = window

    @property
    def threshold(self) -> str:
        return (
            f"{self.failures} or more failures within {format_duration(self.window)} "
            "before the success"
        )

    def detect(self, events: Sequence[NormalisedEvent]) -> list[Alert]:
        relevant = by_time(
            event
            for event in events
            if is_event(event, "security", 4625)
            or (is_event(event, "security", 4624) and event.logon_type in self.CHECKED_LOGON_TYPES)
        )
        groups = group_by(relevant, lambda e: (host_key(e), account_key(e), logon_source(e)))
        alerts = []
        for group in groups.values():
            pending = []  # failures not yet used by an alert, oldest first
            for event in group:
                if event.event_id == 4625:
                    pending.append(event)
                    continue
                pending = [f for f in pending if event.timestamp_utc - f.timestamp_utc <= self.window]
                if len(pending) >= self.failures:
                    alerts.append(self.alert_for(pending, event))
                    pending = []
        return alerts

    def alert_for(self, failures: list[NormalisedEvent], success: NormalisedEvent) -> Alert:
        account = join_account(success.target_domain, success.target_user)
        scope = account_scope(success.target_domain, success.host)
        technique = {"local": "T1078.003", "domain": "T1078.002"}.get(scope, "T1078")
        logon_type = success.logon_type
        reasons = [
            f"{len(failures)} failed logons (4625) in the "
            f"{format_duration(success.timestamp_utc - failures[0].timestamp_utc)} before it",
            f"then a successful logon (4624), type {logon_type} "
            f"({LOGON_TYPES.get(logon_type, 'other')})",
            f"failure reasons: {count_reasons(failures)}",
        ]
        if scope:
            reasons.append(f"{scope} account")
        return self.make_alert(
            [*failures, success],  # * unpacks the list into the new list
            summary=(
                f"{account} logged on to {success.host} from {logon_source(success)} "
                f"after {len(failures)} failed attempts"
            ),
            reasons=reasons,
            entities={
                "host": success.host,
                "user": account,
                "src_ip": success.src_ip,
                "src_host": success.src_host,
                "logon_id": success.target_logon_id,
                "logon_type": logon_type,
            },
            mitre=("T1110.001", technique),
        )
