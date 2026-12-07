"""Run every detection rule over a set of events."""

from collections.abc import Iterable, Sequence

from soc_engine.parser import NormalisedEvent
from soc_engine.rules.accounts import NewAccountMadePrivileged, PrivilegedGroupMemberAdded
from soc_engine.rules.authentication import BruteForce, PasswordSpray, SuccessAfterFailures
from soc_engine.rules.base import Alert, Rule
from soc_engine.rules.helpers import by_time
from soc_engine.rules.network import Beaconing, InterpreterNetworkActivity, PortScan
from soc_engine.rules.persistence import (
    RegistryAutostart,
    StartupFolderFile,
    SuspiciousScheduledTask,
    SuspiciousService,
)
from soc_engine.rules.powershell import (
    OfficeSpawnsInterpreter,
    SuspiciousPowerShellCommand,
    SuspiciousScriptBlock,
)

# Every rule with its default settings, in register order. A tuple cannot be changed by accident.
ALL_RULES: tuple[Rule, ...] = (
    BruteForce(),
    PasswordSpray(),
    SuccessAfterFailures(),
    SuspiciousPowerShellCommand(),
    SuspiciousScriptBlock(),
    OfficeSpawnsInterpreter(),
    SuspiciousScheduledTask(),
    RegistryAutostart(),
    StartupFolderFile(),
    SuspiciousService(),
    Beaconing(),
    InterpreterNetworkActivity(),
    PortScan(),
    PrivilegedGroupMemberAdded(),
    NewAccountMadePrivileged(),
)


def run_rules(events: Iterable[NormalisedEvent], rules: Sequence[Rule] = ALL_RULES) -> list[Alert]:
    """Run each rule over the events and return all alerts, oldest first.

    Pass the events of ONE environment at a time (one dataset, or one lab): rules count and
    join events, and mixing unrelated logs would join things that never met.
    """
    ordered = by_time(events)
    alerts = []
    for rule in rules:
        alerts.extend(rule.detect(ordered))
    alerts.sort(key=lambda alert: (alert.first_seen, alert.rule_id, alert.evidence[0].raw_ref))
    return alerts
