"""Suspicious sequences: attack stages that follow each other inside one incident.

Each alert has a stage (its rule's ATT&CK tactic). A pattern such as "Initial Access, then
Execution" matches when the incident holds an alert of each stage, in that order of detection
time. Detection time is an alert's last evidence event: the moment its rule's condition was met
(for PY-AUTH-003, the successful logon rather than the first failed one).
"""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime

from soc_engine.rules import Alert


@dataclass(frozen=True)
class StagePattern:
    name: str
    stages: tuple[str, ...]  # ATT&CK tactics, in the order they must happen
    meaning: str  # why an analyst should care


PATTERNS = (
    StagePattern(
        "Password guessing, then a successful logon",
        ("Credential Access", "Initial Access"),
        "the guessing may have worked: treat the account as compromised until proven otherwise",
    ),
    StagePattern(
        "Suspicious logon, then suspicious execution",
        ("Initial Access", "Execution"),
        "the account that logged on suspiciously then ran suspicious code",
    ),
    StagePattern(
        "Execution, then persistence",
        ("Execution", "Persistence"),
        "code that ran was followed by a way to run again after a reboot or logoff",
    ),
    StagePattern(
        "Execution, then command-and-control traffic",
        ("Execution", "Command and Control"),
        "code that ran was followed by network traffic that looks like remote control",
    ),
    StagePattern(
        "Suspicious logon, then a privilege change",
        ("Initial Access", "Privilege Escalation"),
        "a suspicious logon was followed by a change to a privileged group",
    ),
    StagePattern(
        "Full attack chain (scenario 6)",
        ("Credential Access", "Initial Access", "Execution", "Persistence", "Command and Control"),
        "every stage from password guessing to command and control: escalate to L2",
    ),
)


@dataclass(frozen=True)
class SequenceMatch:
    pattern: StagePattern
    alerts: tuple[Alert, ...]  # one alert per stage of the pattern, in order


def detection_time(alert: Alert) -> datetime:
    return alert.last_seen


def find_sequences(alerts: Sequence[Alert], patterns: Sequence[StagePattern] = PATTERNS) -> tuple[SequenceMatch, ...]:
    """The patterns the alerts complete, each with the alerts that complete it."""
    ordered = sorted(alerts, key=lambda alert: (detection_time(alert), alert.rule_id))
    matches = []
    for pattern in patterns:
        chosen: list[Alert] = []
        for stage in pattern.stages:
            # The earliest alert of this stage detected no earlier than the previous stage's alert.
            # next(generator, None) returns the first match, or None when there is none.
            found = next(
                (
                    alert
                    for alert in ordered
                    if alert.tactic == stage  # stages in a pattern differ, so no alert is used twice
                    and (not chosen or detection_time(alert) >= detection_time(chosen[-1]))
                ),
                None,
            )
            if found is None:
                break
            chosen.append(found)
        else:  # a for loop's else runs only when the loop did not break: every stage was found
            matches.append(SequenceMatch(pattern, tuple(chosen)))
    return tuple(matches)
