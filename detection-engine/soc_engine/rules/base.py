"""Alert and Rule: the two shapes every detection rule shares.

A Rule's attributes ARE its detection-register entry (spec Part 10). The register in
test-results/ is generated from them, so the documentation cannot drift from the code.
"""

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime

from soc_engine.parser import NormalisedEvent
from soc_engine.rules.helpers import sort_key

# Starting severities, lowest first. Phase 5 turns them into a final severity and confidence.
SEVERITIES = ("low", "medium", "high", "critical")
# How specific a rule's signal is, lowest first: how likely one alert alone is malicious.
CONFIDENCES = ("low", "medium", "high")

# ATT&CK techniques the rules can map, with their official names. A test checks that every
# technique a rule uses is listed here. Phase 6 replaces this with the full MITRE mapper.
TECHNIQUES = {
    "T1027.010": "Obfuscated Files or Information: Command Obfuscation",
    "T1036.004": "Masquerading: Masquerade Task or Service",
    "T1037.001": "Boot or Logon Initialization Scripts: Logon Script (Windows)",
    "T1046": "Network Service Discovery",
    "T1053.005": "Scheduled Task/Job: Scheduled Task",
    "T1059": "Command and Scripting Interpreter",
    "T1059.001": "Command and Scripting Interpreter: PowerShell",
    "T1059.003": "Command and Scripting Interpreter: Windows Command Shell",
    "T1059.005": "Command and Scripting Interpreter: Visual Basic",
    "T1059.007": "Command and Scripting Interpreter: JavaScript",
    "T1071.001": "Application Layer Protocol: Web Protocols",
    "T1071.004": "Application Layer Protocol: DNS",
    "T1078": "Valid Accounts",
    "T1078.002": "Valid Accounts: Domain Accounts",
    "T1078.003": "Valid Accounts: Local Accounts",
    "T1098": "Account Manipulation",
    "T1105": "Ingress Tool Transfer",
    "T1110.001": "Brute Force: Password Guessing",
    "T1110.003": "Brute Force: Password Spraying",
    "T1136": "Create Account",
    "T1136.001": "Create Account: Local Account",
    "T1136.002": "Create Account: Domain Account",
    "T1140": "Deobfuscate/Decode Files or Information",
    "T1204.002": "User Execution: Malicious File",
    "T1218.005": "System Binary Proxy Execution: Mshta",
    "T1218.010": "System Binary Proxy Execution: Regsvr32",
    "T1218.011": "System Binary Proxy Execution: Rundll32",
    "T1543.003": "Create or Modify System Process: Windows Service",
    "T1547.001": "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder",
    "T1547.004": "Boot or Logon Autostart Execution: Winlogon Helper DLL",
    "T1564.003": "Hide Artifacts: Hidden Window",
}

# ATT&CK v20.1 tactics a rule can belong to: its stage in an attack. Listed in the order an
# intrusion usually moves through them (scenario 6), which is NOT ATT&CK's matrix order:
# guessing passwords from outside comes before the first successful logon.
TACTICS = (
    "Credential Access",
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Discovery",
    "Command and Control",
)


def iso_utc(moment: datetime) -> str:
    """2026-01-05 09:00:00+00:00 -> "2026-01-05T09:00:00Z"."""
    return moment.isoformat().replace("+00:00", "Z")


@dataclass(frozen=True)
class Alert:
    """One detection result: what fired, why, and the exact events that prove it."""

    rule_id: str
    rule_name: str
    host: str | None
    summary: str  # one line an analyst can read in a queue
    reasons: tuple[str, ...]  # each condition that matched, in plain words
    mitre: tuple[str, ...]  # techniques THIS alert's evidence supports
    tactic: str  # the rule's attack stage (one of TACTICS); Phase 4 orders incidents by it
    base_severity: str  # the rule's starting point; Phase 5 scores the final severity
    base_confidence: str  # the rule's specificity; Phase 5 scores the final confidence
    entities: dict[str, str]  # who and what is involved: user, src_ip, process, task, ...
    evidence: tuple[NormalisedEvent, ...]  # the triggering events, oldest first

    # @property lets a method be read like a field: alert.first_seen, no brackets.
    @property
    def first_seen(self) -> datetime:
        return self.evidence[0].timestamp_utc

    @property
    def last_seen(self) -> datetime:
        return self.evidence[-1].timestamp_utc

    def to_dict(self) -> dict:
        """A JSON-ready copy. Evidence is given as raw_refs, which point back to the log files."""
        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "first_seen": iso_utc(self.first_seen),
            "last_seen": iso_utc(self.last_seen),
            "host": self.host,
            "summary": self.summary,
            "reasons": list(self.reasons),
            "mitre": list(self.mitre),
            "tactic": self.tactic,
            "base_severity": self.base_severity,
            "base_confidence": self.base_confidence,
            "entities": dict(self.entities),
            "evidence": [event.raw_ref for event in self.evidence],
        }


class Rule:
    """Base class for one detection rule.

    A subclass sets every register field below and writes detect(). Rules with tunable
    numbers take them in __init__ and describe them in a `threshold` property, so the register
    always shows the values really in use.
    """

    # Detection-register fields (spec Part 10, plus limitations). These are annotations only:
    # every rule must set all of them, and tests/test_rules_engine.py checks that it does.
    rule_id: str
    name: str
    scenario: str
    data_source: str
    event_ids: str
    condition: str
    threshold: str
    mitre: tuple[str, ...]  # every technique this rule can map
    tactic: str  # the attack stage the rule most likely shows (one of TACTICS)
    base_severity: str
    base_confidence: str  # specificity of the signal (one of CONFIDENCES)
    expected_result: str
    false_positives: str
    limitations: str
    tests: tuple[str, ...]  # "test_file.py::test_name" entries that prove it fires and stays quiet

    def detect(self, events: Sequence[NormalisedEvent]) -> list[Alert]:
        """Return this rule's alerts for events that all come from one environment."""
        raise NotImplementedError(f"{type(self).__name__} must implement detect()")

    def make_alert(
        self,
        evidence: Iterable[NormalisedEvent],
        summary: str,
        reasons: Iterable[str],
        entities: dict[str, object],
        mitre: Iterable[str] | None = None,
        severity: str | None = None,
    ) -> Alert:
        """Build an Alert and check it against this rule's register entry.

        mitre=None means "every technique of the rule"; pass a list to map fewer.
        """
        ordered = tuple(sorted(evidence, key=sort_key))
        if not ordered:
            raise ValueError(f"{self.rule_id}: an alert needs at least one evidence event")
        # dict.fromkeys removes duplicates but keeps the order.
        techniques = tuple(dict.fromkeys(self.mitre if mitre is None else mitre))
        unknown = [technique for technique in techniques if technique not in self.mitre]
        if unknown:
            raise ValueError(f"{self.rule_id}: {unknown} is not in the rule's register entry")
        if self.tactic not in TACTICS:
            raise ValueError(f"{self.rule_id}: unknown tactic {self.tactic!r}")
        severity = severity or self.base_severity
        if severity not in SEVERITIES:
            raise ValueError(f"{self.rule_id}: unknown severity {severity!r}")
        if self.base_confidence not in CONFIDENCES:
            raise ValueError(f"{self.rule_id}: unknown confidence {self.base_confidence!r}")
        return Alert(
            rule_id=self.rule_id,
            rule_name=self.name,
            host=ordered[-1].host,
            summary=summary,
            reasons=tuple(reasons),
            mitre=techniques,
            tactic=self.tactic,
            base_severity=severity,
            base_confidence=self.base_confidence,
            entities={key: str(value) for key, value in entities.items() if value not in (None, "")},
            evidence=ordered,
        )
