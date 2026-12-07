"""Severity and confidence (spec Part 6, Module 4): two separate scores that explain themselves.

Severity   - how bad is it if it is true?   Bands: critical >= 80, high >= 55, medium >= 30, low.
Confidence - how sure are we it is malicious? Bands: high >= 70, medium >= 40, low.
Priority   - what to handle first: a matrix of the two bands, P1 (first) to P4.

Each score is a sum of points from named factors, kept between 0 and 100. Every factor is listed
with its points and its reason, including factors that added nothing, so an analyst can say
exactly why something is "high". Severity factors never subtract: the final severity is never
below the rule's base severity. The weights are a documented starting point, checked against the
test data here and re-checked on real lab telemetry in Phase 21.
"""

from collections.abc import Sequence
from dataclasses import dataclass

from soc_engine.correlation.incidents import Incident, involved_accounts
from soc_engine.correlation.sequences import SequenceMatch
from soc_engine.rules import CONFIDENCES, SEVERITIES, Alert
from soc_engine.severity.environment import Environment

# ---------------------------------------------------------------- severity weights

# The rule's base severity puts the score in its own band; the other factors can raise it.
BASE_SEVERITY_POINTS = {"low": 10, "medium": 30, "high": 55, "critical": 80}
# The furthest stage reached. Counted only when an incident went through 2 or more stages: for a
# single alert, the rule's base severity already reflects its stage.
STAGE_POINTS = {
    "Credential Access": 5,
    "Initial Access": 5,
    "Discovery": 5,
    "Execution": 10,
    "Persistence": 15,
    "Privilege Escalation": 15,
    "Command and Control": 20,
}
SUCCESS_RULES = {"PY-AUTH-003"}  # alerts that show an attempt worked: a logon after failures
SUCCESS_POINTS = 15
PRIVILEGED_ACCOUNT_POINTS = 15
ASSET_POINTS = {"normal": 0, "high": 10, "critical": 20}
SCOPE_POINTS, SCOPE_CAP = 5, 20  # per host or account beyond the first
SEVERITY_BANDS = (("critical", 80), ("high", 55), ("medium", 30), ("low", 0))

# ---------------------------------------------------------------- confidence weights

SPECIFICITY_POINTS = {"low": 20, "medium": 40, "high": 60}  # the most specific rule that fired
SOURCE_POINTS, SOURCE_CAP = 10, 20  # per independent log source beyond the first
RULE_POINTS, RULE_CAP = 5, 15  # per further detection rule that fired
SEQUENCE_POINTS, SEQUENCE_CAP = 10, 20  # per attack-stage sequence (see correlation.sequences)
INTEL_POINTS = 20  # a threat-intelligence match (Phase 7)
KNOWN_BENIGN_POINTS = -30  # an allowlist match from the false-positive analyser (Phase 8)
MISSING_CONTEXT_POINTS, MISSING_CONTEXT_CAP = -5, -15  # per alert without account or source
CONFIDENCE_BANDS = (("high", 70), ("medium", 40), ("low", 0))

# ---------------------------------------------------------------- priority

PRIORITY = {
    ("critical", "high"): "P1", ("critical", "medium"): "P1", ("critical", "low"): "P2",
    ("high", "high"): "P1", ("high", "medium"): "P2", ("high", "low"): "P2",
    ("medium", "high"): "P2", ("medium", "medium"): "P3", ("medium", "low"): "P3",
    ("low", "high"): "P3", ("low", "medium"): "P4", ("low", "low"): "P4",
}
PRIORITY_MEANINGS = {
    "P1": "Escalate now: likely real and serious. Hand to L2 / incident response with the evidence.",
    "P2": "Investigate promptly (within the hour). Serious if true but not yet confirmed: "
          "verify before escalating, don't escalate blindly.",
    "P3": "Investigate in normal queue order today.",
    "P4": "Review when time allows; if it keeps appearing, it is a candidate for tuning.",
}


@dataclass(frozen=True)
class Factor:
    name: str
    points: int
    reason: str


@dataclass(frozen=True)
class Score:
    points: int  # the factors' sum, kept between 0 and 100
    band: str
    factors: tuple[Factor, ...]

    def explain(self) -> list[str]:
        """'+55  base severity: PY-PERS-001 is high' - one line per factor."""
        return [f"{factor.points:+4d}  {factor.name}: {factor.reason}" for factor in self.factors]

    def to_dict(self) -> dict:
        return {
            "band": self.band,
            "points": self.points,
            "factors": [{"name": f.name, "points": f.points, "reason": f.reason} for f in self.factors],
        }


@dataclass(frozen=True)
class Assessment:
    severity: Score
    confidence: Score
    priority: str

    @property
    def priority_meaning(self) -> str:
        return PRIORITY_MEANINGS[self.priority]

    def to_dict(self) -> dict:
        return {
            "severity": self.severity.to_dict(),
            "confidence": self.confidence.to_dict(),
            "priority": self.priority,
            "priority_meaning": self.priority_meaning,
        }


def band_for(points: int, bands: Sequence[tuple[str, int]]) -> str:
    """The first band whose minimum the points reach (bands are listed highest first)."""
    for name, minimum in bands:
        if points >= minimum:
            return name
    raise ValueError(f"no band for {points} points")


def make_score(factors: list[Factor], bands: Sequence[tuple[str, int]]) -> Score:
    points = min(max(sum(factor.points for factor in factors), 0), 100)
    return Score(points, band_for(points, bands), tuple(factors))


# ---------------------------------------------------------------- severity factors


def severity_factors(alerts: Sequence[Alert], stages: Sequence[str], environment: Environment) -> list[Factor]:
    top = max(alerts, key=lambda alert: SEVERITIES.index(alert.base_severity))  # first of the highest
    of_several = " (the highest of the alerts)" if len(alerts) > 1 else ""
    factors = [
        Factor("base severity", BASE_SEVERITY_POINTS[top.base_severity],
               f"{top.rule_id} is {top.base_severity}{of_several}")
    ]

    if len(stages) > 1:
        furthest = max(stages, key=lambda tactic: STAGE_POINTS[tactic])
        factors.append(Factor("attack stage reached", STAGE_POINTS[furthest],
                              f"{len(stages)} stages, the furthest being {furthest}"))
    else:
        factors.append(Factor("attack stage reached", 0, "one stage only: the base severity covers it"))

    if any(alert.rule_id in SUCCESS_RULES for alert in alerts):
        factors.append(Factor("success", SUCCESS_POINTS, "a successful logon followed the failed ones (PY-AUTH-003)"))
    else:
        factors.append(Factor("success", 0, "no successful logon after failed ones"))

    accounts = involved_accounts(alerts)
    privileged = [account for account in accounts if environment.is_privileged(account)]
    if privileged:
        factors.append(Factor("privileged account", PRIVILEGED_ACCOUNT_POINTS,
                              f"{', '.join(privileged)} is on the privileged account list"))
    else:
        factors.append(Factor("privileged account", 0, "no account from the privileged list is involved"))

    hosts = sorted({alert.host for alert in alerts if alert.host}, key=str.lower)
    factors.append(_asset_factor(hosts, environment))

    extra = max(len(hosts) - 1, 0) + max(len(accounts) - 1, 0)
    factors.append(Factor("scope", min(extra * SCOPE_POINTS, SCOPE_CAP),
                          f"{len(hosts)} host(s) and {len(accounts)} account(s) involved"))
    return factors


def _asset_factor(hosts: list[str], environment: Environment) -> Factor:
    best = None  # (points, reason) of the most critical known host
    for host in hosts:
        asset = environment.asset(host)
        if asset and (best is None or ASSET_POINTS[asset.criticality] > best[0]):
            best = (ASSET_POINTS[asset.criticality], f"{host} is a {asset.criticality} asset: {asset.role}")
    unknown = [host for host in hosts if environment.asset(host) is None]
    if best and (best[0] > 0 or not unknown):
        return Factor("asset criticality", *best)  # * unpacks the pair into points and reason
    if unknown:
        return Factor("asset criticality", 0, f"not in the asset inventory, so treated as normal: {', '.join(unknown)}")
    return Factor("asset criticality", 0, "no host named")


# ---------------------------------------------------------------- confidence factors


def confidence_factors(
    alerts: Sequence[Alert],
    sequences: Sequence[SequenceMatch],
    intel_matches: Sequence[str],
    known_benign: Sequence[str],
) -> list[Factor]:
    top = max(alerts, key=lambda alert: CONFIDENCES.index(alert.base_confidence))
    of_several = " (the highest of the alerts)" if len(alerts) > 1 else ""
    factors = [
        Factor("signal specificity", SPECIFICITY_POINTS[top.base_confidence],
               f"{top.rule_id} has {top.base_confidence} base confidence{of_several}")
    ]

    sources = sorted({event.source for alert in alerts for event in alert.evidence})
    factors.append(Factor("independent log sources", min((len(sources) - 1) * SOURCE_POINTS, SOURCE_CAP),
                          f"evidence from {', '.join(sources)}"))

    rules = sorted({alert.rule_id for alert in alerts})
    factors.append(Factor("agreeing detections", min((len(rules) - 1) * RULE_POINTS, RULE_CAP),
                          f"{len(rules)} different rule(s) fired: {', '.join(rules)}"))

    names = [match.pattern.name for match in sequences]
    factors.append(Factor("attack sequence", min(len(names) * SEQUENCE_POINTS, SEQUENCE_CAP),
                          "; ".join(names) if names else "no attack-stage sequence"))

    factors.append(Factor("threat intelligence", INTEL_POINTS if intel_matches else 0,
                          "; ".join(intel_matches) if intel_matches else "no threat-intelligence match"))
    factors.append(Factor("known benign activity", KNOWN_BENIGN_POINTS if known_benign else 0,
                          "; ".join(known_benign) if known_benign else "no allowlist match"))

    gaps = []
    for alert in alerts:
        gap = missing_context(alert)
        if gap:
            gaps.append(f"{alert.rule_id}: {gap}")
    factors.append(Factor("data completeness", max(len(gaps) * MISSING_CONTEXT_POINTS, MISSING_CONTEXT_CAP),
                          "; ".join(gaps) if gaps else "every alert names an account and a source, process or session"))
    return factors


def missing_context(alert: Alert) -> str | None:
    """What an alert cannot tell us: who did it, and from where, with what program or in which
    logon session."""
    entities = alert.entities
    gaps = []
    if not any(entities.get(key) for key in ("user", "accounts", "member", "new_account")):
        gaps.append("no account")
    if not any(entities.get(key) for key in ("src_ip", "process", "process_guid", "processes", "logon_id")):
        gaps.append("no source address, process or logon session")
    return " and ".join(gaps) or None


# ---------------------------------------------------------------- entry points


def assess(
    alerts: Sequence[Alert],
    stages: Sequence[str],
    sequences: Sequence[SequenceMatch] = (),
    environment: Environment = Environment(),
    intel_matches: Sequence[str] = (),
    known_benign: Sequence[str] = (),
) -> Assessment:
    """Score a group of related alerts.

    environment: the default Environment() is created once and shared by every call; that is
    safe only because it is frozen (it can never be changed).
    intel_matches: descriptions of threat-intelligence hits (Phase 7 supplies them).
    known_benign: descriptions of allowlist matches (Phase 8 supplies them).
    """
    if not alerts:
        raise ValueError("nothing to assess: no alerts")
    severity = make_score(severity_factors(alerts, stages, environment), SEVERITY_BANDS)
    confidence = make_score(confidence_factors(alerts, sequences, intel_matches, known_benign), CONFIDENCE_BANDS)
    return Assessment(severity, confidence, PRIORITY[(severity.band, confidence.band)])


def assess_alert(alert: Alert, environment: Environment = Environment(), **hooks) -> Assessment:
    """One alert on its own. **hooks passes intel_matches / known_benign through by name."""
    return assess((alert,), (alert.tactic,), (), environment, **hooks)


def assess_incident(incident: Incident, environment: Environment = Environment(), **hooks) -> Assessment:
    stages = tuple(stage.tactic for stage in incident.stages)
    return assess(incident.alerts, stages, incident.sequences, environment, **hooks)
