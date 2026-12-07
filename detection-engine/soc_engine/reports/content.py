"""Incident report content (spec Module 6), built from the results of Phases 4 to 8.

investigate() runs the whole engine over one environment's events: rules, false-positive review
and correlation, severity and confidence (with threat intelligence and allowlist hooks), ATT&CK
mapping and threat-intelligence enrichment. build_report() turns one Investigation into plain
data (a dict json.dumps can write) holding every field the spec requires; render.py writes it as
Markdown.

The engine fills in what it can prove from the logs. The analyst conclusion is a human decision:
it stays "pending analyst review" until an analyst gives a verdict, and the engine's suggestion
is labelled as a suggestion, never as the conclusion.
"""

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone

from soc_engine.correlation.incidents import Incident
from soc_engine.falsepositives import Allowlist, Baseline, IncidentReview, analyse
from soc_engine.mitre import AttackCatalogue, TechniqueFinding, load_catalogue, map_incident
from soc_engine.parser import NormalisedEvent
from soc_engine.reports.markdown import Markdown, defang_indicator
from soc_engine.rules import ALL_RULES, run_rules
from soc_engine.rules.base import iso_utc
from soc_engine.severity import PRIORITY_MEANINGS, Assessment, Environment, assess_incident
from soc_engine.severity.scoring import missing_context
from soc_engine.threatintel import Enrichment, IntelStore, enrich_incident, intel_matches

REPORT_FORMAT = "soc-engine-report/1"
MAX_EVENTS = 100  # timeline rows in the Markdown report; the JSON report keeps them all
MAX_EVIDENCE_REFS = 200
RULE_NAMES = {rule.rule_id: rule.name for rule in ALL_RULES}

# Analyst verdicts, in the words SOC teams use.
VERDICTS = {
    "true-positive": "True positive: malicious or unauthorised activity",
    "benign-true-positive": "Benign true positive: the detection was right, but the activity is authorised",
    "false-positive": "False positive: the detection logic was wrong for this activity",
}
DECISIONS = {"escalate": "Escalated to L2 / incident response", "close": "Closed"}

# What an L1 analyst should do for each rule: first verify, then contain. Containment always
# needs approval; Phase 11's playbooks run such steps as a dry run first.
RESPONSE = {
    "PY-AUTH-001": (
        "Check whether the source address belongs to the organisation (a device with an old "
        "password) or not, and read the failure reasons (SubStatus) and logon types.",
        "If the source is external and not expected, block it at the perimeter or VPN; make sure "
        "the real user is not locked out.",
    ),
    "PY-AUTH-002": (
        "List every account the source tried and check each one for a successful logon (4624) "
        "from the same source afterwards.",
        "Block the source; reset the password of every account that logged on from it.",
    ),
    "PY-AUTH-003": (
        "Confirm with the account owner, out of band (phone, not email), whether they logged on "
        "at that time; review what the new logon session did next.",
        "If they did not: reset the password, end the account's sessions and check other hosts "
        "for logons by the same account.",
    ),
    "PY-PS-001": (
        "Read the decoded command; check the parent process and the user; look for script blocks "
        "(4104) and network connections from the same process.",
        "If it downloaded or ran a payload: isolate the host from the network and collect the "
        "files it wrote.",
    ),
    "PY-PS-002": (
        "Read the whole script block (every part of a multi-part block) and find the script file "
        "and the process that ran it.",
        "If the script ran a payload: isolate the host and collect the files it wrote.",
    ),
    "PY-PS-003": (
        "Find the document that started the interpreter (email attachment, download) and who "
        "opened it; check the child process's command line and network activity.",
        "Isolate the host if the child process ran a payload; search mail and file shares for "
        "the same document.",
    ),
    "PY-PERS-001": (
        "Export the task definition as evidence; check the program it runs (path, signature, "
        "hash) and who created the task (logon ID).",
        "After the evidence is saved: disable and delete the task; look for the same task name "
        "on other hosts.",
    ),
    "PY-PERS-002": (
        "Record the registry value and its data; check the program it starts (signature, hash, "
        "where it came from).",
        "After the evidence is saved: remove the value and the program it starts.",
    ),
    "PY-PERS-003": (
        "Collect the file and its hash; find the process that wrote it.",
        "After the file is collected: remove it from the Startup folder.",
    ),
    "PY-PERS-004": (
        "Record the service name, command and account; check the binary's signature and hash.",
        "After the evidence is saved: stop and delete the service.",
    ),
    "PY-NET-001": (
        "Identify the process and its parent; check the destination against threat intelligence "
        "and the DNS and proxy logs; look for the same destination from other hosts.",
        "If confirmed: block the destination at the proxy or firewall and isolate the host.",
    ),
    "PY-NET-002": (
        "Find out why the program reached out: its command line, parent and user; check each "
        "external destination.",
        "Block destinations confirmed as malicious.",
    ),
    "PY-NET-003": (
        "Check whether the source is an approved scanner (asset list, change calendar); if not, "
        "find the scanning process on the source host.",
        "If the scan is not approved: isolate the scanning host.",
    ),
    "PY-ACCT-001": (
        "Look for an approved change ticket; check who made the change and from which logon "
        "session.",
        "If there is no approval: remove the member, review the account that made the change "
        "and what the new member did with the rights.",
    ),
    "PY-ACCT-002": (
        "Check whether a change ticket covers the new account; review who created it and every "
        "logon by it.",
        "If there is no approval: disable the new account and remove it from the group.",
    ),
}


@dataclass(frozen=True)
class Investigation:
    """Everything the engine found out about one incident."""

    incident: Incident
    review: IncidentReview  # Phase 8: kept, down-scored or suppressed, with reasons
    assessment: Assessment  # Phase 5, including the threat-intelligence and allowlist factors
    techniques: tuple[TechniqueFinding, ...]  # Phase 6
    enrichments: tuple[Enrichment, ...]  # Phase 7


@dataclass(frozen=True)
class Conclusion:
    """The analyst's decision. Only a person sets this; the engine never does."""

    verdict: str  # one of VERDICTS
    decision: str  # one of DECISIONS
    analyst: str
    notes: str  # why: the evidence the analyst relied on

    def __post_init__(self) -> None:
        # __post_init__ runs right after the dataclass's own __init__: a place to check values.
        if self.verdict not in VERDICTS:
            raise ValueError(f"verdict must be one of {', '.join(VERDICTS)}")
        if self.decision not in DECISIONS:
            raise ValueError(f"decision must be one of {', '.join(DECISIONS)}")
        if not self.analyst.strip() or len(self.notes.strip()) < 10:
            raise ValueError("a conclusion needs the analyst's name and notes explaining it")


def investigate(
    events: Iterable[NormalisedEvent],
    environment: Environment = Environment(),
    allowlist: Allowlist = Allowlist(),
    baseline: Baseline | None = None,
    store: IntelStore | None = None,
    catalogue: AttackCatalogue | None = None,
) -> list[Investigation]:
    """Run every phase over the events of ONE environment; one Investigation per incident."""
    events = list(events)
    store = store if store is not None else IntelStore()
    catalogue = catalogue or load_catalogue()
    investigations = []
    for review in analyse(run_rules(events), events, allowlist, baseline):
        incident = review.incident
        enrichments = tuple(enrich_incident(incident, store))
        assessment = assess_incident(incident, environment, intel_matches=intel_matches(enrichments),
                                     known_benign=review.known_benign)
        investigations.append(Investigation(incident, review, assessment,
                                            tuple(map_incident(incident, catalogue)), enrichments))
    return investigations


# ---------------------------------------------------------------- the report


def build_report(
    investigation: Investigation,
    environment: Environment = Environment(),
    sources: Sequence[str] = (),
    conclusion: Conclusion | None = None,
    generated_at: datetime | None = None,
    catalogue: AttackCatalogue | None = None,
) -> dict:
    """Every field of an incident report as plain data (see the module notes).

    sources: names of the log files (names only: a full path could reveal a user name).
    generated_at: when the report was made; now (UTC) if not given.
    """
    incident, assessment = investigation.incident, investigation.assessment
    catalogue = catalogue or load_catalogue()
    generated_at = generated_at or datetime.now(timezone.utc)
    return {
        "format": REPORT_FORMAT,
        "generated_at": iso_utc(generated_at),
        "sources": list(sources),
        "incident_id": incident.incident_id,
        "title": incident.title,
        "status": _status(conclusion),
        "detection_time": iso_utc(min(stage.detected_at for stage in incident.stages)),
        "first_seen": iso_utc(incident.first_seen),
        "last_seen": iso_utc(incident.last_seen),
        "endpoints": [_endpoint(host, environment) for host in incident.hosts],
        "users": [_user(account, environment) for account in incident.accounts],
        "severity": assessment.severity.to_dict(),
        "confidence": assessment.confidence.to_dict(),
        "priority": assessment.priority,
        "priority_meaning": PRIORITY_MEANINGS[assessment.priority],
        "summary": _summary(investigation),
        "events": [entry.to_dict() for entry in incident.timeline],
        "alerts": [_alert(incident, alert) for alert in incident.alerts],
        "links": [f"{incident.ref(link.first)} and {incident.ref(link.second)}: {'; '.join(link.reasons)}"
                  for link in incident.links],
        "sequences": [f"{match.pattern.name} ({', '.join(incident.ref(alert) for alert in match.alerts)}): "
                      f"{match.pattern.meaning}" for match in incident.sequences],
        "threat_intel": _threat_intel(investigation.enrichments),
        "indicators_checked": len(investigation.enrichments),
        "false_positive_review": investigation.review.to_dict(),
        "data_gaps": _data_gaps(incident),
        "attack": [_technique(finding) for finding in investigation.techniques],
        "attack_version": catalogue.version,
        "attack_copyright": catalogue.copyright,
        "response": _response(investigation),
        "conclusion": _conclusion(investigation, conclusion),
        "evidence_refs": list(dict.fromkeys(event.raw_ref for alert in incident.alerts for event in alert.evidence)),
    }


def _status(conclusion: Conclusion | None) -> str:
    if conclusion is None:
        return "Pending analyst review"
    return f"{DECISIONS[conclusion.decision]} by {conclusion.analyst}"


def _endpoint(host: str, environment: Environment) -> dict:
    asset = environment.asset(host)
    return {"host": host, "criticality": asset.criticality if asset else "normal (not in the inventory)",
            "role": asset.role if asset else None}


def _user(account: str, environment: Environment) -> dict:
    return {"account": account, "privileged": environment.is_privileged(account)}


def _summary(investigation: Investigation) -> list[str]:
    incident, review = investigation.incident, investigation.review
    rules = sorted({alert.rule_id for alert in incident.alerts})
    lines = [
        f"{len(incident.alerts)} alert(s) from {len(rules)} rule(s) on {', '.join(incident.hosts) or 'an unknown host'}, "
        f"from {iso_utc(incident.first_seen)} to {iso_utc(incident.last_seen)}.",
        "Stages in detection order: " + " -> ".join(stage.tactic for stage in incident.stages) + ".",
    ]
    lines += [f"Attack sequence: {match.pattern.name}." for match in incident.sequences]
    flagged = [item for item in investigation.enrichments if item.verdict]
    if flagged:
        lines.append(f"Threat intelligence flags {len(flagged)} of {len(investigation.enrichments)} "
                     f"indicator(s): {', '.join(defang_indicator(i.indicator.kind, i.indicator.value) for i in flagged)}.")
    lines.append(f"False-positive review: {review.outcome}"
                 + {"kept": ": nothing explains this activity as known or approved.",
                    "downscored": ": every alert is explained by the allowlist or the baseline; confirm before closing.",
                    "suppressed": ": every alert matches an approved allowlist entry."}[review.outcome])
    return lines


def _alert(incident: Incident, alert) -> dict:
    return {
        "ref": incident.ref(alert),
        "rule_id": alert.rule_id,
        "rule_name": alert.rule_name,
        "tactic": alert.tactic,
        "base_severity": alert.base_severity,
        "first_seen": iso_utc(alert.first_seen),
        "last_seen": iso_utc(alert.last_seen),
        "summary": alert.summary,
        "reasons": list(alert.reasons),
        "entities": dict(alert.entities),
        "evidence_count": len(alert.evidence),
    }


def _data_gaps(incident: Incident) -> list[str]:
    """What the evidence cannot tell: alerts without an account, or without a source or process."""
    gaps = []
    for alert in incident.alerts:
        gap = missing_context(alert)
        if gap:
            gaps.append(f"{incident.ref(alert)} {alert.rule_id}: {gap}")
    return gaps


def _threat_intel(enrichments: Sequence[Enrichment]) -> list[dict]:
    rows = []
    for item in enrichments:
        if not (item.matches or item.online):
            continue
        rows.append({
            "indicator": defang_indicator(item.indicator.kind, item.indicator.value),
            "kind": item.indicator.kind,
            "verdict": item.verdict or "context only",
            "note": item.note,
            "matches": [match.describe() for match in item.matches]
                       + [f"{result.provider}: {result.verdict}: {result.summary}" for result in item.online],
            "seen_in": item.seen_in(),
        })
    return rows


def _technique(finding: TechniqueFinding) -> dict:
    data = finding.to_dict()
    # The URL comes from the pinned ATT&CK data, not from a log: safe to show as a link.
    data["link"] = Markdown(f"[{finding.technique.technique_id}]({finding.technique.url})")
    return data


def _response(investigation: Investigation) -> dict:
    incident, review = investigation.incident, investigation.review
    rules = list(dict.fromkeys(alert.rule_id for alert in incident.alerts))
    first_steps = ["Preserve the evidence before changing anything: export the events listed under "
                   "Evidence references."]
    if review.outcome != "kept":
        first_steps.append("Confirm the false-positive explanation (the allowlist entry's ticket, or "
                           "with the owner of the established behaviour) before closing.")
    return {
        "priority": investigation.assessment.priority,
        "priority_action": PRIORITY_MEANINGS[investigation.assessment.priority],
        "first_steps": first_steps,
        "verify": [f"{rule_id}: {RESPONSE[rule_id][0]}" for rule_id in rules],
        "contain": [f"{rule_id}: {RESPONSE[rule_id][1]}" for rule_id in rules],
        "approval": "Every containment step needs analyst approval; automated playbooks (Phase 11) "
                    "run them as a dry run first.",
    }


def _conclusion(investigation: Investigation, conclusion: Conclusion | None) -> dict:
    data = {"status": "pending" if conclusion is None else "given",
            "engine_suggestion": suggestion(investigation)}
    if conclusion is not None:
        data.update(verdict=VERDICTS[conclusion.verdict], decision=DECISIONS[conclusion.decision],
                    analyst=conclusion.analyst, notes=conclusion.notes)
    return data


def suggestion(investigation: Investigation) -> str:
    """The engine's reading of the evidence, for the analyst to confirm or reject."""
    review, assessment, incident = investigation.review, investigation.assessment, investigation.incident
    if review.outcome != "kept":
        return ("Likely benign: every alert is explained by an approved allowlist entry or by "
                "established behaviour. Confirm the explanation, then close.")
    signals = []
    if incident.multi_stage:
        signals.append(f"{len(incident.stages)} attack stages")
    if incident.sequences:
        signals.append(f"{len(incident.sequences)} attack sequence(s)")
    if any(item.verdict for item in investigation.enrichments):
        signals.append("threat-intelligence match")
    if signals and assessment.confidence.band == "high":
        return f"Likely malicious ({', '.join(signals)}; confidence {assessment.confidence.band})."
    return ("Undetermined: the evidence alone does not show whether this is malicious. Verify "
            "with the user or the system owner.")
