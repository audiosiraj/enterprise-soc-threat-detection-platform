"""Enrich an incident: every indicator in its evidence, what threat intelligence says about it.

The result feeds the severity engine: intel_matches() gives the descriptions that Phase 5's
"threat intelligence" confidence factor expects (+20 when there is at least one). Only active
matches count: an expired feed entry, or an online "clean" or "unknown" answer, is context.

Threat intelligence changes confidence, never severity, and a match is never a reason to block
by itself: a reputation is someone else's observation, possibly old or wrong.
"""

from dataclasses import dataclass

from soc_engine.correlation.incidents import Incident
from soc_engine.threatintel.feeds import VERDICTS, IntelMatch, IntelStore
from soc_engine.threatintel.indicators import Indicator, Sighting, describe, incident_sightings
from soc_engine.threatintel.online import OnlineLookup, OnlineResult

SHOWN_SIGHTINGS = 3  # sightings named in one-line summaries


@dataclass(frozen=True)
class Enrichment:
    indicator: Indicator
    note: str  # what kind of address or name it is
    sightings: tuple[Sighting, ...]
    matches: tuple[IntelMatch, ...] = ()  # offline feed entries, including expired ones
    online: tuple[OnlineResult, ...] = ()  # optional online answers

    @property
    def active_matches(self) -> tuple[IntelMatch, ...]:
        return tuple(match for match in self.matches if match.active)

    @property
    def flagged_online(self) -> tuple[OnlineResult, ...]:
        return tuple(result for result in self.online if result.verdict in VERDICTS)

    @property
    def verdict(self) -> str | None:
        """The most serious active verdict from any source, or None."""
        verdicts = [match.record.verdict for match in self.active_matches]
        verdicts += [result.verdict for result in self.flagged_online]
        return max(verdicts, key=VERDICTS.index) if verdicts else None

    def seen_in(self) -> str:
        """'dst_ip in A5 PY-NET-002, A6 PY-NET-001 (8 events)'"""
        fields = list(dict.fromkeys(sighting.field for sighting in self.sightings))
        alerts = list(dict.fromkeys(sighting.alert for sighting in self.sightings))
        events = len({sighting.raw_ref for sighting in self.sightings})
        shown = ", ".join(alerts[:SHOWN_SIGHTINGS]) + (" ..." if len(alerts) > SHOWN_SIGHTINGS else "")
        return f"{', '.join(fields)} in {shown} ({events} event{'s' if events != 1 else ''})"

    def to_dict(self) -> dict:
        return {
            "indicator": self.indicator.value,
            "kind": self.indicator.kind,
            "note": self.note,
            "verdict": self.verdict,
            "sightings": [{"field": s.field, "raw_ref": s.raw_ref, "alert": s.alert} for s in self.sightings],
            "matches": [
                {
                    "feed": m.record.feed, "verdict": m.record.verdict, "category": m.record.category,
                    "confidence": m.record.confidence, "via": m.via, "active": m.active,
                    "expires": m.record.expires.isoformat() if m.record.expires else None,
                    "test_indicator": m.record.test, "description": m.record.description,
                    "reference": m.record.reference,
                }
                for m in self.matches
            ],
            "online": [result.to_dict() for result in self.online],
        }


def enrich_incident(incident: Incident, store: IntelStore, online: OnlineLookup | None = None) -> list[Enrichment]:
    """One Enrichment per indicator in the incident's evidence: flagged ones first.

    Feed expiry is judged on the day of the activity (the incident's last event), so old
    incidents are judged with the intelligence that was valid at the time.
    """
    day = incident.last_seen.date()
    enrichments = []
    for indicator, sightings in incident_sightings(incident).items():
        enrichments.append(Enrichment(
            indicator=indicator,
            note=describe(indicator),
            sightings=tuple(sightings),
            matches=tuple(store.lookup(indicator, day)),
            online=tuple(online.lookup(indicator)) if online else (),
        ))
    # Flagged first (malicious before suspicious), then anything with an expired or clean answer.
    rank = {"malicious": 0, "suspicious": 1, None: 2}
    enrichments.sort(key=lambda item: (rank[item.verdict], not (item.matches or item.online)))
    return enrichments


def intel_matches(enrichments: list[Enrichment]) -> list[str]:
    """Descriptions of the active matches, for assess_incident(..., intel_matches=...)."""
    descriptions = []
    for item in enrichments:
        for match in item.active_matches:
            descriptions.append(f"{item.indicator.value} ({item.seen_in()}) is on {match.describe()}")
        for result in item.flagged_online:
            descriptions.append(f"{item.indicator.value} ({item.seen_in()}): {result.provider} says "
                                f"{result.verdict}: {result.summary}")
    return descriptions
