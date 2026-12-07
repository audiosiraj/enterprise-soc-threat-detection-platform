"""Phase 7: threat-intelligence enrichment of IPs, domains, URLs and file hashes.

Offline first: local IOC lists and pinned feed snapshots (threat-intelligence/feeds.yml).
Online lookups (AbuseIPDB, VirusTotal) are optional, off by default, cached, and send only
public indicators, never log lines.

Typical use:
    from soc_engine.threatintel import enrich_incident, intel_matches, load_feeds
    store = load_feeds()
    enrichments = enrich_incident(incident, store)
    assessment = assess_incident(incident, environment, intel_matches=intel_matches(enrichments))
"""

from soc_engine.threatintel.enrich import Enrichment, enrich_incident, intel_matches
from soc_engine.threatintel.feeds import DEFAULT_FEEDS_PATH, IntelMatch, IntelRecord, IntelStore, load_feeds
from soc_engine.threatintel.indicators import Indicator, Sighting, normalise

__all__ = [
    "DEFAULT_FEEDS_PATH",
    "Enrichment",
    "Indicator",
    "IntelMatch",
    "IntelRecord",
    "IntelStore",
    "Sighting",
    "enrich_incident",
    "intel_matches",
    "load_feeds",
    "normalise",
]
