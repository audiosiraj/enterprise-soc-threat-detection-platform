"""Phase 6: MITRE ATT&CK mapper. Evidence-based mappings, checked against pinned ATT&CK data.

Typical use:
    from soc_engine.mitre import map_incident
    for finding in map_incident(incident):
        print(finding.tactic.name, finding.technique.technique_id, finding.technique.full_name)
        print("  why:", *finding.rationales)
        print("  evidence:", *finding.evidence)
"""

from soc_engine.mitre.attack import (
    SUBSET_PATH,
    AttackCatalogue,
    Tactic,
    Technique,
    load_catalogue,
)
from soc_engine.mitre.mapper import RATIONALE, Mapping, TechniqueFinding, map_alert, map_incident

__all__ = [
    "RATIONALE",
    "SUBSET_PATH",
    "AttackCatalogue",
    "Mapping",
    "Tactic",
    "Technique",
    "TechniqueFinding",
    "load_catalogue",
    "map_alert",
    "map_incident",
]
