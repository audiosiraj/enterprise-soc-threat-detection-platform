"""Phase 4: correlation engine. Joins related alerts into incidents with stages and a timeline.

Typical use:
    from soc_engine.correlation import correlate
    from soc_engine.parser import parse_file
    from soc_engine.rules import run_rules
    alerts = run_rules(parse_file("tests/fixtures/scenario6_multi_stage.jsonl"))
    for incident in correlate(alerts):
        print(incident.incident_id, incident.title)
"""

from soc_engine.correlation.incidents import (
    DEFAULT_SESSION_WINDOW,
    DEFAULT_WINDOW,
    Incident,
    Link,
    Stage,
    correlate,
    workload_summary,
)
from soc_engine.correlation.sequences import PATTERNS, SequenceMatch, StagePattern, find_sequences
from soc_engine.correlation.timeline import TimelineEntry, build_timeline, describe_event

__all__ = [
    "DEFAULT_SESSION_WINDOW",
    "DEFAULT_WINDOW",
    "PATTERNS",
    "Incident",
    "Link",
    "SequenceMatch",
    "Stage",
    "StagePattern",
    "TimelineEntry",
    "build_timeline",
    "correlate",
    "describe_event",
    "find_sequences",
    "workload_summary",
]
