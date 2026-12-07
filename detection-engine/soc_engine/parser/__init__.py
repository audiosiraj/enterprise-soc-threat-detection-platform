"""Phase 1: read Windows event logs and turn them into NormalisedEvent objects.

Typical use:
    from soc_engine.parser import parse_file
    for event in parse_file("datasets/otrf/schtask_create.zip"):
        print(event.timestamp_utc, event.action, event.target_user)
"""

from soc_engine.parser.normaliser import normalise, parse_file
from soc_engine.parser.readers import read_events, read_evtx, read_otrf
from soc_engine.parser.schema import NormalisedEvent, RawEvent

__all__ = [
    "NormalisedEvent",
    "RawEvent",
    "normalise",
    "parse_file",
    "read_events",
    "read_evtx",
    "read_otrf",
]
