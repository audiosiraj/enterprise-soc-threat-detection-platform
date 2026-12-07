"""Phase 2: detection rules for the investigation scenarios.

Typical use:
    from soc_engine.parser import parse_file
    from soc_engine.rules import run_rules
    for alert in run_rules(parse_file("datasets/otrf/schtask_create.zip")):
        print(alert.first_seen, alert.rule_id, alert.summary)
"""

from soc_engine.rules.base import CONFIDENCES, SEVERITIES, TACTICS, TECHNIQUES, Alert, Rule
from soc_engine.rules.engine import ALL_RULES, run_rules

__all__ = ["ALL_RULES", "CONFIDENCES", "SEVERITIES", "TACTICS", "TECHNIQUES", "Alert", "Rule", "run_rules"]
