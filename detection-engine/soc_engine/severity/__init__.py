"""Phase 5: severity and confidence engine. Two separate, explainable scores and a priority.

Typical use:
    from soc_engine.severity import assess_incident, load_environment
    environment = load_environment()  # config/environment.yml
    for incident in correlate(alerts, events):
        assessment = assess_incident(incident, environment)
        print(assessment.priority, assessment.severity.band, assessment.confidence.band)
        print("\\n".join(assessment.severity.explain()))
"""

from soc_engine.severity.environment import (
    DEFAULT_ENVIRONMENT_PATH,
    Asset,
    Environment,
    load_environment,
)
from soc_engine.severity.scoring import (
    PRIORITY,
    PRIORITY_MEANINGS,
    Assessment,
    Factor,
    Score,
    assess,
    assess_alert,
    assess_incident,
)

__all__ = [
    "DEFAULT_ENVIRONMENT_PATH",
    "PRIORITY",
    "PRIORITY_MEANINGS",
    "Assessment",
    "Asset",
    "Environment",
    "Factor",
    "Score",
    "assess",
    "assess_alert",
    "assess_incident",
    "load_environment",
]
