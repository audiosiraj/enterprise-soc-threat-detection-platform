"""Phase 8: false-positive analyser. Allowlist entries with a justification, an owner and an
expiry date; a baseline of known-good behaviour; tuning records for changes made to rules.

Typical use:
    from soc_engine.falsepositives import analyse, load_allowlist, load_baseline
    reviews = analyse(alerts, events, load_allowlist(), load_baseline("baselines/baseline.json"))
    for review in reviews:  # review.outcome: "kept", "downscored" or "suppressed"
        assessment = assess_incident(review.incident, environment, known_benign=review.known_benign)
"""

from soc_engine.falsepositives.allowlist import (
    DEFAULT_ALLOWLIST_PATH,
    Allowlist,
    AllowlistEntry,
    load_allowlist,
)
from soc_engine.falsepositives.analyser import AlertReview, IncidentReview, analyse, review_alert, workload
from soc_engine.falsepositives.baseline import (
    DEFAULT_BASELINE_PATH,
    Baseline,
    Fact,
    build_baseline,
    check_alert,
    load_baseline,
    save_baseline,
)
from soc_engine.falsepositives.tuning import DEFAULT_TUNING_PATH, TuningRecord, load_tuning_records

__all__ = [
    "DEFAULT_ALLOWLIST_PATH",
    "DEFAULT_BASELINE_PATH",
    "DEFAULT_TUNING_PATH",
    "AlertReview",
    "Allowlist",
    "AllowlistEntry",
    "Baseline",
    "Fact",
    "IncidentReview",
    "TuningRecord",
    "analyse",
    "build_baseline",
    "check_alert",
    "load_allowlist",
    "load_baseline",
    "load_tuning_records",
    "review_alert",
    "save_baseline",
    "workload",
]
