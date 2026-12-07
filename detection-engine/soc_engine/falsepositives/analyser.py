"""False-positive analyser (spec Module 7): which alerts are probably benign, and why.

Two kinds of evidence that activity is normal:
  allowlist  a human decision with an owner, a justification and an expiry date. Only an active
             allowlist entry can suppress an alert.
  baseline   behaviour seen during a known-good period. It can only down-score.

Each alert gets a review: keep, downscore or suppress, with the reasons. The decision is then
made per incident, after correlation:
  suppressed   every alert in it is suppressed: it leaves the queue for the suppression log
  downscored   every alert is explained (suppressed or down-scored): it stays in the queue, and
               Phase 5's "known benign activity" factor lowers its confidence
  kept         at least one alert is not explained: the incident keeps its full confidence and
               the explained alerts are listed as notes. An approved tool or account linked to
               unexplained suspicious activity is what an attacker hiding behind an allowlist
               looks like.

Why false positives matter: each one costs analyst time, and a queue full of them trains
analysts to close alerts without reading them (alert fatigue), which is how real attacks are
missed. Every decision keeps its reasons, so suppressions can be audited.
"""

from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from soc_engine.correlation import Incident, correlate
from soc_engine.falsepositives.allowlist import Allowlist
from soc_engine.falsepositives.baseline import Baseline, check_alert
from soc_engine.parser import NormalisedEvent
from soc_engine.rules import Alert

ALERT_ACTIONS = ("keep", "downscore", "suppress")  # weakest first
OUTCOMES = ("kept", "downscored", "suppressed")


@dataclass(frozen=True)
class AlertReview:
    alert: Alert
    action: str  # one of ALERT_ACTIONS
    reasons: tuple[str, ...] = ()  # why the alert is probably benign (none when kept)
    notes: tuple[str, ...] = ()  # context that changed nothing: expired entries, new behaviour ...


def stronger(first: str, second: str) -> str:
    """The stronger of two actions: suppress > downscore > keep."""
    return max(first, second, key=ALERT_ACTIONS.index)


def review_alert(alert: Alert, allowlist: Allowlist = Allowlist(), baseline: Baseline | None = None) -> AlertReview:
    """Check one alert against the allowlist and the baseline.

    Allowlist dates are judged on the day of the activity, as threat-intelligence expiry is.
    """
    day = alert.last_seen.date()
    action, reasons, notes = "keep", [], []
    for entry in allowlist.matching(alert):
        if entry.active_on(day):
            reasons.append(f"allowlist {entry.describe()}")
            action = stronger(action, entry.action)
        else:
            notes.append(f"allowlist {entry.entry_id} matches but {entry.why_inactive(day)}: not applied")
    if baseline is not None:
        check = check_alert(alert, baseline)
        if check.status == "established":
            reasons.append(check.note)
            action = stronger(action, "downscore")
        else:
            notes.append(check.note)
        hits = baseline.rule_hits.get(alert.rule_id, 0)
        if hits and check.status != "overlaps":
            notes.append(f"{alert.rule_id} fired {hits} time(s) on the known-good baseline data: "
                         "a tuning candidate (threshold, exclusion or allowlist entry)")
    return AlertReview(alert, action, tuple(reasons), tuple(notes))


@dataclass(frozen=True)
class IncidentReview:
    incident: Incident
    reviews: tuple[AlertReview, ...]  # one per alert, in the incident's order (A1 first)

    @property
    def outcome(self) -> str:
        actions = {review.action for review in self.reviews}
        if actions == {"suppress"}:
            return "suppressed"
        if "keep" not in actions:
            return "downscored"
        return "kept"

    def label(self, review: AlertReview) -> str:
        return f"{self.incident.ref(review.alert)} {review.alert.rule_id}"

    @property
    def known_benign(self) -> tuple[str, ...]:
        """Reasons for Phase 5's "known benign activity" factor; empty unless every alert is explained."""
        if self.outcome == "kept":
            return ()
        return tuple(f"{self.label(review)}: {reason}" for review in self.reviews for reason in review.reasons)

    @property
    def notes(self) -> tuple[str, ...]:
        notes = []
        explained = [self.label(review) for review in self.reviews if review.action != "keep"]
        if self.outcome == "kept" and explained:
            unexplained = [self.label(review) for review in self.reviews if review.action == "keep"]
            notes.append(f"{', '.join(explained)} looks benign, but {', '.join(unexplained)} is not "
                         "explained: the incident keeps its full confidence")
        for review in self.reviews:
            notes.extend(f"{self.label(review)}: {note}" for note in review.notes)
        return tuple(notes)

    def to_dict(self) -> dict:
        return {
            "incident_id": self.incident.incident_id,
            "title": self.incident.title,
            "outcome": self.outcome,
            "alerts": [
                {"ref": self.incident.ref(review.alert), "rule_id": review.alert.rule_id,
                 "action": review.action, "reasons": list(review.reasons), "notes": list(review.notes)}
                for review in self.reviews
            ],
            "known_benign": list(self.known_benign),
            "notes": list(self.notes),
        }


def analyse(
    alerts: Iterable[Alert],
    events: Iterable[NormalisedEvent] = (),
    allowlist: Allowlist = Allowlist(),
    baseline: Baseline | None = None,
) -> list[IncidentReview]:
    """Review every alert, correlate them into incidents and decide per incident (oldest first).

    events: the raw events the alerts came from, passed on to correlate() for context.
    """
    alerts = list(alerts)
    # id() is an object's identity number. An Alert holds a dict, so it cannot be a dict key
    # itself, but its id can, while the alert exists.
    reviews = {id(alert): review_alert(alert, allowlist, baseline) for alert in alerts}
    return [
        IncidentReview(incident, tuple(reviews[id(alert)] for alert in incident.alerts))
        for incident in correlate(alerts, events)
    ]


def workload(reviews: Sequence[IncidentReview]) -> str:
    """One line on what the review saved: how many incidents left or dropped down the queue."""
    alert_count = sum(len(review.reviews) for review in reviews)
    outcomes = Counter(review.outcome for review in reviews)
    return (f"{alert_count} alert(s) in {len(reviews)} incident(s): {outcomes['suppressed']} suppressed, "
            f"{outcomes['downscored']} down-scored, {outcomes['kept']} kept")
