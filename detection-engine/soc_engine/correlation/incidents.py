"""Group alerts into incidents (spec Module 3, correlation engine).

Two alerts are linked when they share a correlation key and are close enough in time:

| Key                         | Strength | Links alerts up to | Why                                          |
|-----------------------------|----------|--------------------|----------------------------------------------|
| logon session (logon ID)    | strong   | 24 h apart         | one logon: the same person at the keyboard   |
| process (Sysmon ProcessGuid)| strong   | 24 h apart         | literally the same running program           |
| account and source address  | weak     | 2 h apart          | one account used from one machine            |
| account on host             | weak     | 2 h apart          | the same account active on the same computer |
| external source address     | weak     | 2 h apart          | one outside address hitting many accounts    |

Strong keys are unique, so the 24 h cap only guards against logon IDs reused after a reboot.
Weak keys are shared by normal activity, so they only link alerts close in time: long enough for
the stages of a hands-on intrusion, short enough that a user's normal day is not one incident.

Links chain: when A-B and B-C are linked, A, B and C form one incident. Every link keeps its
reasons, so an incident explains why its alerts belong together.
"""

import hashlib
import ipaddress
from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from itertools import combinations

from soc_engine.correlation.sequences import SequenceMatch, detection_time, find_sequences
from soc_engine.correlation.timeline import TimelineEntry, build_timeline
from soc_engine.parser import NormalisedEvent
from soc_engine.rules import SEVERITIES, TACTICS, Alert
from soc_engine.rules.base import iso_utc
from soc_engine.rules.helpers import is_internal, process_logon_id

DEFAULT_WINDOW = timedelta(hours=2)  # weak keys
DEFAULT_SESSION_WINDOW = timedelta(hours=24)  # strong keys
MULTI_STAGE = 3  # an incident with this many different stages is a multi-stage attack
CONTEXT_MARGIN = timedelta(minutes=5)  # how far around an incident context events are collected
# Too noisy for a timeline: every process loads dozens of DLLs (Sysmon 7).
CONTEXT_SKIP_ACTIONS = {"image_loaded"}

# Logon sessions every service on a host shares: SYSTEM, NETWORK SERVICE and LOCAL SERVICE.
# Joining on them would link unrelated alerts. (The parser already drops "0x0", "no session".)
SHARED_LOGON_IDS = {"0x3e7", "0x3e4", "0x3e5"}
# Accounts Windows itself uses on every computer.
BUILTIN_ACCOUNTS = {"system", "local service", "network service", "anonymous logon"}
# What rules write when they know no name: never a correlation key or an affected account.
PLACEHOLDER_NAMES = {"", "-", "(none)", "unknown member"}
# Entities that name an account involved in the alert.
ACCOUNT_ENTITIES = ("user", "member", "new_account")


@dataclass(frozen=True)
class Key:
    """Something two alerts can share. Frozen dataclasses can go in sets (they are hashable)."""

    kind: str
    value: str  # what the alerts share, as shown to the analyst
    strong: bool


@dataclass(frozen=True)
class Link:
    """Why two alerts of an incident belong together."""

    first: Alert
    second: Alert
    reasons: tuple[str, ...]


@dataclass(frozen=True)
class Stage:
    """One attack stage (ATT&CK tactic) seen in an incident."""

    tactic: str
    detected_at: datetime  # detection time of its first alert
    alerts: tuple[Alert, ...]


@dataclass(frozen=True)
class Incident:
    incident_id: str
    title: str
    alerts: tuple[Alert, ...]  # oldest first
    links: tuple[Link, ...]
    stages: tuple[Stage, ...]  # in the order they were detected
    sequences: tuple[SequenceMatch, ...]
    timeline: tuple[TimelineEntry, ...]
    hosts: tuple[str, ...]  # potentially affected endpoints
    accounts: tuple[str, ...]  # potentially affected accounts
    ip_addresses: tuple[str, ...]
    techniques: tuple[str, ...]

    @property
    def first_seen(self) -> datetime:
        return min(alert.first_seen for alert in self.alerts)

    @property
    def last_seen(self) -> datetime:
        return max(alert.last_seen for alert in self.alerts)

    @property
    def multi_stage(self) -> bool:
        return len(self.stages) >= MULTI_STAGE

    def ref(self, alert: Alert) -> str:
        """An alert's short name inside this incident: A1 is the oldest."""
        for number, own in enumerate(self.alerts, start=1):
            if own is alert:  # "is": the same object, not just an equal one
                return f"A{number}"
        raise ValueError(f"{alert.rule_id} is not part of {self.incident_id}")

    def to_dict(self) -> dict:
        """A JSON-ready copy; alerts are referred to as A1, A2, ..."""
        return {
            "incident_id": self.incident_id,
            "title": self.title,
            "first_seen": iso_utc(self.first_seen),
            "last_seen": iso_utc(self.last_seen),
            "multi_stage": self.multi_stage,
            "alert_count": len(self.alerts),
            "hosts": list(self.hosts),
            "accounts": list(self.accounts),
            "ip_addresses": list(self.ip_addresses),
            "techniques": list(self.techniques),
            "stages": [
                {
                    "tactic": stage.tactic,
                    "detected_at": iso_utc(stage.detected_at),
                    "alerts": [self.ref(alert) for alert in stage.alerts],
                }
                for stage in self.stages
            ],
            "sequences": [
                {
                    "name": match.pattern.name,
                    "stages": list(match.pattern.stages),
                    "meaning": match.pattern.meaning,
                    "alerts": [self.ref(alert) for alert in match.alerts],
                }
                for match in self.sequences
            ],
            "alerts": [{"ref": self.ref(alert), **alert.to_dict()} for alert in self.alerts],
            "links": [
                {"alerts": [self.ref(link.first), self.ref(link.second)], "reasons": list(link.reasons)}
                for link in self.links
            ],
            "timeline": [entry.to_dict() for entry in self.timeline],
        }


# ---------------------------------------------------------------- correlation keys


def account_name(user: str | None) -> str | None:
    """'LAB\\Bob' -> 'bob'; None for built-in and machine accounts.

    The domain is dropped, as PY-AUTH-003 does: failed logons carry whatever domain the
    attacker typed. Machine accounts (WS01$) act for the whole computer, so they link nothing.
    """
    if not user or user.startswith("("):  # "(no account name)" and similar placeholders
        return None
    name = user.rsplit("\\", 1)[-1].split("@", 1)[0].strip().lower()
    if name in PLACEHOLDER_NAMES or name in BUILTIN_ACCOUNTS or name.endswith("$"):
        return None
    return name


def usable_ip(text: str | None) -> str | None:
    """A real address in one spelling; None for "-", loopback and 0.0.0.0."""
    try:
        address = ipaddress.ip_address((text or "").strip())
    except ValueError:  # "-", empty or not an address
        return None
    if address.is_loopback or address.is_unspecified:
        return None
    return str(address)


def session_key(host: str | None, logon_id: str | None) -> Key | None:
    host = (host or "").lower()
    if host and logon_id and logon_id not in SHARED_LOGON_IDS:
        return Key("logon session", f"{logon_id} on {host}", strong=True)
    return None


def process_key(host: str | None, process_guid: str | None) -> Key | None:
    host = (host or "").lower()
    if host and process_guid:
        return Key("process", f"{process_guid.lower()} on {host}", strong=True)
    return None


def correlation_keys(alert: Alert) -> set[Key]:
    entities = alert.entities
    host = (alert.host or "").lower()
    strong = (
        session_key(alert.host, entities.get("logon_id")),
        process_key(alert.host, entities.get("process_guid")),
    )
    keys = {key for key in strong if key}

    source = usable_ip(entities.get("src_ip"))
    user = account_name(entities.get("user"))
    if user and source:
        keys.add(Key("account and source address", f"{user} from {source}", strong=False))
    for entity in ACCOUNT_ENTITIES:
        name = account_name(entities.get(entity))
        if name and host:
            keys.add(Key("account on host", f"{name} on {host}", strong=False))
    if source and not is_internal(source):
        keys.add(Key("external source address", source, strong=False))
    return keys


def event_keys(event: NormalisedEvent) -> set[Key]:
    """A raw event's strong keys: its logon session, its process and its parent process."""
    candidates = (
        session_key(event.host, process_logon_id(event)),
        process_key(event.host, event.process_guid),
        process_key(event.host, event.parent_process_guid),  # a child of an alert's process
    )
    return {key for key in candidates if key}


def time_gap(a: Alert, b: Alert) -> timedelta:
    """How far apart two alerts are: zero when their evidence overlaps in time."""
    earlier, later = (a, b) if a.first_seen <= b.first_seen else (b, a)
    return max(later.first_seen - earlier.last_seen, timedelta(0))


def alert_sort_key(alert: Alert) -> tuple:
    return (alert.first_seen, alert.rule_id, alert.evidence[0].raw_ref)


class Groups:
    """Union-find (disjoint sets): every item starts in its own group; join() merges two groups.

    Each item points to a parent; following parents leads to the group's representative.
    """

    def __init__(self, size: int):
        self.parent = list(range(size))

    def find(self, item: int) -> int:
        while self.parent[item] != item:
            self.parent[item] = self.parent[self.parent[item]]  # skip a level: keeps paths short
            item = self.parent[item]
        return item

    def join(self, a: int, b: int) -> None:
        self.parent[self.find(a)] = self.find(b)


# ---------------------------------------------------------------- incidents


def correlate(
    alerts: Iterable[Alert],
    events: Iterable[NormalisedEvent] = (),
    window: timedelta = DEFAULT_WINDOW,
    session_window: timedelta = DEFAULT_SESSION_WINDOW,
) -> list[Incident]:
    """Group alerts into incidents, oldest incident first. Every alert is in exactly one.

    events: the raw events the alerts came from (optional). Events in the same logon session or
    process as an incident's alerts, up to CONTEXT_MARGIN around it, join its timeline as context.
    Pass the alerts and events of ONE environment (one dataset or one lab), as for run_rules.
    """
    by_key: defaultdict[Key, list[NormalisedEvent]] = defaultdict(list)
    for event in events:
        for key in event_keys(event):
            by_key[key].append(event)

    ordered = sorted(alerts, key=alert_sort_key)
    keys = [correlation_keys(alert) for alert in ordered]
    groups = Groups(len(ordered))
    links: list[tuple[int, int, tuple[str, ...]]] = []

    for i, j in combinations(range(len(ordered)), 2):  # every pair of alerts once
        gap = time_gap(ordered[i], ordered[j])
        shared = sorted(keys[i] & keys[j], key=lambda key: (not key.strong, key.kind, key.value))
        reasons = tuple(
            f"same {key.kind}: {key.value}"
            for key in shared
            if gap <= (session_window if key.strong else window)
        )
        if reasons:
            groups.join(i, j)
            links.append((i, j, reasons))

    members: defaultdict[int, list[int]] = defaultdict(list)
    for position in range(len(ordered)):
        members[groups.find(position)].append(position)
    incidents = [_build_incident(ordered, indexes, links, keys, by_key) for indexes in members.values()]
    incidents.sort(key=lambda incident: (incident.first_seen, incident.incident_id))
    return incidents


def _build_incident(
    ordered: list[Alert],
    indexes: list[int],
    links: list[tuple],
    keys: list[set[Key]],
    by_key: dict[Key, list[NormalisedEvent]],
) -> Incident:
    alerts = tuple(ordered[position] for position in indexes)  # indexes ascend: oldest first
    members = set(indexes)
    own_links = tuple(
        Link(ordered[i], ordered[j], reasons) for i, j, reasons in links if i in members
    )
    context = _context_events(alerts, [keys[position] for position in indexes], by_key)
    stages = _stages(alerts)
    hosts = tuple(sorted({alert.host for alert in alerts if alert.host}, key=str.lower))
    return Incident(
        incident_id=_incident_id(alerts),
        title=_title(alerts, stages, hosts),
        alerts=alerts,
        links=own_links,
        stages=stages,
        sequences=find_sequences(alerts),
        timeline=build_timeline(alerts, context),
        hosts=hosts,
        accounts=involved_accounts(alerts),
        ip_addresses=_ip_addresses(alerts),
        techniques=tuple(dict.fromkeys(technique for alert in alerts for technique in alert.mitre)),
    )


def _context_events(
    alerts: tuple[Alert, ...], alert_keys: list[set[Key]], by_key: dict[Key, list[NormalisedEvent]]
) -> list[NormalisedEvent]:
    """Events sharing a logon session or process with the alerts, near the incident in time."""
    start = min(alert.first_seen for alert in alerts) - CONTEXT_MARGIN
    end = max(alert.last_seen for alert in alerts) + CONTEXT_MARGIN
    found: dict[str, NormalisedEvent] = {}
    for key in set().union(*alert_keys):
        if not key.strong:  # weak keys (an account, an address) would pull in normal activity
            continue
        for event in by_key.get(key, ()):
            if start <= event.timestamp_utc <= end and event.action not in CONTEXT_SKIP_ACTIONS:
                found.setdefault(event.raw_ref, event)
    return list(found.values())


def _stages(alerts: tuple[Alert, ...]) -> tuple[Stage, ...]:
    by_tactic: defaultdict[str, list[Alert]] = defaultdict(list)
    for alert in sorted(alerts, key=lambda alert: (detection_time(alert), alert.rule_id)):
        by_tactic[alert.tactic].append(alert)
    stages = [Stage(tactic, detection_time(group[0]), tuple(group)) for tactic, group in by_tactic.items()]
    # Same detection time: fall back to the usual order of an intrusion (TACTICS).
    stages.sort(key=lambda stage: (stage.detected_at, TACTICS.index(stage.tactic)))
    return tuple(stages)


def _incident_id(alerts: tuple[Alert, ...]) -> str:
    """Stable: the same alerts always give the same ID, on any computer."""
    digest = hashlib.sha256()
    for alert in alerts:
        digest.update(alert.rule_id.encode())
        for event in alert.evidence:
            digest.update(f"|{event.raw_ref}".encode())
        digest.update(b"\n")
    return f"INC-{alerts[0].first_seen:%Y%m%d}-{digest.hexdigest()[:8]}"


def _title(alerts: tuple[Alert, ...], stages: tuple[Stage, ...], hosts: tuple[str, ...]) -> str:
    where = ", ".join(hosts) or "an unknown host"
    if len(stages) >= MULTI_STAGE:
        return f"Multi-stage attack on {where}: " + " -> ".join(stage.tactic for stage in stages)
    # Otherwise the most severe alert names the incident (the oldest one if several tie).
    headline = sorted(alerts, key=lambda alert: (-SEVERITIES.index(alert.base_severity), alert.first_seen))[0]
    others = len(alerts) - 1
    if others == 0:
        return f"{headline.rule_name} on {where}"
    return f"{headline.rule_name} and {others} related alert{'s' if others > 1 else ''} on {where}"


def involved_accounts(alerts: Sequence[Alert]) -> tuple[str, ...]:
    """Every account the alerts name (users, group members, new accounts, spray targets)."""
    found: dict[str, str] = {}  # lower-case spelling -> first spelling seen
    for alert in alerts:
        names = [alert.entities.get(entity) for entity in ACCOUNT_ENTITIES]
        names += (alert.entities.get("accounts") or "").split(", ")  # password spray targets
        for name in names:
            if name and name.lower() not in PLACEHOLDER_NAMES and not name.startswith("("):
                found.setdefault(name.lower(), name)
    return tuple(sorted(found.values(), key=str.lower))


def _ip_addresses(alerts: tuple[Alert, ...]) -> tuple[str, ...]:
    found = set()
    for alert in alerts:
        candidates = [alert.entities.get("src_ip"), alert.entities.get("dst_ip")]
        # PY-NET-002 lists "address:port" pairs; rsplit(":", 1) cuts the port off the right.
        candidates += [pair.rsplit(":", 1)[0] for pair in (alert.entities.get("destinations") or "").split(", ")]
        found |= {ip for ip in map(usable_ip, candidates) if ip}
    # IPv4 and IPv6 addresses cannot be compared with each other, so sort by version first.
    return tuple(sorted(found, key=lambda ip: (ipaddress.ip_address(ip).version, ipaddress.ip_address(ip))))


def workload_summary(alert_count: int, incidents: Sequence[Incident]) -> str:
    """'7 alerts -> 2 incidents (71% fewer items to triage)'."""
    if alert_count == 0:
        return "0 alerts -> 0 incidents"
    saved = round(100 * (1 - len(incidents) / alert_count))
    return (
        f"{alert_count} alert{'s' if alert_count != 1 else ''} -> "
        f"{len(incidents)} incident{'s' if len(incidents) != 1 else ''} ({saved}% fewer items to triage)"
    )
