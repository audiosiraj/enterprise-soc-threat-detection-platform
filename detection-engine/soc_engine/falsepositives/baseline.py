"""Baseline: what normal looked like during a known-good period, to compare new alerts with.

build_baseline() reads events from a period the analyst trusts (for example, last week) and
records each behaviour once as a Fact, with how often and on which hosts it was seen:

  logon       an account logged on successfully from a source (4624)
  process     a program started another program (Sysmon 1, Security 4688)
  command     a program ran with this exact command line
  script      a PowerShell script block ran (4104; compared by the SHA-256 of its text)
  task        a scheduled task was created with this action (4698)
  service     a service was installed with this command (7045, 4697)
  autostart   a registry autostart value was set to this data (Sysmon 13)
  file        a program created this file (Sysmon 11)
  connection  a program connected to this address and port (Sysmon 3)
  dns         a program looked up this name (Sysmon 22)
  group       an account changed this group's members (4728, 4732, 4756)

check_alert() compares an alert's evidence with the baseline. A failed logon (4625) is compared
with successful logons: failures from a source the account normally logs on from point to a
device with an old password, not to an attacker. When every behaviour in the evidence was seen
before, the activity is "established" and the analyser lowers its confidence. A baseline never
hides an alert: only an approved allowlist entry can.

Limits: a baseline can be poisoned (an attacker who was already inside looks normal), so it is
only used for activity after its period. Matching is exact: a command line that changes on every
run (a temporary file name, a date) never matches.
"""

import hashlib
import json
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from types import MappingProxyType

from soc_engine.correlation.incidents import account_name
from soc_engine.parser import NormalisedEvent
from soc_engine.rules import Alert, run_rules
from soc_engine.rules.authentication import logon_source
from soc_engine.rules.base import iso_utc
from soc_engine.rules.helpers import is_event, is_process_start
from soc_engine.rules.persistence import parse_task_xml

BASELINE_FORMAT = "soc-engine-baseline/1"
# Built from real logs, a baseline holds account names, addresses and command lines: the folder
# is git-ignored.
DEFAULT_BASELINE_PATH = Path(__file__).resolve().parents[2] / "baselines" / "baseline.json"
GROUP_EVENTS = (4728, 4732, 4756)
FACT_TEXT = {
    "logon": "{subject} logged on from {detail}",
    "process": "{subject} started {detail}",
    "command": "{subject} ran: {detail}",
    "script": "script block {detail} ran from {subject}",
    "task": "task {subject} runs {detail}",
    "service": "service {subject} runs {detail}",
    "autostart": "{subject} set to {detail}",
    "file": "{subject} created {detail}",
    "connection": "{subject} connected to {detail}",
    "dns": "{subject} looked up {detail}",
    "group": "{subject} changed the members of {detail}",
}
SHOWN_FACTS = 3  # facts listed in a note before "(+N more)"


# order=True lets facts be sorted (by kind, then subject, then detail), for stable output.
@dataclass(frozen=True, order=True)
class Fact:
    kind: str  # one of FACT_TEXT
    subject: str  # who or what acted: an account, a program, a task, a registry value ...
    detail: str  # what it did: a source address, a command line, a destination ...

    def __str__(self) -> str:
        return FACT_TEXT[self.kind].format(subject=self.subject, detail=self.detail)


@dataclass(frozen=True)
class Seen:
    """How often a fact was seen during the baseline, and on which hosts."""

    count: int
    hosts: tuple[str, ...]

    def describe(self) -> str:
        times = "once" if self.count == 1 else f"{self.count} times"
        hosts = "1 host" if len(self.hosts) == 1 else f"{len(self.hosts)} hosts"
        return f"{times} on {hosts}"


@dataclass(frozen=True)
class Baseline:
    start: datetime
    end: datetime
    event_count: int
    facts: Mapping[Fact, Seen]  # read-only (MappingProxyType)
    rule_hits: Mapping[str, int]  # alerts each rule raised on this known-good data
    sources: tuple[str, ...] = ()  # names of the files it was built from

    @property
    def period(self) -> str:
        # A format spec after ":" in an f-string works like strftime for dates and times.
        return f"{self.start:%Y-%m-%d} to {self.end:%Y-%m-%d}"


@dataclass(frozen=True)
class BaselineCheck:
    status: str  # "established", "partly seen", "new", "not comparable" or "overlaps"
    note: str  # one line for the analyst
    seen: tuple[tuple[Fact, Seen], ...] = ()
    unseen: tuple[Fact, ...] = ()


# ---------------------------------------------------------------- behaviours in events


def _lower(text: str | None) -> str:
    return (text or "").strip().lower()  # Windows names and paths are not case-sensitive


def event_facts(event: NormalisedEvent) -> list[Fact]:
    """The behaviours one event shows; [] for events a baseline does not describe."""
    data = event.event_data
    program = _lower(event.process_image) or "(unknown program)"
    if is_event(event, "security", 4624, 4625):
        account = account_name(event.target_user)  # None for built-in and machine accounts
        return [Fact("logon", account, logon_source(event))] if account else []
    if is_process_start(event):
        if not event.process_image:
            return []
        facts = [Fact("process", _lower(event.parent_image) or "(unknown parent)", program)]
        if event.command_line:
            # Exact text, not lower-cased: an encoded command changes meaning with its case.
            facts.append(Fact("command", program, event.command_line.strip()))
        return facts
    if is_event(event, "powershell", 4104):
        digest = hashlib.sha256((data.get("ScriptBlockText") or "").encode("utf-8")).hexdigest()
        return [Fact("script", _lower(data.get("Path")) or "(typed or generated)", digest[:16])]
    if is_event(event, "security", 4698):
        definition = parse_task_xml(data.get("TaskContent"))
        action = definition.actions[0] if definition and definition.actions else "(no readable action)"
        return [Fact("task", _lower(data.get("TaskName")) or "(unnamed)", action.lower())]
    if is_event(event, "system", 7045) or is_event(event, "security", 4697):
        command = data.get("ImagePath") or data.get("ServiceFileName")
        return [Fact("service", _lower(data.get("ServiceName")) or "(unnamed)", _lower(command))]
    if is_event(event, "sysmon", 13):
        return [Fact("autostart", _lower(data.get("TargetObject")), (data.get("Details") or "").strip())]
    if is_event(event, "sysmon", 11):
        return [Fact("file", program, _lower(data.get("TargetFilename")))]
    if is_event(event, "sysmon", 3):
        return [Fact("connection", program, f"{event.dst_ip}:{event.dst_port}")]
    if is_event(event, "sysmon", 22):
        return [Fact("dns", program, _lower(data.get("QueryName")))]
    if is_event(event, "security", *GROUP_EVENTS):
        actor = account_name(event.subject_user) or "(a built-in account)"
        return [Fact("group", actor, _lower(event.group_name) or (event.group_sid or "").upper())]
    return []


# ---------------------------------------------------------------- building and checking


def build_baseline(
    events: Iterable[NormalisedEvent],
    sources: Iterable[str] = (),
    alerts: Iterable[Alert] | None = None,
) -> Baseline:
    """Record every behaviour in events from a period the analyst trusts to be clean.

    The rules also run over the events (or pass their alerts, if already computed): an alert on
    known-good data is a false positive by definition, so rule_hits shows which rules need
    tuning, or that the data was not clean after all.
    """
    ordered = sorted(events, key=lambda event: event.timestamp_utc)
    if not ordered:
        raise ValueError("a baseline needs events from a known-good period")
    counts: Counter[Fact] = Counter()
    hosts: dict[Fact, set[str]] = {}
    for event in ordered:
        if is_event(event, "security", 4625):
            continue  # failures are not normal behaviour; check_alert compares them with successes
        for fact in event_facts(event):
            counts[fact] += 1
            hosts.setdefault(fact, set()).add(_lower(event.host) or "(unknown host)")
    facts = {fact: Seen(counts[fact], tuple(sorted(hosts[fact]))) for fact in sorted(counts)}
    hits = Counter(alert.rule_id for alert in (run_rules(ordered) if alerts is None else alerts))
    return Baseline(
        start=ordered[0].timestamp_utc,
        end=ordered[-1].timestamp_utc,
        event_count=len(ordered),
        facts=MappingProxyType(facts),
        rule_hits=MappingProxyType(dict(sorted(hits.items()))),
        sources=tuple(sources),
    )


def check_alert(alert: Alert, baseline: Baseline) -> BaselineCheck:
    """Compare an alert's evidence with the baseline (see the module notes)."""
    where = f"baseline {baseline.period}"
    if alert.first_seen <= baseline.end:
        return BaselineCheck("overlaps", f"{where} not used: it does not end before this activity, "
                                         "so the activity itself could have shaped it")
    facts: list[Fact] = []
    undescribed = 0  # evidence events of a kind no baseline records (an account creation ...)
    for event in alert.evidence:
        found = event_facts(event)
        if not found:
            undescribed += 1
        for fact in found:
            if fact not in facts:
                facts.append(fact)
    seen = tuple((fact, baseline.facts[fact]) for fact in facts if fact in baseline.facts)
    unseen = tuple(fact for fact in facts if fact not in baseline.facts)
    new = [str(fact) for fact in unseen]
    if undescribed:
        new.append(f"{undescribed} evidence event(s) of a kind a baseline does not record")

    if not facts:
        return BaselineCheck("not comparable", f"{where}: the evidence holds no behaviour a baseline records")
    if not new:
        listed = _list(f"{fact} ({stats.describe()})" for fact, stats in seen)
        return BaselineCheck("established", f"established behaviour, all seen during the {where}: {listed}",
                             seen, unseen)
    if seen:
        return BaselineCheck("partly seen", f"partly new against the {where}: new: {_list(new)}; "
                                            f"seen before: {_list(str(fact) for fact, _ in seen)}", seen, unseen)
    return BaselineCheck("new", f"new behaviour, not seen during the {where}: {_list(new)}", seen, unseen)


def _list(items: Iterable[str], limit: int = SHOWN_FACTS) -> str:
    items = list(items)
    more = f" (+{len(items) - limit} more)" if len(items) > limit else ""
    return "; ".join(items[:limit]) + more


# ---------------------------------------------------------------- saving and loading


def baseline_json(baseline: Baseline) -> str:
    data = {
        "format": BASELINE_FORMAT,
        "sources": list(baseline.sources),
        "start": iso_utc(baseline.start),
        "end": iso_utc(baseline.end),
        "event_count": baseline.event_count,
        "rule_hits": dict(baseline.rule_hits),
        "facts": [
            {"kind": fact.kind, "subject": fact.subject, "detail": fact.detail,
             "count": seen.count, "hosts": list(seen.hosts)}
            for fact, seen in baseline.facts.items()
        ],
    }
    return json.dumps(data, indent=2) + "\n"


def save_baseline(baseline: Baseline, path: str | Path = DEFAULT_BASELINE_PATH) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(baseline_json(baseline), encoding="utf-8", newline="\n")
    return path


def load_baseline(path: str | Path = DEFAULT_BASELINE_PATH) -> Baseline:
    path = Path(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if data.get("format") != BASELINE_FORMAT:
            raise ValueError(f"format is {data.get('format')!r}, expected {BASELINE_FORMAT!r}")
        facts = {
            Fact(item["kind"], item["subject"], item["detail"]): Seen(int(item["count"]), tuple(item["hosts"]))
            for item in data["facts"]
        }
        unknown = sorted({fact.kind for fact in facts} - set(FACT_TEXT))
        if unknown:
            raise ValueError(f"unknown fact kind {', '.join(unknown)}")
        return Baseline(
            start=datetime.fromisoformat(data["start"].replace("Z", "+00:00")),
            end=datetime.fromisoformat(data["end"].replace("Z", "+00:00")),
            event_count=int(data["event_count"]),
            facts=MappingProxyType(facts),
            rule_hits=MappingProxyType({str(rule): int(count) for rule, count in data["rule_hits"].items()}),
            sources=tuple(data["sources"]),
        )
    # A file that is not JSON, or JSON with missing or wrong-typed parts, is one kind of problem.
    except (KeyError, TypeError, AttributeError, ValueError) as error:
        raise ValueError(f"{path.name}: not a valid baseline file ({error})") from None
