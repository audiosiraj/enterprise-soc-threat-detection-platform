"""A small Sigma evaluator, so the Sigma rules can be tested on our events before the lab.

pySigma (the library behind the sigma CLI) parses the rules; this module only decides whether a
parsed rule matches an event. It supports what our rules use:

- detection rules: and / or / not, wildcards (contains, startswith, endswith), windash,
  regular expressions (re, with the i flag), numbers, exists, cidr and null
- correlation rules: event_count, value_count, temporal and temporal_ordered, including
  field aliases and correlations built on other correlations

Real SIEM backends convert the same rules into their own query languages; Phase 17 checks
them in Wazuh. This is not a full Sigma engine: anything it does not support raises an error
instead of silently not matching.
"""

import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from sigma.collection import SigmaCollection
from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
)
from sigma.correlations import SigmaCorrelationRule, SigmaCorrelationType
from sigma.rule import SigmaRule
from sigma.types import (
    SigmaBool,
    SigmaCIDRExpression,
    SigmaExists,
    SigmaExpansion,
    SigmaNull,
    SigmaNumber,
    SigmaRegularExpression,
    SigmaRegularExpressionFlag,
    SigmaString,
    SpecialChars,
)

from soc_engine.parser import NormalisedEvent

REPO_ROOT = Path(__file__).resolve().parents[3]
SIGMA_RULES_DIR = REPO_ROOT / "sigma" / "rules"

# Sigma logsource -> (our event source, the event IDs it covers or None for "any").
LOGSOURCE_CATEGORIES = {
    "process_creation": ("sysmon", {1}),
    "registry_set": ("sysmon", {13}),
    "file_event": ("sysmon", {11}),
    "network_connection": ("sysmon", {3}),
    "dns_query": ("sysmon", {22}),
    "ps_script": ("powershell", {4104}),
}
LOGSOURCE_SERVICES = {"security": "security", "system": "system"}


def load_sigma_rules(folder: Path = SIGMA_RULES_DIR) -> SigmaCollection:
    """Every rule in the folder, with correlation references resolved to the rules they name."""
    collection = SigmaCollection.load_ruleset([folder])
    collection.resolve_rule_references()
    return collection


def python_counterpart(rule: SigmaRule | SigmaCorrelationRule) -> list[str]:
    """The PY-... rule IDs named in a Sigma rule's description."""
    return re.findall(r"PY-[A-Z]+-\d{3}", rule.description or "")


# ---------------------------------------------------------------- detection rules


def in_logsource(rule: SigmaRule, event: NormalisedEvent) -> bool:
    logsource = rule.logsource
    if logsource.product not in (None, "windows"):
        return False
    if logsource.category is not None:
        if logsource.category not in LOGSOURCE_CATEGORIES:
            raise NotImplementedError(f"logsource category {logsource.category}")
        source, event_ids = LOGSOURCE_CATEGORIES[logsource.category]
        return event.source == source and event.event_id in event_ids
    if logsource.service is not None:
        if logsource.service not in LOGSOURCE_SERVICES:
            raise NotImplementedError(f"logsource service {logsource.service}")
        return event.source == LOGSOURCE_SERVICES[logsource.service]
    raise NotImplementedError("a logsource needs a category or a service")


def event_fields(event: NormalisedEvent) -> dict[str, str]:
    """The event's own fields plus the header fields Sigma rules use."""
    fields = dict(event.event_data)
    fields["EventID"] = str(event.event_id)
    fields["Provider_Name"] = event.provider or ""
    fields["Channel"] = event.channel or ""
    fields["Computer"] = event.host or ""
    return fields


def rule_matches(rule: SigmaRule, event: NormalisedEvent) -> bool:
    if not in_logsource(rule, event):
        return False
    fields = event_fields(event)
    # A rule can have several conditions; it matches if any of them does.
    return any(_evaluate(cond.parsed, fields) for cond in rule.detection.parsed_condition)


def _evaluate(node, fields: dict[str, str]) -> bool:
    # isinstance checks which class an object belongs to.
    if isinstance(node, ConditionAND):
        return all(_evaluate(arg, fields) for arg in node.args)
    if isinstance(node, ConditionOR):
        return any(_evaluate(arg, fields) for arg in node.args)
    if isinstance(node, ConditionNOT):
        return not _evaluate(node.args[0], fields)
    if isinstance(node, ConditionFieldEqualsValueExpression):
        return value_matches(node.value, _lookup(fields, node.field))
    raise NotImplementedError(f"condition element {type(node).__name__}")


def _lookup(fields: dict[str, str], name: str) -> str | None:
    if name in fields:
        return fields[name]
    lowered = name.lower()
    return next((value for key, value in fields.items() if key.lower() == lowered), None)


def value_matches(value, actual: str | None) -> bool:
    """Does one Sigma value match a field's value (None if the event has no such field)?"""
    if isinstance(value, SigmaExists):
        return (actual is not None) == value.exists
    if isinstance(value, SigmaNull):
        return actual is None or actual == ""
    if actual is None:
        return False
    if isinstance(value, SigmaExpansion):  # e.g. windash: the same value with -, /, dashes
        return any(value_matches(item, actual) for item in value.values)
    if isinstance(value, SigmaString):
        return sigma_string_regex(value).fullmatch(actual) is not None
    if isinstance(value, SigmaNumber):
        return actual.strip() == str(value.number)
    if isinstance(value, SigmaBool):
        return actual.strip().lower() == str(value.boolean).lower()
    if isinstance(value, SigmaRegularExpression):
        flags = 0
        if SigmaRegularExpressionFlag.IGNORECASE in value.flags:
            flags |= re.IGNORECASE  # |= adds a flag: flags = flags | re.IGNORECASE
        if SigmaRegularExpressionFlag.MULTILINE in value.flags:
            flags |= re.MULTILINE
        if SigmaRegularExpressionFlag.DOTALL in value.flags:
            flags |= re.DOTALL
        # pySigma keeps the pattern as a SigmaString; .original is the text written in the rule.
        return re.search(value.regexp.original, actual, flags) is not None
    if isinstance(value, SigmaCIDRExpression):
        try:
            return ipaddress.ip_address(actual.strip()) in value.network
        except ValueError:
            return False
    raise NotImplementedError(f"Sigma value type {type(value).__name__}")


def sigma_string_regex(value: SigmaString) -> re.Pattern:
    """Sigma strings are case-insensitive; * is any text and ? is one character."""
    parts = []
    for part in value.s:
        if part == SpecialChars.WILDCARD_MULTI:
            parts.append(".*")
        elif part == SpecialChars.WILDCARD_SINGLE:
            parts.append(".")
        elif isinstance(part, str):
            parts.append(re.escape(part))
        else:
            raise NotImplementedError(f"Sigma special character {part}")
    return re.compile("".join(parts), re.IGNORECASE | re.DOTALL)


# ---------------------------------------------------------------- correlation rules


@dataclass(frozen=True)
class SigmaHit:
    """One alert from a Sigma rule: the events behind it and the values it was grouped by."""

    title: str
    events: tuple[NormalisedEvent, ...]
    group: tuple[str, ...] = ()

    @property
    def time(self) -> datetime:
        return self.events[-1].timestamp_utc  # a correlation fires when its last event arrives


def run_sigma(collection: SigmaCollection, events: list[NormalisedEvent]) -> list[SigmaHit]:
    """Every alert the collection produces on the events, like a SIEM would show them.

    Base rules named by a correlation produce no alerts of their own, unless the correlation
    says generate: true (the Sigma specification's default).
    """
    events = sorted(events, key=lambda event: (event.timestamp_utc, event.raw_ref))
    quiet = set()
    for rule in collection.rules:
        if isinstance(rule, SigmaCorrelationRule) and not rule.generate:
            quiet.update(id(reference.rule) for reference in rule.rules)

    hits = []
    for rule in collection.rules:
        if id(rule) in quiet:
            continue
        hits.extend(hits_for(rule, events))
    return sorted(hits, key=lambda hit: (hit.time, hit.title))


def hits_for(rule, events: list[NormalisedEvent]) -> list[SigmaHit]:
    if isinstance(rule, SigmaRule):
        return [SigmaHit(rule.title, (event,)) for event in events if rule_matches(rule, event)]
    return _correlate(rule, events)


def _group_value(rule: SigmaCorrelationRule, referenced, hit: SigmaHit) -> tuple[str, ...] | None:
    """The group-by values of one hit of a referenced rule (aliases rename fields per rule).

    The values are read from the hit's last event; for a hit of another correlation that is the
    event that completed it (for example the fifth failed logon of a burst).
    """
    values = []
    for name in rule.group_by:
        field_name = name
        alias = rule.aliases.aliases.get(name)
        if alias is not None:
            mapping = {ref.reference: field for ref, field in alias.mapping.items()}
            field_name = mapping[referenced.reference]
        value = _lookup(event_fields(hit.events[-1]), field_name)
        if value is None:
            return None
        values.append(value)
    return tuple(values)


def _correlate(rule: SigmaCorrelationRule, events: list[NormalisedEvent]) -> list[SigmaHit]:
    window = rule.timespan.seconds
    grouped: dict[tuple, list[tuple[int, SigmaHit]]] = {}
    for position, referenced in enumerate(rule.rules):
        for hit in hits_for(referenced.rule, events):
            group = _group_value(rule, referenced, hit)
            if group is not None:
                grouped.setdefault(group, []).append((position, hit))

    results = []
    for group, items in grouped.items():
        items.sort(key=lambda item: item[1].time)
        if rule.type in (SigmaCorrelationType.EVENT_COUNT, SigmaCorrelationType.VALUE_COUNT):
            results.extend(_count_bursts(rule, group, [hit for _, hit in items], window))
        elif rule.type in (SigmaCorrelationType.TEMPORAL, SigmaCorrelationType.TEMPORAL_ORDERED):
            results.extend(_sequences(rule, group, items, window))
        else:
            raise NotImplementedError(f"correlation type {rule.type}")
    return results


def _count_bursts(rule, group, hits: list[SigmaHit], window: int) -> list[SigmaHit]:
    """Sliding window: one alert per burst that reaches the threshold (like the Python rules)."""

    def measure(chunk: list[SigmaHit]) -> int:
        if rule.type == SigmaCorrelationType.EVENT_COUNT:
            return len(chunk)
        return len({_lookup(event_fields(hit.events[-1]), rule.condition.fieldref) for hit in chunk})

    results, start, end = [], 0, 0
    while end < len(hits):
        while (hits[end].time - hits[start].time).total_seconds() > window:
            start += 1
        if _compare(rule, measure(hits[start : end + 1])):
            events = tuple(event for hit in hits[start : end + 1] for event in hit.events)
            results.append(SigmaHit(rule.title, events, group))
            start = end + 1  # the next alert needs a fresh set of events
        end += 1
    return results


def _sequences(rule, group, items: list[tuple[int, SigmaHit]], window: int) -> list[SigmaHit]:
    """Every referenced rule fired (in the listed order for temporal_ordered) within the window."""
    wanted = len(rule.rules)
    ordered = rule.type == SigmaCorrelationType.TEMPORAL_ORDERED
    results = []
    used_until = None  # hits up to this time already belong to an alert
    for index, (position, first) in enumerate(items):
        if (ordered and position != 0) or (used_until is not None and first.time <= used_until):
            continue
        chain, seen, next_position = [first], {position}, 1
        for later_position, later in items[index + 1 :]:
            if (later.time - first.time).total_seconds() > window:
                break
            if ordered and later_position == next_position:
                chain.append(later)
                next_position += 1
            elif not ordered and later_position not in seen:
                chain.append(later)
                seen.add(later_position)
            if len(chain) == wanted:
                break
        if len(chain) == wanted:
            events = tuple(event for hit in chain for event in hit.events)
            results.append(SigmaHit(rule.title, events, group))
            used_until = chain[-1].time
    return results


def _compare(rule: SigmaCorrelationRule, measured: int) -> bool:
    operator = rule.condition.op.name  # GTE, GT, LTE, LT, EQ, NEQ
    count = rule.condition.count
    return {
        "GTE": measured >= count, "GT": measured > count, "LTE": measured <= count,
        "LT": measured < count, "EQ": measured == count, "NEQ": measured != count,
    }[operator]
