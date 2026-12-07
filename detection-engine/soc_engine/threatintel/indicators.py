"""Indicators of compromise (IOCs): what can be looked up, and where each one was seen.

Kinds: ip, domain, url, md5, sha1 and sha256. Feeds may also list a cidr network (a range of
IPs). normalise() gives every value one canonical form, so a feed entry and a log value compare
equal: lower-case names and hashes, IPs in Python's standard notation, no trailing dot.

Indicators come from an alert's evidence events: source and destination IPs, DNS queries,
destination host names, process hashes, and URLs in command lines, script blocks or the URL a
rule decoded (PY-PS-001 decodes -EncodedCommand).
"""

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

from soc_engine.correlation.incidents import Incident
from soc_engine.parser import NormalisedEvent

KINDS = ("ip", "domain", "url", "md5", "sha1", "sha256")
FEED_KINDS = (*KINDS, "cidr")
HASH_LENGTHS = {"md5": 32, "sha1": 40, "sha256": 64}
# Labels of letters, digits, "-" or "_", at least one dot, and a top-level label of 2+ characters.
DOMAIN = re.compile(r"(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}")
URL = re.compile(r"https?://[^\s'\"()<>]+", re.IGNORECASE)
# RFC 5737 and RFC 3849: addresses reserved for documentation and examples.
DOCUMENTATION_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
)
# RFC 2606 and RFC 6761: names reserved for examples and tests, never real hosts.
RESERVED_SUFFIXES = (".example", ".test", ".invalid", ".localhost")
EXAMPLE_DOMAINS = ("example.com", "example.net", "example.org")


@dataclass(frozen=True)
class Indicator:
    kind: str  # one of FEED_KINDS
    value: str  # canonical form (see normalise)

    def __str__(self) -> str:
        return self.value


@dataclass(frozen=True)
class Sighting:
    """Where an indicator was seen: which field of which event, cited by which alert."""

    field: str  # "dst_ip", "DNS query", "SHA256 hash", "URL in command line" ...
    raw_ref: str
    alert: str  # "A6 PY-NET-001": the incident's alert number and rule


# ---------------------------------------------------------------- canonical values


def normalise(kind: str, value: str) -> Indicator:
    """The canonical Indicator, or ValueError if the value is not a valid `kind`."""
    value = value.strip()
    if kind == "ip":
        return Indicator("ip", str(ipaddress.ip_address(value)))
    if kind == "cidr":
        # strict=False accepts 203.0.113.7/24 and stores the network, 203.0.113.0/24.
        return Indicator("cidr", str(ipaddress.ip_network(value, strict=False)))
    if kind == "domain":
        name = value.lower().rstrip(".")
        if not DOMAIN.fullmatch(name) or is_ip(name):
            raise ValueError(f"not a domain name: {value!r}")
        return Indicator("domain", name)
    if kind == "url":
        return Indicator("url", _normalise_url(value))
    if kind in HASH_LENGTHS:
        digest = value.lower()
        if not re.fullmatch(f"[0-9a-f]{{{HASH_LENGTHS[kind]}}}", digest):
            raise ValueError(f"not a {kind} hash: {value!r}")
        return Indicator(kind, digest)
    raise ValueError(f"unknown indicator type {kind!r} (expected one of {', '.join(FEED_KINDS)})")


def _normalise_url(value: str) -> str:
    parts = urlsplit(value)  # splits a URL into scheme, netloc, path, query and fragment
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        raise ValueError(f"not an http(s) URL: {value!r}")
    host = parts.hostname  # already lower-case; user names and passwords are dropped
    if ":" in host:
        host = f"[{host}]"  # an IPv6 address goes back inside brackets
    if parts.port is not None:  # .port raises ValueError for a port that is not a number
        host = f"{host}:{parts.port}"
    return urlunsplit((parts.scheme.lower(), host, parts.path or "/", parts.query, ""))


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def guess_kind(value: str) -> str:
    """The kind of a bare value from a plain-text feed."""
    value = value.strip()
    if "://" in value:
        return "url"
    if is_ip(value):
        return "ip"
    if "/" in value:
        return "cidr"
    if re.fullmatch(r"[0-9a-fA-F]+", value) and len(value) in (32, 40, 64):
        return {32: "md5", 40: "sha1", 64: "sha256"}[len(value)]
    return "domain"


def url_host(url: Indicator) -> Indicator | None:
    """The host of a URL indicator, as an ip or domain indicator."""
    host = urlsplit(url.value).hostname or ""
    for kind in ("ip", "domain"):
        try:
            return normalise(kind, host)
        except ValueError:
            continue
    return None


def describe(indicator: Indicator) -> str:
    """What kind of address or name this is: context an analyst needs before any lookup."""
    if indicator.kind == "ip":
        address = ipaddress.ip_address(indicator.value)
        if any(address in network for network in DOCUMENTATION_NETWORKS):
            return "documentation address (RFC 5737/3849): used only in examples and tests"
        if address.is_loopback:
            return "loopback address: this computer itself"
        if address.is_private or address.is_link_local:
            return "private address: inside the network, no public reputation exists"
        if address.is_multicast or not address.is_global:
            return "reserved address: not used on the internet"
        return "public internet address"
    if indicator.kind == "cidr":
        network = ipaddress.ip_network(indicator.value)
        if any(network.version == doc.version and network.subnet_of(doc) for doc in DOCUMENTATION_NETWORKS):
            return "documentation network (RFC 5737/3849): used only in examples and tests"
        return "network range"
    if indicator.kind == "domain":
        name = indicator.value
        if name.endswith(RESERVED_SUFFIXES) or any(name == d or name.endswith("." + d) for d in EXAMPLE_DOMAINS):
            return "reserved example name (RFC 2606): used only in examples and tests"
        if name.endswith(".local"):
            return "internal name (.local): no public reputation exists"
        return "domain name"
    if indicator.kind == "url":
        return "web address"
    return f"{indicator.kind.upper()} file hash"


# ---------------------------------------------------------------- finding indicators


def event_indicators(event: NormalisedEvent) -> list[tuple[Indicator, str]]:
    """(indicator, field) pairs found in one event."""
    found = []

    def add(kind: str, value: str | None, field: str) -> None:
        if not value:
            return
        try:
            indicator = normalise(kind, value)
        except ValueError:
            return  # "-", NetBIOS names and other values that are not indicators
        if indicator.kind == "ip" and ipaddress.ip_address(indicator.value).is_unspecified:
            return  # 0.0.0.0 and :: mean "no address"
        found.append((indicator, field))

    add("ip", event.src_ip, "src_ip")
    add("ip", event.dst_ip, "dst_ip")
    add("domain", event.dst_host, "destination host name")
    add("domain", event.event_data.get("QueryName"), "DNS query")
    for algorithm, digest in sorted(event.hashes.items()):
        if algorithm.lower() in HASH_LENGTHS:
            add(algorithm.lower(), digest, f"{algorithm.upper()} hash")
    for field, text in (("command line", event.command_line),
                        ("script block", event.event_data.get("ScriptBlockText"))):
        for match in URL.finditer(text or ""):
            add("url", match.group(0), f"URL in {field}")
    for indicator, field in list(found):
        if indicator.kind == "url":
            host = url_host(indicator)
            if host is not None:
                found.append((host, f"host of a {field}"))
    return found


def incident_sightings(incident: Incident) -> dict[Indicator, list[Sighting]]:
    """Every indicator in the incident's evidence, with each place it was seen (first-seen order)."""
    sightings: dict[Indicator, list[Sighting]] = {}
    for alert in incident.alerts:
        label = f"{incident.ref(alert)} {alert.rule_id}"
        pairs = [(indicator, field, event.raw_ref) for event in alert.evidence
                 for indicator, field in event_indicators(event)]
        pairs += _rule_url(alert.entities.get("url"), alert.evidence[0].raw_ref)
        for indicator, field, raw_ref in pairs:
            sighting = Sighting(field, raw_ref, label)
            seen = sightings.setdefault(indicator, [])
            if sighting not in seen:
                seen.append(sighting)
    return sightings


def _rule_url(url: str | None, raw_ref: str) -> list[tuple[Indicator, str, str]]:
    """A URL the rule itself found, e.g. inside a decoded -EncodedCommand, and its host."""
    try:
        indicator = normalise("url", url or "")
    except ValueError:
        return []
    pairs = [(indicator, "URL found by the rule", raw_ref)]
    host = url_host(indicator)
    if host is not None:
        pairs.append((host, "host of a URL found by the rule", raw_ref))
    return pairs
