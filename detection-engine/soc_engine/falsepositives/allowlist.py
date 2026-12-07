"""Allowlist: activity the SOC has reviewed and approved, each entry with a reason, an owner and an
expiry date (config/allowlist.yml).

An entry names:
  rules          the rule IDs it covers. Never "every rule": an approval is for one behaviour.
  match          entity values (see ENTITY_NAMES) that must ALL match: a case-insensitive pattern
                 (* is any text, ? one character), or an IP address or network for *_ip names
  action         suppress  - the alert leaves the triage queue but goes to the suppression log
                             with this entry, so nothing disappears silently
                 downscore - the alert stays; Phase 5's "known benign activity" factor lowers
                             its confidence, with the justification as the reason
  justification  why the activity is legitimate; owner: who approved it; reference: a ticket
  created, expires
                 the entry applies only from `created` to `expires` (at most MAX_LIFETIME), judged
                 on the day of the activity, so re-running old logs gives the same answer

Expired entries are reported so someone reviews or removes them: an allowlist that only grows
becomes a place for attackers to hide.
"""

import fnmatch
import ipaddress
import re
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from pathlib import Path

import yaml

from soc_engine.rules import ALL_RULES, Alert

DEFAULT_ALLOWLIST_PATH = Path(__file__).resolve().parents[2] / "config" / "allowlist.yml"
ACTIONS = ("downscore", "suppress")  # weakest first
ENTRY_ID = re.compile(r"AL-\d{3,}")
FIELDS = ("id", "rules", "match", "action", "justification", "owner", "created", "expires", "reference")
REQUIRED = FIELDS[:-1]  # every field but the reference
MAX_LIFETIME = timedelta(days=365)  # every approval is reviewed again at least once a year
MIN_JUSTIFICATION = 20  # characters: "ok" or "known tool" is not a reason
RULE_IDS = frozenset(rule.rule_id for rule in ALL_RULES)

# Entity names an entry may match: the stable values the rules put in Alert.entities.
ENTITY_NAMES = frozenset({
    "host", "user", "src_ip", "src_host", "dst_ip", "dst_port", "logon_type", "accounts",
    "process", "parent_process", "processes", "script_path", "url", "task", "action", "run_as",
    "registry_key", "registry_value", "file", "service", "service_command", "service_account",
    "destinations", "dns_names", "group", "group_sid", "member", "member_sid", "new_account",
    "new_account_sid",
})
# Values that change every time (IDs and counts). An entry on them would describe one past
# alert, not a repeatable approved behaviour, so they are refused with an explanation.
PER_OCCURRENCE = frozenset({
    "logon_id", "process_id", "process_guid", "script_block_id", "port_count", "account_count",
})
# The widest networks an entry may name (/24 is 256 IPv4 addresses): name specific machines.
MIN_PREFIX = {4: 24, 6: 64}


@dataclass(frozen=True)
class AllowlistEntry:
    entry_id: str
    rules: tuple[str, ...]
    # (entity name, pattern) pairs: a tuple, not a dict, so a loaded entry cannot be changed.
    match: tuple[tuple[str, str], ...]
    action: str
    justification: str
    owner: str
    created: date
    expires: date
    reference: str | None = None

    def active_on(self, day: date) -> bool:
        return self.created <= day <= self.expires

    def matches(self, alert: Alert) -> bool:
        """True when the alert comes from one of the entry's rules and every condition matches."""
        if alert.rule_id not in self.rules:
            return False
        return all(value_matches(name, pattern, alert.entities.get(name)) for name, pattern in self.match)

    def why_inactive(self, day: date) -> str:
        if day > self.expires:
            return f"expired on {self.expires}"
        return f"applies only from {self.created}"

    def describe(self) -> str:
        ticket = f", {self.reference}" if self.reference else ""
        return (f"{self.entry_id} ({self.action}; approved by {self.owner}{ticket}; "
                f"valid until {self.expires}): {self.justification}")


@dataclass(frozen=True)
class Allowlist:
    entries: tuple[AllowlistEntry, ...] = ()
    source: str = "no allowlist"

    def matching(self, alert: Alert) -> list[AllowlistEntry]:
        """Every entry that matches the alert, active or not (the caller checks the dates)."""
        return [entry for entry in self.entries if entry.matches(alert)]

    def expired(self, today: date) -> list[AllowlistEntry]:
        return [entry for entry in self.entries if entry.expires < today]


def value_matches(name: str, pattern: str, value: str | None) -> bool:
    if not value:
        return False
    if name.endswith("_ip"):
        try:
            # "in" checks whether the address lies inside the network; a single address
            # pattern becomes a network of one (/32).
            return ipaddress.ip_address(value) in ipaddress.ip_network(pattern, strict=False)
        except ValueError:
            return False  # the value is not an IP address
    # fnmatchcase compares exactly as given; lower-casing both sides makes the match
    # case-insensitive on every operating system (plain fnmatch would depend on the OS).
    return fnmatch.fnmatchcase(value.lower(), pattern.lower())


# ---------------------------------------------------------------- loading and checking


def load_allowlist(path: str | Path = DEFAULT_ALLOWLIST_PATH) -> Allowlist:
    """Read and check an allowlist file. Raises ValueError naming the entry and the problem."""
    path = Path(path)
    data = yaml.safe_load(path.read_text(encoding="utf-8"))  # safe_load builds plain data only
    if not isinstance(data, dict) or set(data) != {"entries"} or not isinstance(data["entries"], list):
        raise ValueError(f"{path.name}: must hold one setting, entries (a list)")
    entries: list[AllowlistEntry] = []
    for number, raw in enumerate(data["entries"], start=1):
        entry = read_entry(raw, f"{path.name}: entry {number}")
        if any(entry.entry_id == other.entry_id for other in entries):
            raise ValueError(f"{path.name}: entry {number}: id {entry.entry_id} is used twice")
        entries.append(entry)
    return Allowlist(tuple(entries), path.name)


def read_entry(raw: object, where: str) -> AllowlistEntry:
    if not isinstance(raw, dict):
        raise ValueError(f"{where}: must be a set of settings ({', '.join(REQUIRED)})")
    unknown = sorted(str(key) for key in raw if key not in FIELDS)
    if unknown:
        raise ValueError(f"{where}: unknown setting {', '.join(unknown)} (allowed: {', '.join(FIELDS)})")
    missing = [key for key in REQUIRED if raw.get(key) in (None, "", [], {})]
    if missing:
        raise ValueError(f"{where}: missing {', '.join(missing)}")

    entry_id = str(raw["id"])
    if not ENTRY_ID.fullmatch(entry_id):
        raise ValueError(f"{where}: id {entry_id!r} must look like AL-001")
    where = f"{where} ({entry_id})"

    rules = raw["rules"]
    if not isinstance(rules, list) or not all(isinstance(rule, str) for rule in rules):
        raise ValueError(f"{where}: rules must be a list of rule IDs, such as [PY-NET-003]")
    for rule in rules:
        if rule not in RULE_IDS:
            raise ValueError(f"{where}: unknown rule {rule}")

    action = raw["action"]
    if action not in ACTIONS:
        raise ValueError(f"{where}: action must be one of {', '.join(ACTIONS)}")
    justification = " ".join(str(raw["justification"]).split())  # folds line breaks and spaces
    if len(justification) < MIN_JUSTIFICATION:
        raise ValueError(f"{where}: the justification must explain why the activity is legitimate "
                         f"(at least {MIN_JUSTIFICATION} characters)")
    created, expires = _day(raw["created"], "created", where), _day(raw["expires"], "expires", where)
    if expires < created:
        raise ValueError(f"{where}: expires ({expires}) is before created ({created})")
    if expires - created > MAX_LIFETIME:
        raise ValueError(f"{where}: an entry may last at most {MAX_LIFETIME.days} days; "
                         "renew it after a review instead")
    reference = raw.get("reference")
    return AllowlistEntry(
        entry_id=entry_id,
        rules=tuple(rules),
        match=_conditions(raw["match"], where),
        action=action,
        justification=justification,
        owner=str(raw["owner"]),
        created=created,
        expires=expires,
        reference=str(reference) if reference else None,
    )


def _conditions(raw: object, where: str) -> tuple[tuple[str, str], ...]:
    if not isinstance(raw, dict):
        raise ValueError(f"{where}: match must map entity names to values, such as src_ip: 10.10.40.5")
    conditions = []
    for name, value in raw.items():
        if name in PER_OCCURRENCE:
            raise ValueError(f"{where}: {name} changes every time; match on stable values "
                             "(host, user, process, src_ip ...)")
        if name not in ENTITY_NAMES:
            raise ValueError(f"{where}: unknown entity {name!r} (allowed: {', '.join(sorted(ENTITY_NAMES))})")
        pattern = str(value).strip() if isinstance(value, (str, int)) else ""
        if not pattern:
            raise ValueError(f"{where}: {name} needs a value")
        if not pattern.strip("*?"):
            raise ValueError(f"{where}: {name}: {pattern!r} matches everything; name the approved value")
        if name.endswith("_ip"):
            _check_network(name, pattern, where)
        conditions.append((name, pattern))
    return tuple(conditions)


def _check_network(name: str, pattern: str, where: str) -> None:
    try:
        network = ipaddress.ip_network(pattern, strict=False)
    except ValueError:
        raise ValueError(f"{where}: {name}: {pattern!r} is not an IP address or network") from None
    if network.prefixlen < MIN_PREFIX[network.version]:
        raise ValueError(f"{where}: {name}: {pattern} is too broad; name specific machines "
                         f"(/{MIN_PREFIX[network.version]} or narrower)")


def _day(value: object, name: str, where: str) -> date:
    # YAML reads 2026-12-01 as a date already; a quoted "2026-12-01" arrives as text.
    # datetime is a subclass of date, so it is checked first: a time of day is not wanted here.
    if isinstance(value, datetime):
        raise ValueError(f"{where}: {name} must be a date (YYYY-MM-DD) without a time")
    if isinstance(value, date):
        return value
    try:
        return date.fromisoformat(str(value))
    except ValueError:
        raise ValueError(f"{where}: {name} must be a date (YYYY-MM-DD), not {value!r}") from None
