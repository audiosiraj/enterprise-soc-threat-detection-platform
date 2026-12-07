"""Offline threat intelligence: local IOC lists and feed snapshots, listed in feeds.yml.

Every feed is a file on disk, so a lookup needs no network and gives the same answer every run.
- format "csv": the project's own IOC list. One row per indicator with its verdict, category,
  confidence, dates, description and reference.
- format "plain": one indicator per line ("#" starts a comment), the format of many public
  blocklists. feeds.yml gives the verdict, category, confidence and expiry for all its lines,
  and the SHA-256 of the snapshot, so it is pinned like the datasets.

An IP, network, domain or URL entry must have an expiry date: infrastructure changes hands, and
an old indicator would flag its next, innocent owner. An expired entry is still reported, but
marked expired, so it never counts as a match. Expiry is judged on the day of the activity.
"""

import csv
import hashlib
import io
import ipaddress
from dataclasses import dataclass
from datetime import date
from pathlib import Path

import yaml

from soc_engine.threatintel.indicators import FEED_KINDS, Indicator, guess_kind, normalise

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_FEEDS_PATH = REPO_ROOT / "threat-intelligence" / "feeds.yml"
VERDICTS = ("suspicious", "malicious")  # least to most serious
CONFIDENCES = ("low", "medium", "high")
CSV_COLUMNS = (
    "indicator", "type", "verdict", "category", "confidence", "first_seen", "expires", "description", "reference",
)
NEEDS_EXPIRY = {"ip", "cidr", "domain", "url"}  # a file hash never changes owner
FEED_SETTINGS = {
    "name", "path", "format", "description", "test", "sha256", "retrieved", "source", "licence",
    "verdict", "category", "confidence", "expires",
}
PLAIN_REQUIRED = {"verdict", "category", "confidence", "expires"}


@dataclass(frozen=True)
class IntelRecord:
    """One indicator from one feed, with what the feed says about it."""

    indicator: Indicator
    verdict: str  # one of VERDICTS
    category: str  # what it was used for: "command-and-control", "password guessing" ...
    confidence: str  # how sure the feed is (one of CONFIDENCES)
    feed: str
    description: str = ""
    reference: str = ""
    first_seen: date | None = None
    expires: date | None = None
    test: bool = False  # a planted TEST indicator, not a real threat

    def active_on(self, day: date) -> bool:
        return self.expires is None or day <= self.expires


@dataclass(frozen=True)
class IntelMatch:
    record: IntelRecord
    via: str  # "exact match", "parent domain example.net", "network 203.0.113.0/24"
    active: bool  # False: the entry had expired on the day of the activity

    def describe(self) -> str:
        record = self.record
        text = f"{record.feed}: {record.verdict}, {record.category} ({record.confidence} confidence; {self.via})"
        if record.test:
            text += ", planted TEST indicator"
        if not self.active:
            text += f"; EXPIRED {record.expires.isoformat()}, so it does not count"
        return text


class IntelStore:
    """All feed records, indexed for lookups."""

    def __init__(self, records: list[IntelRecord] | None = None) -> None:
        self.records: list[IntelRecord] = []
        self.feeds: list[str] = []
        self._exact: dict[Indicator, list[IntelRecord]] = {}
        self._networks: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, IntelRecord]] = []
        for record in records or []:
            self.add(record)

    def add(self, record: IntelRecord) -> None:
        self.records.append(record)
        if record.feed not in self.feeds:
            self.feeds.append(record.feed)
        if record.indicator.kind == "cidr":
            self._networks.append((ipaddress.ip_network(record.indicator.value), record))
        else:
            self._exact.setdefault(record.indicator, []).append(record)

    def lookup(self, indicator: Indicator, day: date) -> list[IntelMatch]:
        """Every record about the indicator: exact, by parent domain or by network."""
        found = [(record, "exact match") for record in self._exact.get(indicator, [])]
        if indicator.kind == "domain":
            labels = indicator.value.split(".")
            for start in range(1, len(labels) - 1):  # stop before the top-level label ("net")
                parent = Indicator("domain", ".".join(labels[start:]))
                found += [(record, f"parent domain {parent.value}") for record in self._exact.get(parent, [])]
        if indicator.kind == "ip":
            address = ipaddress.ip_address(indicator.value)
            found += [(record, f"network {network}") for network, record in self._networks
                      if network.version == address.version and address in network]
        return [IntelMatch(record, via, record.active_on(day)) for record, via in found]


# ---------------------------------------------------------------- reading feeds


def load_feeds(path: Path = DEFAULT_FEEDS_PATH) -> IntelStore:
    """Load every feed listed in a feeds.yml file. Raises ValueError for any problem."""
    try:
        config = yaml.safe_load(path.read_text(encoding="utf-8"))  # safe_load never builds Python objects
    except yaml.YAMLError as error:
        raise ValueError(f"{path.name} is not valid YAML: {error}") from None
    if not isinstance(config, dict) or set(config) != {"feeds"} or not isinstance(config["feeds"], list):
        raise ValueError(f"{path.name} must hold one setting, feeds: a list of feeds")
    store = IntelStore()
    folder = path.parent.resolve()
    for settings in config["feeds"]:
        for record in read_feed(settings, folder):
            store.add(record)
    return store


def read_feed(settings: object, folder: Path) -> list[IntelRecord]:
    if not isinstance(settings, dict) or not {"name", "path", "format"} <= set(settings):
        raise ValueError("every feed needs a name, a path and a format")
    name = str(settings["name"])
    unknown = set(settings) - FEED_SETTINGS
    if unknown:
        raise ValueError(f"feed {name}: unknown setting(s) {', '.join(sorted(unknown))}")
    file_path = (folder / str(settings["path"])).resolve()
    if not file_path.is_relative_to(folder):  # a feed file must sit inside the feeds folder
        raise ValueError(f"feed {name}: {settings['path']} is outside {folder.name}/")
    data = file_path.read_bytes()
    pinned = settings.get("sha256")
    if pinned and hashlib.sha256(data).hexdigest() != str(pinned).lower():
        raise ValueError(f"feed {name}: SHA-256 does not match the pin in feeds.yml (the file changed)")
    text = data.decode("utf-8-sig")  # utf-8-sig also accepts a file saved with a byte-order mark
    test = settings.get("test") is True
    if settings["format"] == "csv":
        return read_csv_feed(text, name, test)
    if settings["format"] == "plain":
        return read_plain_feed(text, name, settings, test)
    raise ValueError(f"feed {name}: format must be csv or plain")


def _date(value: object, what: str) -> date | None:
    if value in (None, ""):
        return None
    if isinstance(value, date):  # YAML reads 2026-12-31 as a date already
        return value
    try:
        return date.fromisoformat(str(value))
    except ValueError:
        raise ValueError(f"{what} must be a date like 2026-12-31, not {value!r}") from None


def _record(feed: str, values: dict, where: str, test: bool) -> IntelRecord:
    kind = values["type"]
    if kind not in FEED_KINDS:
        raise ValueError(f"{where}: type must be one of {', '.join(FEED_KINDS)}")
    try:
        indicator = normalise(kind, values["indicator"])
    except ValueError as error:
        raise ValueError(f"{where}: {error}") from None
    if values["verdict"] not in VERDICTS:
        raise ValueError(f"{where}: verdict must be one of {', '.join(VERDICTS)}")
    if values["confidence"] not in CONFIDENCES:
        raise ValueError(f"{where}: confidence must be one of {', '.join(CONFIDENCES)}")
    if not values["category"]:
        raise ValueError(f"{where}: category is required")
    expires = _date(values.get("expires"), f"{where}: expires")
    if kind in NEEDS_EXPIRY and expires is None:
        raise ValueError(f"{where}: {kind} indicators need an expiry date (infrastructure changes hands)")
    return IntelRecord(
        indicator=indicator,
        verdict=values["verdict"],
        category=values["category"],
        confidence=values["confidence"],
        feed=feed,
        description=values.get("description") or "",
        reference=values.get("reference") or "",
        first_seen=_date(values.get("first_seen"), f"{where}: first_seen"),
        expires=expires,
        test=test,
    )


def read_csv_feed(text: str, feed: str, test: bool = False) -> list[IntelRecord]:
    reader = csv.DictReader(io.StringIO(text))  # each row becomes a dict keyed by the header
    if tuple(reader.fieldnames or ()) != CSV_COLUMNS:
        raise ValueError(f"feed {feed}: the CSV header must be {','.join(CSV_COLUMNS)}")
    records = []
    for row in reader:
        values = {key: (value or "").strip() for key, value in row.items()}
        records.append(_record(feed, values, f"feed {feed}, line {reader.line_num}", test))
    return records


def read_plain_feed(text: str, feed: str, settings: dict, test: bool = False) -> list[IntelRecord]:
    missing = PLAIN_REQUIRED - set(settings)
    if missing:
        raise ValueError(f"feed {feed}: a plain feed needs {', '.join(sorted(missing))} in feeds.yml")
    records = []
    for number, line in enumerate(text.splitlines(), start=1):
        value = line.split("#", 1)[0].strip()  # text after "#" is a comment
        if not value:
            continue
        values = {
            "indicator": value,
            "type": guess_kind(value),
            "verdict": settings["verdict"],
            "category": str(settings["category"]),
            "confidence": settings["confidence"],
            "expires": settings["expires"],
            "description": str(settings.get("description") or ""),
            "reference": str(settings.get("source") or ""),
        }
        records.append(_record(feed, values, f"feed {feed}, line {number}", test))
    return records
