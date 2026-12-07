"""A small file cache for online lookups, so the same indicator is not queried again and again.

Free API tiers have daily quotas (AbuseIPDB: 1,000 checks a day on the Standard plan;
VirusTotal public API: 500 requests a day, 4 a minute), and every query tells the provider what
we are looking at. The cache keeps each answer for `ttl` (default one day). It holds third-party
data about indicators from our logs, so it lives in a git-ignored folder.
"""

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_CACHE_PATH = REPO_ROOT / "threat-intelligence" / "cache" / "lookups.json"
DEFAULT_TTL = timedelta(days=1)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class LookupCache:
    def __init__(self, path: Path = DEFAULT_CACHE_PATH, ttl: timedelta = DEFAULT_TTL) -> None:
        self.path = path
        self.ttl = ttl
        try:
            self.entries: dict[str, dict] = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            self.entries = {}
        except (OSError, ValueError):
            self.entries = {}  # an unreadable cache is only a missed saving: start again

    @staticmethod
    def key(provider: str, kind: str, value: str) -> str:
        return f"{provider}|{kind}|{value}"

    def get(self, provider: str, kind: str, value: str, now: datetime | None = None) -> dict | None:
        """The stored answer, or None if there is none or it is older than the TTL."""
        entry = self.entries.get(self.key(provider, kind, value))
        if not isinstance(entry, dict) or "stored_at" not in entry:
            return None
        try:
            stored_at = datetime.fromisoformat(entry["stored_at"])
        except (TypeError, ValueError):
            return None
        if (now or utc_now()) - stored_at > self.ttl:
            return None
        return entry

    def put(self, provider: str, kind: str, value: str, answer: dict, now: datetime | None = None) -> dict:
        entry = {**answer, "stored_at": (now or utc_now()).isoformat()}
        self.entries[self.key(provider, kind, value)] = entry
        self.path.parent.mkdir(parents=True, exist_ok=True)
        partial = self.path.with_name(self.path.name + ".part")
        partial.write_text(json.dumps(self.entries, indent=1, sort_keys=True), encoding="utf-8")
        partial.replace(self.path)  # replace() swaps the file in one step: no half-written cache
        return entry
