"""Optional online reputation lookups: AbuseIPDB (IPs) and VirusTotal (IPs, domains, hashes).

Off by default. They run only when the analyst passes --online AND an API key is set (in the
environment or the git-ignored .env file at the repository root):
    ABUSEIPDB_API_KEY=...
    VIRUSTOTAL_API_KEY=...

What is sent is the indicator only, never log lines, and only if shareable(): public IPs,
public domain names and file hashes. Private, documentation and reserved addresses, internal
names and URLs (they can hold tokens or personal data) never leave the machine. Even so, a
query tells the provider what we are investigating, and VirusTotal adds every queried
indicator to its dataset. VirusTotal's public API must not be used in commercial products or
services.

API facts used here (official documentation, read 2026-12-07):
- AbuseIPDB v2: GET https://api.abuseipdb.com/api/v2/check?ipAddress=..&maxAgeInDays=..,
  headers Key and Accept: application/json. The answer is under "data": abuseConfidenceScore
  (0-100), totalReports, countryCode, usageType, isp, isTor, lastReportedAt. Errors:
  {"errors": [{"detail": ..., "status": ...}]}; HTTP 429 when the daily limit is used up.
- VirusTotal v3: GET https://www.virustotal.com/api/v3/ip_addresses/{ip}, /domains/{domain}
  or /files/{hash}, header x-apikey. The answer is {"data": {"attributes": {...}}} with
  last_analysis_stats (engine counts: malicious, suspicious, harmless, undetected, ...) and
  reputation (community votes; negative means malicious). Errors: {"error": {"code",
  "message"}}; NotFoundError (404) for an indicator VirusTotal has never seen.

How a verdict is chosen is this project's own rule, documented next to each provider.
"""

import ipaddress
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from soc_engine.threatintel.cache import LookupCache, utc_now
from soc_engine.threatintel.indicators import EXAMPLE_DOMAINS, Indicator

REPO_ROOT = Path(__file__).resolve().parents[3]
ENV_PATH = REPO_ROOT / ".env"
USER_AGENT = "soc-engine-threatintel"  # generic: says nothing about who runs it
# Suffixes of names that exist only inside networks or in examples: never sent anywhere.
NEVER_SENT_SUFFIXES = (
    ".local", ".localdomain", ".lan", ".internal", ".intranet", ".corp", ".home", ".home.arpa",
    ".arpa", ".test", ".example", ".invalid", ".localhost",
)
ONLINE_VERDICTS = ("malicious", "suspicious", "clean", "unknown", "error")

# A transport takes (url, headers, timeout) and returns (HTTP status, body). Tests pass a fake.
Transport = Callable[[str, dict[str, str], float], tuple[int, bytes]]


@dataclass(frozen=True)
class OnlineResult:
    provider: str
    indicator: Indicator
    verdict: str  # one of ONLINE_VERDICTS
    summary: str  # one line for the analyst
    checked_at: str  # when the provider answered (ISO 8601, UTC)
    cached: bool = False

    def to_dict(self) -> dict:
        return {
            "provider": self.provider, "indicator": self.indicator.value, "kind": self.indicator.kind,
            "verdict": self.verdict, "summary": self.summary, "checked_at": self.checked_at, "cached": self.cached,
        }


def http_get(url: str, headers: dict[str, str], timeout: float = 20) -> tuple[int, bytes]:
    request = urllib.request.Request(url, headers={**headers, "User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:  # 4xx/5xx still carry a JSON error body
        return error.code, error.read()


def shareable(indicator: Indicator) -> str | None:
    """None if the indicator may be sent to an online provider, else the reason it may not."""
    if indicator.kind == "ip":
        address = ipaddress.ip_address(indicator.value)
        if not address.is_global or address.is_multicast:
            return "not a public address"
        return None
    if indicator.kind == "domain":
        name = indicator.value
        if name.endswith(NEVER_SENT_SUFFIXES) or any(name == d or name.endswith("." + d) for d in EXAMPLE_DOMAINS):
            return "internal or reserved name"
        return None
    if indicator.kind in ("md5", "sha1", "sha256"):
        return None
    return "URLs are never sent (they can contain tokens or personal data)"


# ---------------------------------------------------------------- providers


class Provider:
    """One online service. Subclasses set the class attributes and the two methods."""

    name: str
    kinds: tuple[str, ...]  # indicator kinds it can look up
    min_interval: float  # seconds to wait between two requests (rate limits)

    def __init__(self, api_key: str, transport: Transport = http_get) -> None:
        if not api_key:
            raise ValueError(f"{self.name}: no API key")
        self._api_key = api_key  # never printed, logged or cached
        self.transport = transport

    def request(self, indicator: Indicator) -> tuple[str, dict[str, str]]:
        raise NotImplementedError

    def interpret(self, status: int, body: dict) -> tuple[str, str]:
        """(verdict, summary) from the provider's answer."""
        raise NotImplementedError

    def lookup(self, indicator: Indicator) -> tuple[str, str]:
        url, headers = self.request(indicator)
        status, raw = self.transport(url, headers, 20)
        try:
            body = json.loads(raw.decode("utf-8")) if raw else {}
        except (UnicodeDecodeError, ValueError):
            body = {}
        if not isinstance(body, dict):
            body = {}
        return self.interpret(status, body)


class AbuseIPDB(Provider):
    """Verdict rule: score >= 75 malicious (AbuseIPDB's own advice to avoid false positives),
    25-74 suspicious, below 25 clean."""

    name = "AbuseIPDB"
    kinds = ("ip",)
    min_interval = 1.0
    MAX_AGE_DAYS = 90  # count reports from the last 90 days (the API allows 1-365)

    def request(self, indicator: Indicator) -> tuple[str, dict[str, str]]:
        query = urllib.parse.urlencode({"ipAddress": indicator.value, "maxAgeInDays": self.MAX_AGE_DAYS})
        return (f"https://api.abuseipdb.com/api/v2/check?{query}",
                {"Key": self._api_key, "Accept": "application/json"})

    def interpret(self, status: int, body: dict) -> tuple[str, str]:
        data = body.get("data")
        if status != 200 or not isinstance(data, dict) or "abuseConfidenceScore" not in data:
            errors = body.get("errors") or [{}]
            detail = errors[0].get("detail", "no details") if isinstance(errors[0], dict) else "no details"
            return "error", f"lookup failed: HTTP {status}: {detail}"
        score = int(data["abuseConfidenceScore"])
        verdict = "malicious" if score >= 75 else "suspicious" if score >= 25 else "clean"
        parts = [f"abuse confidence {score}/100 from {data.get('totalReports', 0)} report(s) in {self.MAX_AGE_DAYS} days"]
        if data.get("lastReportedAt"):
            parts.append(f"last reported {data['lastReportedAt']}")
        for label, field in (("country", "countryCode"), ("usage", "usageType"), ("ISP", "isp")):
            if data.get(field):
                parts.append(f"{label} {data[field]}")
        if data.get("isTor"):
            parts.append("Tor exit node")
        return verdict, "; ".join(parts)


class VirusTotal(Provider):
    """Verdict rule: 3+ engines say malicious -> malicious; any malicious or suspicious engine
    -> suspicious; none -> clean; never seen (404) -> unknown."""

    name = "VirusTotal"
    kinds = ("ip", "domain", "md5", "sha1", "sha256")
    min_interval = 15.0  # the public API allows 4 requests a minute
    COLLECTIONS = {"ip": "ip_addresses", "domain": "domains", "md5": "files", "sha1": "files", "sha256": "files"}

    def request(self, indicator: Indicator) -> tuple[str, dict[str, str]]:
        identifier = urllib.parse.quote(indicator.value, safe="")
        return (f"https://www.virustotal.com/api/v3/{self.COLLECTIONS[indicator.kind]}/{identifier}",
                {"x-apikey": self._api_key, "Accept": "application/json"})

    def interpret(self, status: int, body: dict) -> tuple[str, str]:
        error = body.get("error") if isinstance(body.get("error"), dict) else {}
        if status == 404 and error.get("code") == "NotFoundError":
            return "unknown", "VirusTotal has no record of it"
        attributes = (body.get("data") or {}).get("attributes") if isinstance(body.get("data"), dict) else None
        stats = attributes.get("last_analysis_stats") if isinstance(attributes, dict) else None
        if status != 200 or not isinstance(stats, dict):
            return "error", f"lookup failed: HTTP {status}: {error.get('code', 'unexpected answer')}"
        malicious, suspicious = int(stats.get("malicious", 0)), int(stats.get("suspicious", 0))
        engines = sum(int(count) for count in stats.values() if isinstance(count, int))
        verdict = "malicious" if malicious >= 3 else "suspicious" if malicious or suspicious else "clean"
        summary = f"{malicious} of {engines} engines say malicious, {suspicious} suspicious"
        if "reputation" in attributes:
            summary += f"; community reputation {attributes['reputation']}"
        return verdict, summary


PROVIDERS = {"ABUSEIPDB_API_KEY": AbuseIPDB, "VIRUSTOTAL_API_KEY": VirusTotal}


def read_env_file(path: Path = ENV_PATH) -> dict[str, str]:
    """KEY=VALUE lines from a .env file ("#" comments, optional quotes). Missing file: {}."""
    values = {}
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return values
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        values[key.strip()] = value.strip().strip("'\"")
    return values


def configured_providers(environ: dict[str, str] | None = None, env_path: Path = ENV_PATH,
                         transport: Transport = http_get) -> list[Provider]:
    """A provider for every API key found; environment variables win over the .env file."""
    environ = os.environ if environ is None else environ
    keys = {**read_env_file(env_path), **environ}  # later entries win: the environment beats .env
    return [provider(keys[name], transport) for name, provider in PROVIDERS.items() if keys.get(name)]


# ---------------------------------------------------------------- running lookups


class OnlineLookup:
    """Looks indicators up with every provider that supports them: cache first, rate-limited,
    and never more than max_lookups requests in one run (to protect the daily quota)."""

    def __init__(self, providers: list[Provider], cache: LookupCache, max_lookups: int = 20,
                 sleep: Callable[[float], None] = time.sleep, clock: Callable[[], float] = time.monotonic,
                 now: Callable[[], datetime] = utc_now) -> None:
        self.providers = providers
        self.cache = cache
        self.max_lookups = max_lookups
        self.requests = 0
        self.withheld: list[str] = []  # indicators never sent, and why
        self.skipped: list[str] = []  # lookups not made because of the run limit
        self._sleep, self._clock, self._now = sleep, clock, now
        self._last_request: dict[str, float] = {}

    def lookup(self, indicator: Indicator) -> list[OnlineResult]:
        reason = shareable(indicator)
        if reason:
            self.withheld.append(f"{indicator.value}: {reason}")
            return []
        results = []
        for provider in self.providers:
            if indicator.kind not in provider.kinds:
                continue
            cached = self.cache.get(provider.name, indicator.kind, indicator.value, self._now())
            if cached:
                results.append(OnlineResult(provider.name, indicator, cached["verdict"], cached["summary"],
                                            cached["stored_at"], cached=True))
                continue
            if self.requests >= self.max_lookups:
                self.skipped.append(f"{provider.name} {indicator.value}: run limit of {self.max_lookups} lookups reached")
                continue
            self._wait(provider)
            self.requests += 1
            try:
                verdict, summary = provider.lookup(indicator)
            except OSError as error:  # no network, DNS failure, timeout
                verdict, summary = "error", f"lookup failed: {type(error).__name__}"
            checked_at = self._now().isoformat()
            if verdict != "error":  # errors are not cached: the next run tries again
                checked_at = self.cache.put(provider.name, indicator.kind, indicator.value,
                                            {"verdict": verdict, "summary": summary}, self._now())["stored_at"]
            results.append(OnlineResult(provider.name, indicator, verdict, summary, checked_at))
        return results

    def _wait(self, provider: Provider) -> None:
        last = self._last_request.get(provider.name)
        if last is not None:
            remaining = provider.min_interval - (self._clock() - last)
            if remaining > 0:
                self._sleep(remaining)
        self._last_request[provider.name] = self._clock()
