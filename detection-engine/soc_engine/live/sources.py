"""Where the live feed reads Wazuh alerts from.

- IndexerSource: the Wazuh indexer's search API (OpenSearch), polled with a read-only account.
  TLS is checked against the lab's own root CA, so no other server can pose as the indexer.
- FileSource: a file of Wazuh alerts, one JSON object per line (a copy of alerts.json, or an
  export), read like `tail -f`: each fetch returns only the lines added since the last one.

Both offer label (what to show the analyst) and fetch() -> list[dict]: the alerts not returned
before, oldest first. A failed fetch raises SourceError, whose message never holds a password.
"""

import base64
import json
import ssl
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

from soc_engine.live.wazuh import alert_time

DEFAULT_INDEX = "wazuh-alerts-*"  # Wazuh writes one alerts index per day: wazuh-alerts-4.x-2026.12.16


class SourceError(Exception):
    """A fetch failed: network, TLS, credentials, a missing file or an unreadable answer."""


# ---------------------------------------------------------------- a file of alerts


class FileSource:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.offset = 0  # bytes already read
        self.partial = b""  # the start of a line whose end has not been written yet
        self.bad_lines = 0  # lines that are not a JSON object: skipped and counted

    @property
    def label(self) -> str:
        return f"Wazuh alerts file {self.path.name}"  # the name only: a full path can hold a user name

    def fetch(self) -> list[dict]:
        try:
            if self.path.stat().st_size < self.offset:  # rotated or truncated: read it from the start
                self.offset, self.partial = 0, b""
            with self.path.open("rb") as handle:
                handle.seek(self.offset)
                chunk = handle.read()
        except OSError as error:
            raise SourceError(f"cannot read {self.path.name}: {error.strerror or error}") from None
        self.offset += len(chunk)
        lines = (self.partial + chunk).split(b"\n")
        self.partial = lines.pop()  # the last piece has no newline yet: keep it for the next fetch
        alerts = []
        for line in lines:
            if not line.strip():
                continue
            try:
                alert = json.loads(line)
            except ValueError:  # e.g. a line cut short when Wazuh was stopped
                self.bad_lines += 1
                continue
            if isinstance(alert, dict):
                alerts.append(alert)
            else:
                self.bad_lines += 1
        return alerts


# ---------------------------------------------------------------- the Wazuh indexer


@dataclass(frozen=True)
class Credentials:
    user: str
    password: str = field(repr=False)  # repr=False: printing the object never shows the password


def load_credentials(path: str | Path) -> Credentials:
    """Read a 'user=...' line and a 'password=...' line from a file kept outside the repository."""
    path = Path(path)
    values = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            values[key.strip().lower()] = value.strip()
    if not values.get("user") or not values.get("password"):
        raise ValueError(f"{path.name}: needs a user=... line and a password=... line")
    return Credentials(values["user"], values["password"])


def iso_millis(moment: datetime) -> str:
    """'2026-12-16T02:00:00.000Z': a time the indexer's date fields accept."""
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z"


# An opener takes a request and a timeout and returns a response with read(). Tests pass a fake
# one, so no test ever opens a network connection ("dependency injection").
Opener = Callable[[urllib.request.Request, float], object]


class IndexerSource:
    PAGE = 500  # alerts per search request
    MAX_PAGES = 20  # per fetch: at most 10,000 alerts, so one poll never runs for long
    # Each fetch reads again from this far before the newest alert seen: Filebeat can index an
    # alert a little late, with a time older than alerts already read. Alert IDs stop duplicates.
    OVERLAP = timedelta(minutes=2)

    def __init__(self, url: str, credentials: Credentials, ca_file: str | Path | None, index: str = DEFAULT_INDEX,
                 since: datetime | None = None, timeout: float = 15.0, opener: Opener | None = None,
                 context: ssl.SSLContext | None = None):
        self.url = url.rstrip("/")
        self.index = index
        self.credentials = credentials
        self.timeout = timeout
        if context is None:
            if ca_file is None:
                raise ValueError("the indexer needs the lab's root CA certificate (--ca)")
            # A default context checks the certificate chain AND that the certificate names this
            # host. cafile: trust only the lab's root CA, not the certificates Windows trusts.
            context = ssl.create_default_context(cafile=str(ca_file))
            # Python 3.13 also applies RFC 5280's strict checks by default. The root CA that Wazuh's
            # installer generates has no keyUsage extension, which only the strict mode rejects, so
            # exactly that flag is cleared: the chain, the dates and the host name are still checked.
            # (&= ~FLAG switches one bit off and leaves the others as they are.)
            context.verify_flags &= ~ssl.VERIFY_X509_STRICT
        self.context = context
        self.since = since or datetime.now(timezone.utc) - timedelta(hours=24)
        self.newest: datetime | None = None
        self.seen: dict[str, datetime] = {}  # alert ID -> its time, for the overlap
        self._open = opener or self._urlopen

    def __repr__(self) -> str:  # never the password
        return f"IndexerSource({self.url!r}, index={self.index!r}, user={self.credentials.user!r})"

    @property
    def label(self) -> str:
        return f"Wazuh indexer {self.url} ({self.index})"

    def query(self, start: datetime, after: list | None = None) -> dict:
        """One page of alerts from `start` on, oldest first; `after` continues from the last page."""
        body = {
            "size": self.PAGE,
            "sort": [{"timestamp": "asc"}, {"id": "asc"}],  # id breaks ties: alerts of one second
            "query": {"range": {"timestamp": {"gte": iso_millis(start)}}},
        }
        if after:
            body["search_after"] = after  # the sort values of the previous page's last alert
        return body

    def fetch(self) -> list[dict]:
        start = self.since if self.newest is None else self.newest - self.OVERLAP
        alerts: list[dict] = []
        after = None
        for _page in range(self.MAX_PAGES):
            hits = self._search(self.query(start, after)).get("hits", {}).get("hits", [])
            for hit in hits:
                alert = hit.get("_source")
                if not isinstance(alert, dict):
                    continue
                alert_id = str(alert.get("id") or hit.get("_id"))
                if alert_id in self.seen:
                    continue  # read by an earlier fetch, inside the overlap
                moment = alert_time(alert) or start
                self.seen[alert_id] = moment
                self.newest = moment if self.newest is None else max(self.newest, moment)
                alerts.append(alert)
            if len(hits) < self.PAGE:
                break
            after = hits[-1].get("sort")
        if self.newest is not None:  # forget IDs the next overlap can no longer reach
            cutoff = self.newest - 2 * self.OVERLAP
            self.seen = {alert_id: moment for alert_id, moment in self.seen.items() if moment >= cutoff}
        return alerts

    def _search(self, body: dict) -> dict:
        token = base64.b64encode(f"{self.credentials.user}:{self.credentials.password}".encode()).decode()
        request = urllib.request.Request(
            f"{self.url}/{self.index}/_search",
            data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json", "Authorization": f"Basic {token}"},
            method="POST",
        )
        try:
            with self._open(request, self.timeout) as response:
                return json.loads(response.read())
        except urllib.error.HTTPError as error:  # the indexer answered, with an error status
            hint = ": check the credentials file" if error.code in (401, 403) else ""
            raise SourceError(f"the indexer answered HTTP {error.code} {error.reason}{hint}") from None
        except (urllib.error.URLError, OSError) as error:  # no answer: network, TLS or timeout
            reason = getattr(error, "reason", None) or error
            raise SourceError(f"cannot reach the indexer at {self.url}: {reason}") from None
        except ValueError:
            raise SourceError("the indexer's answer is not JSON") from None

    def _urlopen(self, request: urllib.request.Request, timeout: float):
        return urllib.request.urlopen(request, timeout=timeout, context=self.context)
