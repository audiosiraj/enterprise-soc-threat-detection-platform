"""The response audit log: append-only JSON lines, chained by SHA-256 hashes.

Each entry records who, what, when, why and the result, plus the hash of the entry before it
("prev") and its own hash. Change, delete or reorder an entry and verify_audit_log() finds it,
because the hashes no longer match. A hash chain cannot show that the NEWEST entries were cut
off: for that, keep the last hash somewhere else (the CLI prints it; put it in the ticket).
"""

import hashlib
import json
from datetime import datetime
from pathlib import Path

from soc_engine.rules.base import iso_utc

DEFAULT_AUDIT_LOG = Path(__file__).resolve().parents[3] / "incident-response" / "audit" / "audit-log.jsonl"
GENESIS = "0" * 64  # the "previous hash" of the first entry


def entry_hash(entry: dict) -> str:
    """SHA-256 of the entry without its own hash, as canonical JSON (sorted keys, no spaces)."""
    body = {key: value for key, value in entry.items() if key != "hash"}
    text = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def read_chain(path: Path) -> tuple[list[str], str, int]:
    """(problems, last hash, number of entries) of an audit log; no file is an empty log."""
    if not path.exists():
        return [], GENESIS, 0
    problems, previous, count, last_number = [], GENESIS, 0, 0
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            entry = None
        if not isinstance(entry, dict):
            problems.append(f"line {number} is not a JSON entry")
            continue
        if entry.get("seq") != last_number + 1:
            problems.append(f"line {number}: entry number {entry.get('seq')}, expected {last_number + 1} "
                            "(an entry is missing or out of order)")
        if entry.get("prev") != previous:
            problems.append(f"line {number}: does not follow the entry before it (removed, added or reordered)")
        if entry.get("hash") != entry_hash(entry):
            problems.append(f"line {number}: changed after it was written")
        previous, count = str(entry.get("hash")), count + 1
        # Compare the next entry with this one, so one removed entry is reported once, not on every later line.
        last_number = entry["seq"] if isinstance(entry.get("seq"), int) else last_number + 1
    return problems, previous, count


def verify_audit_log(path: Path = DEFAULT_AUDIT_LOG) -> list[str]:
    """Every problem in the log's hash chain; an empty list means it is intact."""
    return read_chain(path)[0]


class AuditLog:
    """Writes entries to the end of the log. It never rewrites or deletes one."""

    def __init__(self, path: Path = DEFAULT_AUDIT_LOG):
        self.path = path
        problems, self.last_hash, self.count = read_chain(path)
        if problems:
            raise ValueError(f"the audit log {path.name} is damaged ({problems[0]}): not writing to it")

    def append(self, event: str, actor: str, at: datetime, **details) -> dict:
        """Add one entry. **details: any further keyword arguments, collected into a dict."""
        entry = {"seq": self.count + 1, "time": iso_utc(at), "mode": "dry-run", "event": event,
                 "actor": actor, **details, "prev": self.last_hash}
        entry["hash"] = entry_hash(entry)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8", newline="\n") as handle:  # "a": append, never overwrite
            handle.write(json.dumps(entry, sort_keys=True, ensure_ascii=True) + "\n")
        self.last_hash, self.count = entry["hash"], self.count + 1
        return entry
