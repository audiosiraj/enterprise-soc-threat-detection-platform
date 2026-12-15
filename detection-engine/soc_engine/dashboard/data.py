"""The data behind the read-only SOC dashboard (Phase 12).

Every function here is plain Python: it takes the engine's results and returns table rows
(one dict per row, with str or int values). The Streamlit page (app.py) only displays them,
so all the logic is tested without a browser. Nothing here writes to disk or to a network.
"""

import json
import os
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from soc_engine.datasets import MANIFEST
from soc_engine.falsepositives import build_baseline, load_allowlist
from soc_engine.parser import parse_file
from soc_engine.parser.schema import NormalisedEvent
from soc_engine.reports import build_report, investigate
from soc_engine.rules.authentication import failure_reason
from soc_engine.rules.base import iso_utc
from soc_engine.rules.helpers import is_event, join_account
from soc_engine.severity import DEFAULT_ENVIRONMENT_PATH, Environment, load_environment
from soc_engine.threatintel import load_feeds

FIXTURES_DIR = Path(__file__).resolve().parents[2] / "tests" / "fixtures"  # the synthetic samples
FILES_VARIABLE = "SOC_DASHBOARD_FILES"  # log files given to python -m soc_engine.dashboard
DEMO_VARIABLE = "SOC_DASHBOARD_DEMO"  # set to 1 by streamlit_demo.py, the hosted demo's entry file
ALERT_SEVERITIES = ("critical", "high", "medium", "low")  # most severe first, as the chart shows them
PRIORITIES = ("P1", "P2", "P3", "P4")
TOP_ACCOUNTS = 10  # the failed-logon chart shows this many accounts; the rest become one "Other" bar
PROCESS_RULES = ("PY-PS-", "PY-PERS-")
NETWORK_RULES = ("PY-NET-",)
AUTHENTICATION_RULES = ("PY-AUTH-", "PY-ACCT-")


@dataclass(frozen=True)
class Dataset:
    """Logs from ONE environment that the dashboard can show."""

    label: str
    files: tuple[Path, ...]
    baseline: tuple[Path, ...] = ()  # known-good logs for the false-positive baseline (Phase 8)


@dataclass(frozen=True)
class Results:
    """The engine's results for one dataset, as plain data (Streamlit caches it between clicks)."""

    event_count: int
    events_by_source: tuple[dict, ...]
    failed_logons: tuple[dict, ...]
    reports: tuple[dict, ...]


SAMPLES = (
    Dataset("Scenario 6: multi-stage attack (synthetic)", (FIXTURES_DIR / "scenario6_multi_stage.jsonl",)),
    Dataset("False-positive review day, with its baseline week (synthetic)",
            (FIXTURES_DIR / "fp_review_day.jsonl",), (FIXTURES_DIR / "fp_baseline_week.jsonl",)),
    Dataset("Prompt-injection test log (synthetic)", (FIXTURES_DIR / "assistant_injection.jsonl",)),
)


def command_line_files() -> tuple[Path, ...]:
    """Files given to python -m soc_engine.dashboard; the launcher passes them in an environment variable."""
    value = os.environ.get(FILES_VARIABLE, "")
    return tuple(Path(part) for part in value.split(os.pathsep) if part)


def demo_mode() -> bool:
    """True in the hosted demo, which may show public datasets only."""
    return os.environ.get(DEMO_VARIABLE, "") == "1"


def available_datasets(extra_files: Sequence[Path] | None = None) -> list[Dataset]:
    """The synthetic samples, every downloaded public dataset file, and files from the command line.

    In demo mode only the public dataset files: no samples, and no files from anywhere else.
    """
    demo = demo_mode()
    datasets = [] if demo else list(SAMPLES)
    for item in MANIFEST:
        if item.local_path.is_file():  # only what python -m soc_engine.datasets has downloaded
            datasets.append(Dataset(f"Public dataset: {item.local_path.name}", (item.local_path,)))
    if demo:
        return datasets
    files = tuple(extra_files) if extra_files is not None else command_line_files()
    if files:
        datasets.append(Dataset("Your files: " + ", ".join(path.name for path in files), files))
    return datasets


def analyse(dataset: Dataset, generated_at: datetime | None = None) -> Results:
    """Run every engine phase over the dataset's logs."""
    environment = load_environment(DEFAULT_ENVIRONMENT_PATH) if DEFAULT_ENVIRONMENT_PATH.is_file() else Environment()
    events = [event for path in dataset.files for event in parse_file(path)]
    baseline = None
    if dataset.baseline:
        known_good = [event for path in dataset.baseline for event in parse_file(path)]
        baseline = build_baseline(known_good, [path.name for path in dataset.baseline])
    sources = [path.name for path in dataset.files]  # names only: a full path can contain a user name
    reports = []
    for investigation in investigate(events, environment, load_allowlist(), baseline, load_feeds()):
        report = build_report(investigation, environment, sources, generated_at=generated_at)
        reports.append(json.loads(json.dumps(report)))  # a JSON round trip leaves plain dicts, lists and strings
    return Results(len(events), tuple(events_by_source(events)), tuple(failed_logons(events)), tuple(reports))


# ---------------------------------------------------------------- overview


def overview(results: Results) -> dict[str, int]:
    """The headline numbers."""
    return {
        "events": results.event_count,
        "alerts": sum(len(report["alerts"]) for report in results.reports),
        "incidents": len(results.reports),
        "urgent": sum(report["priority"] in ("P1", "P2") for report in results.reports),
    }


def events_by_source(events: Iterable[NormalisedEvent]) -> list[dict]:
    """Events per log source (security, sysmon, powershell ...), largest first."""
    counts = Counter(event.source for event in events)
    ranked = sorted(counts.items(), key=lambda item: (-item[1], item[0]))  # lambda: a one-line function
    return [{"log source": source, "events": count} for source, count in ranked]


def alerts_by_severity(reports: Iterable[dict]) -> list[dict]:
    """Alerts per base severity, every level listed (zero included) so the chart never changes shape."""
    counts = Counter(alert["base_severity"] for report in reports for alert in report["alerts"])
    return [{"severity": severity, "alerts": counts[severity]} for severity in ALERT_SEVERITIES]


def incidents_by_priority(reports: Iterable[dict]) -> list[dict]:
    counts = Counter(report["priority"] for report in reports)
    return [{"priority": priority, "incidents": counts[priority]} for priority in PRIORITIES]


# ---------------------------------------------------------------- authentication


def failed_logons(events: Iterable[NormalisedEvent]) -> list[dict]:
    """Failed logons (Security 4625) grouped by account, source and failure reason, most first."""
    groups: dict[tuple[str, str, str, str], list[NormalisedEvent]] = {}
    for event in events:
        if not is_event(event, "security", 4625):
            continue
        source_ip = event.src_ip if event.src_ip not in (None, "", "-") else "-"
        key = (join_account(event.target_domain, event.target_user) or "-", source_ip,
               event.src_host or "-", failure_reason(event))
        groups.setdefault(key, []).append(event)

    rows = []
    for (account, source_ip, workstation, reason), group in groups.items():
        times = sorted(event.timestamp_utc for event in group)
        logon_types = sorted({str(event.logon_type) for event in group if event.logon_type is not None})
        rows.append({
            "account": account,
            "source address": source_ip,
            "source workstation": workstation,
            "reason (SubStatus)": reason,
            "failures": len(group),
            "logon types": ", ".join(logon_types) or "-",
            "logged on": ", ".join(sorted({event.host or "-" for event in group})),
            "first seen": iso_utc(times[0]),
            "last seen": iso_utc(times[-1]),
        })
    rows.sort(key=lambda row: (-row["failures"], row["account"], row["source address"], row["reason (SubStatus)"]))
    return rows


def failures_by_account(rows: Iterable[dict], top: int = TOP_ACCOUNTS) -> list[dict]:
    """Failures per account, largest first; past `top` accounts, the rest are folded into one row."""
    counts = Counter()
    for row in rows:
        counts[row["account"]] += row["failures"]
    ranked = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    chart = [{"account": account, "failures": failures} for account, failures in ranked[:top]]
    rest = ranked[top:]
    if rest:
        chart.append({"account": f"Other accounts ({len(rest)})", "failures": sum(count for _name, count in rest)})
    return chart


# ---------------------------------------------------------------- alerts


def alert_rows(reports: Iterable[dict], rules: tuple[str, ...] = ()) -> list[dict]:
    """One row per alert, oldest first; `rules` keeps only rule IDs that start with one of them."""
    rows = []
    for report in reports:
        for alert in report["alerts"]:
            if rules and not alert["rule_id"].startswith(rules):
                continue
            entities = dict(alert["entities"])
            host, user, process = entities.pop("host", ""), entities.pop("user", ""), entities.pop("process", "")
            rows.append({
                "first seen": alert["first_seen"],
                "incident": report["incident_id"],
                "alert": alert["ref"],
                "rule": alert["rule_id"],
                "name": alert["rule_name"],
                "severity": alert["base_severity"],
                "tactic": alert["tactic"],
                "host": host,
                "user": user,
                "process": process,
                "summary": alert["summary"],
                "details": "; ".join(f"{key}: {value}" for key, value in entities.items()),
                "reasons": "; ".join(alert["reasons"]),
            })
    rows.sort(key=lambda row: (row["first seen"], row["incident"], row["alert"]))
    return rows


# ---------------------------------------------------------------- incidents


def score_text(score: dict) -> str:
    return f"{score['band']} ({score['points']})"


def incident_rows(reports: Iterable[dict]) -> list[dict]:
    """One row per incident, most urgent first."""
    rows = []
    for report in reports:
        rows.append({
            "incident": report["incident_id"],
            "priority": report["priority"],
            "severity": score_text(report["severity"]),
            "confidence": score_text(report["confidence"]),
            "false-positive review": report["false_positive_review"]["outcome"],
            "status": report["status"],
            "title": report["title"],
            "hosts": ", ".join(endpoint["host"] for endpoint in report["endpoints"]),
            "accounts": ", ".join(user["account"] for user in report["users"]),
            "alerts": len(report["alerts"]),
            "first seen": report["first_seen"],
            "last seen": report["last_seen"],
        })
    rows.sort(key=lambda row: (row["priority"], row["first seen"], row["incident"]))
    return rows


def find_report(reports: Iterable[dict], incident_id: str) -> dict:
    for report in reports:
        if report["incident_id"] == incident_id:
            return report
    raise KeyError(f"no incident {incident_id}")


def incident_text(report: dict) -> str:
    """The incident's headline facts and the engine's summary, as plain text."""
    review = report["false_positive_review"]["outcome"]
    lines = [
        report["title"],
        f"Priority {report['priority']}: {report['priority_meaning']}",
        f"Severity {score_text(report['severity'])}, confidence {score_text(report['confidence'])}. "
        f"False-positive review: {review}. Status: {report['status']}.",
        f"First seen {report['first_seen']}, last seen {report['last_seen']}, detected {report['detection_time']}.",
        "",
        # * unpacks a list into this one. The sequences get their own section below, with their meaning.
        *(line for line in report["summary"] if not line.startswith("Attack sequence: ")),
    ]
    if report["sequences"]:
        lines += ["", "Attack sequences:", *(f"- {sequence}" for sequence in report["sequences"])]
    if report["data_gaps"]:
        lines += ["", "Data gaps (what the evidence cannot tell):", *(f"- {gap}" for gap in report["data_gaps"])]
    lines += ["", f"Engine suggestion (for the analyst to confirm or reject): {report['conclusion']['engine_suggestion']}"]
    return "\n".join(lines)


def timeline_rows(report: dict) -> list[dict]:
    return [{
        "time": entry["time"],
        "host": entry["host"] or "",
        "event": entry["event"],
        "description": entry["description"],
        "rules": ", ".join(entry["rule_ids"]),
        "tactics": ", ".join(entry["tactics"]),
        "role": "context" if entry["context"] else "evidence",
        "source": entry["raw_ref"],
    } for entry in report["events"]]


def score_rows(report: dict) -> list[dict]:
    """The factors behind the severity and confidence scores (Phase 5)."""
    rows = []
    for score in ("severity", "confidence"):
        for factor in report[score]["factors"]:
            rows.append({"score": score, "factor": factor["name"], "points": factor["points"], "reason": factor["reason"]})
    return rows


def review_rows(report: dict) -> list[dict]:
    """The false-positive review of each alert (Phase 8)."""
    return [{
        "alert": item["ref"],
        "rule": item["rule_id"],
        "decision": item["action"],
        "reasons": "; ".join(item["reasons"]),
        "notes": "; ".join(item["notes"]),
    } for item in report["false_positive_review"]["alerts"]]


def intel_rows(report: dict) -> list[dict]:
    """Threat-intelligence matches (Phase 7); indicators are already defanged by the report."""
    return [{
        "indicator": item["indicator"],
        "kind": item["kind"],
        "verdict": item["verdict"],
        "matches": "; ".join(item["matches"]),
        "seen in": item["seen_in"],
        "note": item["note"] or "",
    } for item in report["threat_intel"]]


def technique_rows(reports: Iterable[dict]) -> list[dict]:
    """ATT&CK techniques mapped by the engine (Phase 6), with the evidence behind each mapping."""
    found: dict[tuple[str, str], dict] = {}
    for report in reports:
        for finding in report["attack"]:
            key = (finding["technique_id"], finding["tactic"])
            if key not in found:
                found[key] = {"name": finding["technique"], "incidents": [], "alerts": 0, "rules": set(),
                              "evidence": set(), "why": finding["rationales"][0] if finding["rationales"] else ""}
            entry = found[key]
            entry["incidents"].append(report["incident_id"])
            entry["alerts"] += len(finding["alerts"])
            entry["rules"].update(finding["rule_ids"])
            entry["evidence"].update(finding["evidence"])
    rows = []
    for (technique_id, tactic), entry in sorted(found.items()):
        rows.append({
            "technique": technique_id,
            "name": entry["name"],
            "tactic": tactic,
            "incidents": ", ".join(entry["incidents"]),
            "alerts": entry["alerts"],
            "rules": ", ".join(sorted(entry["rules"])),
            "evidence events": len(entry["evidence"]),
            "why (first rationale)": entry["why"],
        })
    return rows
