"""Markdown incident reports: the Jinja2 template, the required-fields check and writing files.

Jinja2 fills a template with data. Here it is set up for Markdown, not HTML:
  - finalize=safe: EVERY {{ value }} is escaped (see markdown.py), so nothing from a log can
    become Markdown or HTML, even where a template author forgets to escape;
  - autoescape=False: Jinja2's own escaping is for HTML and would be wrong in Markdown;
  - StrictUndefined: a misspelt field name is an error, not a silently empty cell.
The template is part of the code and trusted. Log text is only ever passed in as data, never
compiled as a template: that would let a log line run template code (template injection).
"""

import re
from pathlib import Path

from jinja2 import Environment as TemplateEnvironment
from jinja2 import FileSystemLoader, StrictUndefined

from soc_engine.reports.content import MAX_EVENTS, MAX_EVIDENCE_REFS
from soc_engine.reports.markdown import safe

TEMPLATE_DIR = Path(__file__).parent / "templates"
TEMPLATE_NAME = "incident-report.md.j2"
# Reports made from real logs hold log data: this folder is git-ignored.
DEFAULT_OUTPUT_DIR = Path(__file__).resolve().parents[3] / "investigation-reports" / "generated"
INCIDENT_ID = re.compile(r"INC-\d{8}-[0-9a-f]{8}")

# The fields spec Module 6 requires: rows of the report's first table, then sections.
TABLE_FIELDS = ("Incident ID", "Incident title", "Detection time", "Affected endpoint", "Affected user",
                "Incident severity", "Confidence level")
SECTION_FIELDS = ("Relevant security events", "Investigation findings", "MITRE ATT&CK mapping",
                  "Recommended response", "Analyst conclusion")
REQUIRED_FIELDS = TABLE_FIELDS + SECTION_FIELDS  # all twelve, in the spec's order

TEMPLATES = TemplateEnvironment(
    loader=FileSystemLoader(TEMPLATE_DIR),
    undefined=StrictUndefined,
    autoescape=False,
    finalize=safe,
    trim_blocks=True,  # a {% tag %} line leaves no empty line behind
    lstrip_blocks=True,
    keep_trailing_newline=True,
)


def render_markdown(report: dict) -> str:
    """The report as Markdown. Raises ValueError if a required field ended up empty."""
    text = TEMPLATES.get_template(TEMPLATE_NAME).render(r=report, v=_view(report))
    missing = missing_fields(text)
    if missing:
        raise ValueError(f"report {report['incident_id']} lacks {', '.join(missing)}")
    return text


def missing_fields(markdown: str) -> list[str]:
    """The required fields (spec Module 6) that are absent or empty in a Markdown report."""
    missing = []
    for label in TABLE_FIELDS:
        row = re.search(rf"^\| {re.escape(label)} \| (.*) \|$", markdown, re.MULTILINE)
        if row is None or not row.group(1).strip(" -\\"):
            missing.append(label)
    for label in SECTION_FIELDS:
        # (?=...) looks ahead without consuming: the section ends where the next "## " starts.
        section = re.search(rf"^## {re.escape(label)}\n(.*?)(?=^## |\Z)", markdown, re.MULTILINE | re.DOTALL)
        if section is None or not section.group(1).strip():
            missing.append(label)
    return missing


def write_report(report: dict, folder: str | Path = DEFAULT_OUTPUT_DIR) -> Path:
    """Write the Markdown report as <incident ID>.md in folder."""
    incident_id = report["incident_id"]
    if not INCIDENT_ID.fullmatch(incident_id):  # it becomes a file name: allow only the known shape
        raise ValueError(f"unexpected incident ID {incident_id!r}: not used as a file name")
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"{incident_id}.md"
    path.write_text(render_markdown(report), encoding="utf-8", newline="\n")
    return path


def _view(report: dict) -> dict:
    """Display text the template needs, worked out here so the template stays simple."""
    events = report["events"]
    context = sum(1 for event in events if event["context"])
    events_intro = (f"{len(events)} event(s): {len(events) - context} cited by alerts, {context} context "
                    "event(s) in the same logon session or process.")
    if len(events) > MAX_EVENTS:
        events_intro += f" The first {MAX_EVENTS} are shown; the JSON report has all of them."
    refs = report["evidence_refs"]
    evidence_intro = f"{len(refs)} raw event(s) cited by the alerts (file and record or line number)."
    if len(refs) > MAX_EVIDENCE_REFS:
        evidence_intro += f" The first {MAX_EVIDENCE_REFS} are listed."
    flagged = sum(1 for row in report["threat_intel"] if row["verdict"] != "context only")
    return {
        "sources": ", ".join(report["sources"]) or "events passed in by the caller",
        "endpoints": "; ".join(_endpoint(item) for item in report["endpoints"]) or "unknown",
        "users": "; ".join(item["account"] + (" (privileged)" if item["privileged"] else "")
                           for item in report["users"]) or "none named in the evidence",
        "events_intro": events_intro,
        "events": [
            {**event, "cited_by": ", ".join(event["rule_ids"]) or "context"}
            for event in events[:MAX_EVENTS]
        ],
        "alerts": [
            {
                "title": f"{alert['ref']} {alert['rule_id']} {alert['rule_name']}",
                "context": (f"{alert['tactic']}; base severity {alert['base_severity']}; {alert['first_seen']} "
                            f"to {alert['last_seen']}; {alert['evidence_count']} evidence event(s)"),
                "summary": alert["summary"],
                "reasons": alert["reasons"],
                "entities": [f"{name}: {value}" for name, value in alert["entities"].items()],
            }
            for alert in report["alerts"]
        ],
        "intel_intro": (f"{report['indicators_checked']} indicator(s) from the evidence checked against the "
                        f"threat-intelligence feeds; {flagged} flagged."),
        "factors": [
            {"score": score.capitalize(), "name": factor["name"], "points": f"{factor['points']:+d}",
             "reason": factor["reason"]}
            for score in ("severity", "confidence")
            for factor in report[score]["factors"]
        ],
        "evidence_intro": evidence_intro,
        "evidence_refs": refs[:MAX_EVIDENCE_REFS],
    }


def _endpoint(item: dict) -> str:
    role = f", {item['role']}" if item["role"] else ""
    return f"{item['host']} (criticality {item['criticality']}{role})"
