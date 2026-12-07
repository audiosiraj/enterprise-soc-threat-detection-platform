"""Run the assistant on one incident report, and keep its output apart from the evidence.

The workflow: detection -> correlation -> enrichment -> report (all deterministic) -> assistant
-> analyst review. The assistant reads a copy of the report and writes a separate file labelled
"AI-generated - unverified". It cannot change the report, the engine's result or any system:
it has no tools, and its answer is only text that the checks in answer.py read first.
"""

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from soc_engine.assistant.answer import CITING, CheckedAnswer, check_answer
from soc_engine.assistant.backends import Backend, BackendError, check_allowed
from soc_engine.assistant.prompt import build_prompt
from soc_engine.reports.markdown import safe
from soc_engine.reports.render import INCIDENT_ID
from soc_engine.rules.base import iso_utc

AI_LABEL = "AI-generated - unverified"
RESULT_FORMAT = "soc-engine-ai-output/1"
DEFAULT_OUTPUT_DIR = Path(__file__).resolve().parents[3] / "ai-investigation" / "output"  # git-ignored


@dataclass(frozen=True)
class AssistantResult:
    """One run of the assistant on one incident."""

    incident_id: str
    generated_at: str
    backend: str
    engine: dict  # the engine's deterministic result, copied from the report
    status: str  # "passed", "flagged", "rejected" or "failed" (see answer.py)
    answer: dict  # the checked answer, with real names put back
    unsupported: list[dict]
    problems: list[str]
    cited_events: dict[str, str]  # E-number -> raw_ref, for every event the answer cites
    prompt_facts: dict  # what the model was sent, in numbers
    label: str = AI_LABEL
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"format": RESULT_FORMAT, "label": self.label, "incident_id": self.incident_id,
                "generated_at": self.generated_at, "backend": self.backend, "engine": self.engine,
                "status": self.status, "problems": self.problems, "answer": self.answer,
                "unsupported": self.unsupported, "cited_events": self.cited_events,
                "prompt": self.prompt_facts, "notes": self.notes}


def engine_result(report: dict) -> dict:
    """The deterministic result, which the assistant's output is always shown next to."""
    severity, confidence = report["severity"], report["confidence"]
    return {
        "priority": report["priority"],
        "severity": f"{severity['band']} ({severity['points']} points)",
        "confidence": f"{confidence['band']} ({confidence['points']} points)",
        "false_positive_review": report["false_positive_review"]["outcome"],
        "status": report["status"],
        "engine_suggestion": report["conclusion"]["engine_suggestion"],
    }


def ask_assistant(
    report: dict,
    backend: Backend,
    allow_external: bool = False,
    generated_at: datetime | None = None,
) -> AssistantResult:
    """Ask the backend about one incident report (from soc_engine.reports.build_report)."""
    check_allowed(backend, allow_external, report["sources"])  # before anything is built or sent
    prompt = build_prompt(report)
    try:
        raw = backend.complete(prompt.system, prompt.user)
    except BackendError as error:  # our own description of the problem: show it
        checked = CheckedAnswer("failed", problems=[f"the backend failed: {error}"])
    except Exception as error:  # a broken backend must never stop the deterministic pipeline
        checked = CheckedAnswer("failed", problems=[f"the backend failed ({type(error).__name__}); no answer"])
    else:  # else: runs only when the try block raised nothing
        checked = check_answer(raw, prompt)

    restore = prompt.redactor.restore_all  # pseudonyms back to real names, for the analyst only
    cited = [event_id for item in _cited_items(checked) for event_id in item.get("events", [])]
    notes = [f"{item} holds text that addresses an AI assistant: a possible prompt-injection attempt, "
             "passed to the model as data only" for item in prompt.injection]
    return AssistantResult(
        incident_id=report["incident_id"],
        generated_at=iso_utc(generated_at or datetime.now(timezone.utc)),
        backend=backend.description,
        engine=engine_result(report),
        status=checked.status,
        answer=restore(checked.answer),
        unsupported=restore(checked.unsupported),
        problems=restore(checked.problems),
        cited_events={event_id: prompt.event_refs[event_id] for event_id in dict.fromkeys(cited)
                      if event_id in prompt.event_refs},
        prompt_facts={
            "backend_local": backend.local,
            "events_shown": len(prompt.shown),
            "events_total": len(prompt.event_refs),
            "values_shortened": prompt.shortened,
            "pseudonyms": dict(prompt.redactor.counts),  # how many of each kind; the mapping stays local
        },
        notes=notes,
    )


def _cited_items(checked: CheckedAnswer) -> list[dict]:
    items = [item for key in CITING for item in checked.answer.get(key, [])]
    return items + [entry["item"] for entry in checked.unsupported]


# ---------------------------------------------------------------- output


def result_markdown(result: AssistantResult) -> str:
    """The result for an analyst. Every value the model wrote goes through safe()."""
    answer, engine = result.answer, result.engine
    lines = [
        f"# {AI_LABEL}: {safe(result.incident_id)}",
        "",
        f"> Written by the AI assistant (backend: {safe(result.backend)}) at {safe(result.generated_at)}.",
        "> Nothing here is evidence until an analyst has checked it against the cited events. The",
        "> engine's result below is deterministic; this output cannot change it.",
        "",
        "| Engine result (deterministic) | Value |",
        "|---|---|",
        f"| Priority | {safe(engine['priority'])} |",
        f"| Severity | {safe(engine['severity'])} |",
        f"| Confidence | {safe(engine['confidence'])} |",
        f"| False-positive review | {safe(engine['false_positive_review'])} |",
        f"| Status | {safe(engine['status'])} |",
        "",
        f"**Answer check:** {safe(result.status)}: {len(result.problems)} problem(s), "
        f"{len(result.unsupported)} unsupported item(s).",
    ]
    lines += _section("Notes", [safe(note) for note in result.notes])
    lines += _section("Problems found by the checks", [safe(problem) for problem in result.problems])
    if not answer:
        return "\n".join(lines) + "\n"
    lines += _section("Summary", [safe(answer["summary"])] if answer["summary"] else [], bullets=False)
    lines += _section("Evidence (the cited events exist; read them to confirm each claim)",
                      [f"{safe(item['claim'])} ({_cites(item['events'], result)})" for item in answer["evidence"]])
    lines += _section("Alerts explained",
                      [f"{safe(item['alert'])}: {safe(item['explanation'])}" for item in answer["alerts"]])
    lines += _section("Timeline",
                      [f"{safe(item['description'])} ({_cites(item['events'], result)})" for item in answer["timeline"]])
    lines += _section("Hypotheses (not facts)",
                      [f"{safe(item['hypothesis'])} Fits: {_cites(item['events'], result)}. "
                       f"To confirm or rule out: {safe(item['to_confirm'])}" for item in answer["hypotheses"]])
    lines += _section("ATT&CK techniques", [f"{safe(item['technique_id'])}: {safe(item['explanation'])}"
                                            for item in answer["attack"]])
    lines += _section("Next steps", [safe(step) for step in answer["next_steps"]])
    lines += _section("Containment suggestions (each needs analyst approval; nothing runs automatically)",
                      [f"{safe(item['action'])} Reason: {safe(item['reason'])}" for item in answer["containment"]])
    lines += _section("Report draft", [safe(answer["report_draft"])] if answer["report_draft"] else [], bullets=False)
    lines += _section("Unsupported items (not shown above)",
                      [f"{safe(entry['part'])}: {safe(json.dumps(entry['item']))} ({safe('; '.join(entry['reasons']))})"
                       for entry in result.unsupported])
    return "\n".join(lines) + "\n"


def _section(title: str, entries: list[str], bullets: bool = True) -> list[str]:
    body = [f"- {entry}" if bullets else entry for entry in entries] or ["None."]
    return ["", f"## {title}", "", *body]


def _cites(event_ids: list[str], result: AssistantResult) -> str:
    if not event_ids:
        return "no events"
    return ", ".join(f"{safe(event_id)} = {safe(result.cited_events.get(event_id, 'not an event of this incident'))}"
                     for event_id in event_ids)


def save_result(result: AssistantResult, folder: Path = DEFAULT_OUTPUT_DIR) -> tuple[Path, Path]:
    """Write the result as JSON and Markdown, apart from the evidence and the reports."""
    if not INCIDENT_ID.fullmatch(result.incident_id):  # it becomes a file name
        raise ValueError(f"not an incident ID: {result.incident_id!r}")
    folder.mkdir(parents=True, exist_ok=True)
    json_path = folder / f"{result.incident_id}.ai.json"
    markdown_path = folder / f"{result.incident_id}.ai.md"
    json_path.write_text(json.dumps(result.to_dict(), indent=2) + "\n", encoding="utf-8", newline="\n")
    markdown_path.write_text(result_markdown(result), encoding="utf-8", newline="\n")
    return json_path, markdown_path
