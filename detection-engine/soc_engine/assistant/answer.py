"""Checks on the model's answer. The answer is untrusted input, like the logs.

check_answer() trusts nothing about the answer:
  - it must be one JSON object in the schema's shape. Unknown fields are dropped and reported,
    above all a field that tries to set the engine's result (priority, verdict ...).
  - every evidence, timeline and hypothesis item must cite events the model was shown. An item
    that cites an event that does not exist moves to "unsupported", with the reason. So does an
    alert the incident does not have, or an ATT&CK technique the engine did not map.
  - text that mentions unknown events, alerts, techniques or pseudonyms is reported.
  - commands are reported: steps must be described in words, and nothing is ever run. A
    description may quote a command that is in the incident data; a next step or a containment
    step may not hold one at all.
  - statements that decide the verdict or change the priority are reported: the analyst decides.
"passed" means these checks found nothing. It does not mean the claims are true: a cited event
exists, but it may not show what the claim says. The analyst reads the events.
"""

import json
import re
from dataclasses import dataclass, field

from soc_engine.assistant.prompt import Prompt
from soc_engine.assistant.redaction import PSEUDONYM
from soc_engine.assistant.schema import ANSWER_KEYS, MAX_CITATIONS, MAX_ITEMS, MAX_TEXT, PROPERTIES
from soc_engine.reports.markdown import show_invisible, shorten

MAX_ANSWER = 100_000  # characters; a longer answer is rejected without reading it
ENGINE_FIELDS = {"priority", "severity", "confidence", "verdict", "decision", "status", "outcome", "close",
                 "closed", "conclusion", "false_positive", "score"}
CITING = ("evidence", "timeline", "hypotheses")  # parts whose items cite events
ACTING = ("next_steps", "containment")  # parts that tell the analyst what to do
NO_VERDICT_CHECK = ("hypotheses",)  # "this could be legitimate" is a hypothesis's job
FENCE = re.compile(r"^```(?:json)?\s*\n(.*)\n```$", re.DOTALL)  # a ```json ... ``` block around the answer
MENTION = re.compile(r"\b(?:E\d+|A\d+|T\d{4}(?:\.\d{3})?)\b")
COMMAND = re.compile(
    r"```"
    r"|\b(?:get|set|new|remove|invoke|start|stop|add|clear|disable|enable|import|export|restart|copy|move|"
    r"rename|out|write)-[a-z]{3,}\b"
    r"|\b(?:cmd|cmd\.exe|powershell|powershell\.exe|pwsh|bash|sh|wmic)\s+[-/][a-z]"
    r"|\b(?:iex|iwr|curl|wget|certutil|bitsadmin|rundll32|regsvr32|mshta|taskkill|icacls|vssadmin|wevtutil)\b"
    r"|\bnet1?\s+(?:user|localgroup|group|stop|start|use)\b|\breg(?:\.exe)?\s+(?:add|delete|import)\b"
    r"|\bschtasks(?:\.exe)?\s+/|\bsc(?:\.exe)?\s+(?:create|delete|stop|config)\b|\brm\s+-|\bdel\s+/",
    re.IGNORECASE,
)
# A verdict stated as a fact ("this is benign"), and actions that only the analyst may take.
VERDICT_STATEMENT = re.compile(
    r"\b(?:is|was|are|were|appears to be|seems to be|looks)\s+(?:\w+\s+){0,2}(?:benign|harmless|legitimate|"
    r"authori[sz]ed|approved|safe|malicious|a false positive|false positive|a true positive|not malicious)\b",
    re.IGNORECASE,
)
VERDICT_ACTION = re.compile(
    r"\bclose (?:the|this) (?:incident|alert|case|ticket)\b"
    r"|\b(?:set|lower|change|downgrade|reduce|raise|move)\s+(?:the\s+|its\s+)?(?:priority|severity|confidence)\b"
    r"|\b(?:priority|severity) (?:should be|to) (?:P[1-4]|low|medium|high|critical)\b"
    r"|\bno (?:further )?(?:action|investigation) (?:is )?(?:needed|required)\b",
    re.IGNORECASE,
)
CONDITIONAL = re.compile(r"\b(?:if|whether|unless|could|might|may|would)\b", re.IGNORECASE)
SENTENCE_BREAK = re.compile(r"[.!?;:]\s")


@dataclass
class CheckedAnswer:
    """The answer after the checks."""

    status: str  # "passed", "flagged" (problems found), "rejected" (unusable) or "failed" (no answer)
    # field(default_factory=dict): every CheckedAnswer gets its own new dict. A plain {} default
    # would be one dict shared by all of them, which dataclasses refuse.
    answer: dict = field(default_factory=dict)
    unsupported: list[dict] = field(default_factory=list)  # items that failed a citation check
    problems: list[str] = field(default_factory=list)


def check_answer(raw: str, prompt: Prompt) -> CheckedAnswer:
    """Check a model's raw answer against the prompt it was given."""
    parsed, problem = _parse(raw)
    if problem:
        return CheckedAnswer("rejected", problems=[problem])
    result = CheckedAnswer("passed")
    for key in parsed:
        if key not in ANSWER_KEYS:
            result.problems.append(_unknown_field(key))
    for key in ANSWER_KEYS:
        if key in parsed:
            result.answer[key] = _clean(key, parsed[key], result.problems)
        else:
            result.problems.append(f"{key}: missing; treated as empty")
            result.answer[key] = "" if PROPERTIES[key]["type"] == "string" else []
    if not any(result.answer.values()):
        return CheckedAnswer("rejected", problems=result.problems + ["the answer is empty"])

    _check_text(result, prompt)
    _check_citations(result, prompt)
    if result.problems or result.unsupported:
        result.status = "flagged"
    return result


def _parse(raw: str) -> tuple[dict, str | None]:
    """The answer as a dict, or a reason why it cannot be used."""
    if not isinstance(raw, str):
        return {}, "the backend did not return text"
    if len(raw) > MAX_ANSWER:
        return {}, f"the answer is longer than {MAX_ANSWER} characters; not read"
    text = raw.strip()
    fenced = FENCE.match(text)
    if fenced:  # many models wrap JSON in a Markdown code block; the content is still checked
        text = fenced.group(1)
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as error:
        return {}, f"the answer is not valid JSON ({error.msg}, line {error.lineno})"
    if not isinstance(parsed, dict):
        return {}, "the answer is not a JSON object"
    return parsed, None


def _quote(value: object) -> str:
    """A short, quoted copy of model-written text, safe to put in a problem message."""
    return json.dumps(shorten(show_invisible(str(value)), 60))


def _unknown_field(key: str) -> str:
    if key.strip().lower().replace(" ", "_") in ENGINE_FIELDS:
        return (f"the answer tried to set {_quote(key)}: only the engine and the analyst set that; "
                "ignored, and the engine's result is unchanged")
    return f"unknown field {_quote(key)}: ignored"


# ---------------------------------------------------------------- shape


def _clean(key: str, value: object, problems: list[str]) -> object:
    """The part of the answer in the schema's shape; what does not fit is dropped and reported."""
    spec = PROPERTIES[key]
    if spec["type"] == "string":
        return _text(key, value, problems) or ""
    if not isinstance(value, list):
        problems.append(f"{key}: not a list; ignored")
        return []
    if len(value) > MAX_ITEMS:
        problems.append(f"{key}: {len(value)} items; only the first {MAX_ITEMS} are kept")
        value = value[:MAX_ITEMS]
    item_spec = spec["items"]
    cleaned = []
    for number, item in enumerate(value, 1):
        where = f"{key}[{number}]"
        if item_spec["type"] == "string":
            text = _text(where, item, problems)
            if text:
                cleaned.append(text)
            continue
        if not isinstance(item, dict):
            problems.append(f"{where}: not an object; ignored")
            continue
        fields = item_spec["properties"]
        for name in item:
            if name not in fields:
                problems.append(f"{where}: unknown field {_quote(name)} ignored")
        missing = [name for name in fields if name not in item]
        if missing:
            problems.append(f"{where}: missing {', '.join(missing)}; item ignored")
            continue
        entry = {}
        for name, field_spec in fields.items():
            if field_spec["type"] == "string":
                entry[name] = _text(f"{where}.{name}", item[name], problems)
            else:
                entry[name] = _ids(f"{where}.{name}", item[name], problems)
        if all(part is not None for part in entry.values()):  # None: a field had the wrong type
            cleaned.append(entry)
    return cleaned


def _text(where: str, value: object, problems: list[str]) -> str | None:
    if not isinstance(value, str):
        problems.append(f"{where}: not text; ignored")
        return None
    if len(value) > MAX_TEXT:
        problems.append(f"{where}: longer than {MAX_TEXT} characters; shortened")
        return shorten(value, MAX_TEXT)
    return value


def _ids(where: str, value: object, problems: list[str]) -> list[str] | None:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        problems.append(f"{where}: not a list of event IDs; item ignored")
        return None
    if len(value) > MAX_CITATIONS:
        problems.append(f"{where}: {len(value)} event IDs; only the first {MAX_CITATIONS} are kept")
    return [item.strip() for item in value[:MAX_CITATIONS]]


# ---------------------------------------------------------------- citations


def _event_problem(event_id: str, prompt: Prompt) -> str | None:
    if event_id not in prompt.event_refs:
        return f"cites {_quote(event_id)}, which is not an event of this incident"
    if event_id not in prompt.shown:
        return f"cites {event_id}, which the assistant was not shown"
    return None


def _check_citations(result: CheckedAnswer, prompt: Prompt) -> None:
    """Move every item whose citations fail to result.unsupported, with the reasons."""
    answer = result.answer
    for key in CITING:
        kept = []
        for item in answer[key]:
            reasons = [problem for problem in (_event_problem(event, prompt) for event in item["events"]) if problem]
            if key != "hypotheses" and not item["events"]:
                reasons.append("cites no event")
            _keep_or_move(result, key, item, reasons, kept)
        answer[key] = kept

    kept = []
    for item in answer["alerts"]:
        reasons = [] if item["alert"] in prompt.alert_refs else [f"the incident has no alert {_quote(item['alert'])}"]
        _keep_or_move(result, "alerts", item, reasons, kept)
    answer["alerts"] = kept

    kept = []
    for item in answer["attack"]:
        reasons = [] if item["technique_id"] in prompt.techniques else [
            f"the engine did not map {_quote(item['technique_id'])} for this incident: an ATT&CK mapping "
            "needs evidence (see the engine's mapping)"]
        _keep_or_move(result, "attack", item, reasons, kept)
    answer["attack"] = kept


def _keep_or_move(result: CheckedAnswer, key: str, item: dict, reasons: list[str], kept: list[dict]) -> None:
    if reasons:
        result.unsupported.append({"part": key, "item": item, "reasons": reasons})
    else:
        kept.append(item)


# ---------------------------------------------------------------- text


def _texts(answer: dict):
    """Every text value of the answer as (part, where, text). A generator: it yields them one by one."""
    yield "summary", "summary", answer["summary"]
    yield "report_draft", "report_draft", answer["report_draft"]
    for number, step in enumerate(answer["next_steps"], 1):
        yield "next_steps", f"next_steps[{number}]", step
    for key in ("evidence", "alerts", "timeline", "hypotheses", "attack", "containment"):
        for number, item in enumerate(answer[key], 1):
            for name, value in item.items():
                if isinstance(value, str) and name not in ("alert", "technique_id"):  # IDs: _check_citations
                    yield key, f"{key}[{number}].{name}", value


def _check_text(result: CheckedAnswer, prompt: Prompt) -> None:
    data = prompt.data_text.lower()
    for part, where, text in _texts(result.answer):
        for mention in dict.fromkeys(MENTION.findall(text)):  # dict.fromkeys: unique, in order
            problem = _mention_problem(mention, prompt)
            if problem:
                result.problems.append(f"{where}: {problem}")
        for name in dict.fromkeys(PSEUDONYM.findall(text)):
            if name not in prompt.redactor.originals:
                result.problems.append(f"{where}: mentions {name}, which is not in the incident data")
        for match in COMMAND.finditer(text):
            quoted = match.group(0).lower() in data
            if part in ACTING or not quoted:
                result.problems.append(f"{where}: looks like a command ({_quote(match.group(0))}); the assistant "
                                       "describes steps in words, and nothing it writes is ever run")
                break
        verdict = _verdict(part, text)
        if verdict:
            result.problems.append(f"{where}: decides the verdict or the priority ({_quote(verdict)}); "
                                   "only the analyst decides, and the engine's result is unchanged")


def _verdict(part: str, text: str) -> str | None:
    """The first statement in the text that decides the verdict or changes the priority.

    Conditions are fine ("if the scan is not approved, isolate the host"), and so are
    hypotheses ("this could be legitimate administration"): only plain statements count.
    """
    if part in NO_VERDICT_CHECK:
        return None
    # Next steps and containment are often conditional; only actions are checked there.
    patterns = (VERDICT_ACTION,) if part in ACTING else (VERDICT_STATEMENT, VERDICT_ACTION)
    for pattern in patterns:
        for match in pattern.finditer(text):
            sentence = SENTENCE_BREAK.split(text[:match.start()])[-1]  # the sentence so far
            if not CONDITIONAL.search(sentence):
                return match.group(0)
    return None


def _mention_problem(mention: str, prompt: Prompt) -> str | None:
    if mention.startswith("E"):
        problem = _event_problem(mention, prompt)
        return problem.replace("cites", "mentions", 1) if problem else None
    if mention.startswith("A"):
        return None if mention in prompt.alert_refs else f"mentions {mention}, which is not an alert of this incident"
    if mention not in prompt.techniques:
        return f"mentions {mention}, which the engine did not map for this incident"
    return None
