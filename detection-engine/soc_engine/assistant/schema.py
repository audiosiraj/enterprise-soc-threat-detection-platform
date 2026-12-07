"""The answer the model must give: one JSON object in this shape, written as a JSON Schema.

The schema goes into the prompt, and a backend that can constrain a model's output to a JSON
Schema can enforce it while the model writes. answer.py checks every answer against the same
limits anyway: a schema in a prompt is a request, not a guarantee.

The spec's eight assistant tasks (Part 7) map onto the fields: explain an alert (alerts),
summarise events (summary), timeline, next steps, explain ATT&CK (attack), draft a report
(report_draft), summarise evidence (evidence) and containment suggestions (containment).
"""

import copy

MAX_ITEMS = 20  # items in one list
MAX_TEXT = 1500  # characters in one text value
MAX_CITATIONS = 20  # event IDs in one item
EVENT_ID = r"^E[0-9]+$"
ALERT_REF = r"^A[0-9]+$"
TECHNIQUE_ID = r"^T[0-9]{4}(\.[0-9]{3})?$"


def text(description: str) -> dict:
    return {"type": "string", "maxLength": MAX_TEXT, "description": description}


def event_ids(description: str, minimum: int = 0) -> dict:
    return {"type": "array", "minItems": minimum, "maxItems": MAX_CITATIONS, "description": description,
            "items": {"type": "string", "pattern": EVENT_ID}}


def items(purpose: str, **fields: dict) -> dict:
    """A list of objects that all have exactly these fields.

    **fields collects the keyword arguments (claim=..., events=...) into a dict, in order. The
    first parameter is not called "description" because "description" is also a field name.
    """
    return {"type": "array", "maxItems": MAX_ITEMS, "description": purpose,
            "items": {"type": "object", "additionalProperties": False, "required": list(fields),
                      "properties": fields}}


PROPERTIES = {
    "summary": text("What happened, in at most five sentences."),
    "evidence": items(
        "Facts the events show. Each item cites the events it rests on.",
        claim=text("One fact."),
        events=event_ids("The events that show it.", minimum=1),
    ),
    "alerts": items(
        "What each alert means and why it fired.",
        alert={"type": "string", "pattern": ALERT_REF},
        explanation=text("The explanation."),
    ),
    "timeline": items(
        "The incident step by step, oldest first.",
        events=event_ids("The events of this step.", minimum=1),
        description=text("What happened in this step."),
    ),
    "hypotheses": items(
        "Possible explanations. They are not facts.",
        hypothesis=text("A possible explanation."),
        events=event_ids("Events that fit it."),
        to_confirm=text("What would confirm it or rule it out."),
    ),
    "attack": items(
        "The ATT&CK techniques the engine mapped, explained.",
        technique_id={"type": "string", "pattern": TECHNIQUE_ID},
        explanation=text("How the cited behaviour matches the technique."),
    ),
    "next_steps": {"type": "array", "maxItems": MAX_ITEMS, "description": "Investigation steps, in words.",
                   "items": text("One step.")},
    "containment": items(
        "Containment ideas. Each one needs the analyst's approval.",
        action=text("The step, in words."),
        reason=text("Why it would help."),
    ),
    "report_draft": text("A short paragraph for the incident report."),
}
ANSWER_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "required": list(PROPERTIES),
    "properties": PROPERTIES,
}
ANSWER_KEYS = tuple(PROPERTIES)

# Limits that a backend's constrained decoding may not support: Claude's structured outputs do
# not support them, and Ollama's documentation does not say. answer.py enforces them anyway.
LIMIT_KEYWORDS = ("maxLength", "minLength", "maxItems", "minItems", "pattern")


def relaxed_schema(schema: dict | None = None) -> dict:
    """A copy of the answer schema without the limit keywords: the "format" a backend enforces.

    The prompt still shows the full schema, and check_answer() still checks every limit.
    """
    schema = ANSWER_SCHEMA if schema is None else schema
    relaxed = {}
    for key, value in schema.items():
        if key in LIMIT_KEYWORDS:
            continue
        if key == "properties":  # field names, not keywords: keep every one
            relaxed[key] = {name: relaxed_schema(field) for name, field in value.items()}
        elif key == "items":
            relaxed[key] = relaxed_schema(value)
        else:
            relaxed[key] = copy.deepcopy(value)  # a copy: changing it never changes ANSWER_SCHEMA
    return relaxed
