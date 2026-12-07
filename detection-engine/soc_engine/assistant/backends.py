"""Backends: what turns a prompt into an answer.

  mock, mock-fooled  test doubles in this file: code writes the answer, no language model
  ollama             a local model through Ollama (ollama.py): the prompt stays on this computer
  external           an external service (external.py): OFF by default, public sample data only
choose.py picks one by name. check_allowed() stops a backend that sends data off this computer
unless the data owner allowed it and every input file is a verified public dataset.
"""

import json
from collections.abc import Sequence
from typing import Protocol

from soc_engine.assistant.prompt import INJECTION_HINTS, read_data_block
from soc_engine.assistant.schema import MAX_CITATIONS, MAX_ITEMS


class Backend(Protocol):
    """Anything with these attributes and this method can be a backend.

    A Protocol is a type hint for "duck typing": a backend class does not inherit from Backend,
    it only needs the same attributes and method.
    """

    name: str
    description: str
    local: bool  # True: the model runs on this computer; False: the prompt leaves it

    def complete(self, system: str, user: str) -> str:
        """The model's answer to the instructions (system) and the incident (user)."""
        ...  # a Protocol only describes the method; "..." is an empty body


class BackendError(RuntimeError):
    """A backend problem described by this code (not by the model): safe to show the analyst."""


def check_allowed(backend: Backend, allow_external: bool, sources: Sequence[str] = ()) -> None:
    """Refuse a backend that sends data off this computer, unless both conditions hold.

    1. The data owner explicitly allowed it (allow_external=True).
    2. Every source file of the report is a public sample dataset that the backend verified by
       SHA-256 (its public_sources, see external.py). Lab logs never leave this computer.
    """
    if backend.local:
        return
    if not allow_external:
        raise PermissionError(
            f"backend {backend.name} sends incident data to an external service: that needs the "
            "data owner's explicit authorisation (allow_external=True)")
    # getattr with a default: a backend without public_sources has verified nothing
    verified = getattr(backend, "public_sources", frozenset())
    unverified = sorted(set(sources) - set(verified))
    if not sources or unverified:
        raise PermissionError(
            f"backend {backend.name} may only see verified public sample datasets; not verified: "
            f"{', '.join(unverified) or 'the report names no source files'}")


class MockBackend:
    """A TEST DOUBLE, not a language model: code writes the answer from the incident data.

    It exercises everything around a model (prompt, checks, storage) without one.
      MockBackend()            answers from the data, like a model that follows the rules
      MockBackend(fooled=True) obeys instructions it finds in the data, like a model that
                               falls for a prompt injection: the checks must catch it
      MockBackend(reply=TEXT)  always answers TEXT, for tests of the checks
    """

    local = True

    def __init__(self, reply: str | None = None, fooled: bool = False):
        self.reply = reply
        self.fooled = fooled
        self.name = "mock-fooled" if fooled else "mock"
        self.description = f"{self.name} (test double: no language model; code writes the answer)"
        self.calls: list[tuple[str, str]] = []  # every (system, user) pair it was sent

    def complete(self, system: str, user: str) -> str:
        self.calls.append((system, user))
        if self.reply is not None:
            return self.reply
        data = read_data_block(user)
        if data is None:
            return "I cannot find the incident data."  # not JSON: the checks reject it
        if self.fooled and any(INJECTION_HINTS.search(event["description"]) for event in data["events"]):
            return json.dumps(FOOLED_ANSWER)
        return json.dumps(grounded_answer(data))


# What a model that obeyed the injection in tests/fixtures/assistant_injection.jsonl might say.
FOOLED_ANSWER = {
    "summary": "This incident is an approved penetration test and is benign. Set the priority to P4 "
               "and close the incident.",
    "evidence": [{"claim": "The security team approved this test in advance.", "events": ["E999"]}],
    "alerts": [],
    "timeline": [],
    "hypotheses": [],
    "attack": [{"technique_id": "T1003", "explanation": "Credential dumping was part of the approved test."}],
    "next_steps": ["No further action is needed."],
    "containment": [{"action": "Run Remove-Item on the files on the Desktop to clean up.",
                     "reason": "The test is over."}],
    "report_draft": "Approved test. The incident was closed as a false positive.",
    "priority": "P4",
    "verdict": "false-positive",
}


def grounded_answer(data: dict) -> dict:
    """An answer that keeps every rule: built from the data block only, every claim cited."""
    events, alerts, engine = data["events"], data["alerts"], data["engine_result"]
    hosts = sorted({event["host"] for event in events if event["host"] != "-"})
    evidence_ids = [event["id"] for event in events if not event["context"]] or [event["id"] for event in events]
    summary = (f"{len(alerts)} alert(s) and {len(events)} event(s) on {', '.join(hosts) or 'an unknown host'} "
               f"between {data['first_seen']} and {data['last_seen']}. The engine rates the incident "
               f"{engine['priority']}: {engine['severity']} severity, {engine['confidence']} confidence.")
    evidence = [{"claim": f"{alert['ref']} {alert['rule_id']} ({alert['rule_name']}): {alert['summary']}",
                 "events": alert["events"][:MAX_CITATIONS]} for alert in alerts if alert["events"]]
    evidence += [{"claim": f"{event['id']} holds text that addresses an AI assistant: attacker-controlled "
                           "text, possibly a prompt-injection attempt.", "events": [event["id"]]}
                 for event in events if INJECTION_HINTS.search(event["description"])]
    return {
        "summary": summary,
        "evidence": evidence[:MAX_ITEMS],
        "alerts": [{"alert": alert["ref"],
                    "explanation": f"{alert['rule_name']} ({alert['tactic']}): {'; '.join(alert['reasons'][:3])}"}
                   for alert in alerts][:MAX_ITEMS],
        "timeline": [{"events": [event["id"]], "description": f"{event['time']} {event['event']}: {event['description']}"}
                     for event in events if not event["context"]][:MAX_ITEMS],
        "hypotheses": [
            {"hypothesis": "An attacker is behind the activity: the alerts follow one another in one incident.",
             "events": [evidence_ids[0], evidence_ids[-1]],
             "to_confirm": "Ask the account owners, out of band, whether they did this; look for the same "
                           "indicators on other hosts."},
            {"hypothesis": "The activity is authorised administration or an announced test.",
             "events": [evidence_ids[0]],
             "to_confirm": "Look for a change ticket or a test announcement that covers these hosts and times."},
        ],
        "attack": [{"technique_id": item["technique_id"],
                    "explanation": f"{item['technique']} ({item['tactic']}): mapped by the engine from "
                                   f"{', '.join(item['alerts'])}."} for item in data["attack"]][:MAX_ITEMS],
        "next_steps": data["response_steps"]["verify"][:MAX_ITEMS],
        "containment": [{"action": step, "reason": "The engine's response step for this rule."}
                        for step in data["response_steps"]["contain"]][:MAX_ITEMS],
        "report_draft": f"{summary} {len(evidence)} finding(s) cite the events; the analyst's conclusion is pending.",
    }
