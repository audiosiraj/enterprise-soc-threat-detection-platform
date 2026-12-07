"""Phase 10: AI investigation assistant (spec Part 7). It assists; the engine and the analyst decide.

Typical use:
    from soc_engine.assistant import MockBackend, ask_assistant, result_markdown
    result = ask_assistant(report, MockBackend())  # report: soc_engine.reports.build_report(...)
    print(result_markdown(result))

Only test doubles exist as backends: the real model is a pending decision (project plan).
"""

from soc_engine.assistant.answer import CheckedAnswer, check_answer
from soc_engine.assistant.backends import BACKENDS, Backend, MockBackend, check_allowed, get_backend
from soc_engine.assistant.core import (
    AI_LABEL,
    DEFAULT_OUTPUT_DIR,
    AssistantResult,
    ask_assistant,
    engine_result,
    result_markdown,
    save_result,
)
from soc_engine.assistant.prompt import Prompt, build_prompt, read_data_block
from soc_engine.assistant.redaction import Redactor
from soc_engine.assistant.schema import ANSWER_SCHEMA

__all__ = [
    "AI_LABEL",
    "ANSWER_SCHEMA",
    "BACKENDS",
    "DEFAULT_OUTPUT_DIR",
    "AssistantResult",
    "Backend",
    "CheckedAnswer",
    "MockBackend",
    "Prompt",
    "Redactor",
    "ask_assistant",
    "build_prompt",
    "check_allowed",
    "check_answer",
    "engine_result",
    "get_backend",
    "read_data_block",
    "result_markdown",
    "save_result",
]
