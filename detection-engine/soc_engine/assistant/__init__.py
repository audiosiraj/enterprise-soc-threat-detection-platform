"""Phase 10: AI investigation assistant (spec Part 7). It assists; the engine and the analyst decide.

Typical use:
    from soc_engine.assistant import MockBackend, ask_assistant, result_markdown
    result = ask_assistant(report, MockBackend())  # report: soc_engine.reports.build_report(...)
    print(result_markdown(result))

Backends (choose.py): the test doubles mock and mock-fooled; ollama, a local model on this
computer; external, an external service that is off by default and only ever sees the public
sample datasets.
"""

from soc_engine.assistant.answer import CheckedAnswer, check_answer
from soc_engine.assistant.backends import Backend, BackendError, MockBackend, check_allowed
from soc_engine.assistant.choose import BACKEND_NAMES, get_backend
from soc_engine.assistant.core import (
    AI_LABEL,
    DEFAULT_OUTPUT_DIR,
    AssistantResult,
    ask_assistant,
    engine_result,
    result_markdown,
    save_result,
)
from soc_engine.assistant.external import ExternalBackend, verify_public_files
from soc_engine.assistant.ollama import OllamaBackend, OllamaUnavailable, local_backend
from soc_engine.assistant.prompt import Prompt, build_prompt, read_data_block
from soc_engine.assistant.redaction import Redactor
from soc_engine.assistant.schema import ANSWER_SCHEMA, relaxed_schema
from soc_engine.assistant.settings import AssistantSettings, ExternalSettings, LocalSettings, load_settings

__all__ = [
    "AI_LABEL",
    "ANSWER_SCHEMA",
    "BACKEND_NAMES",
    "DEFAULT_OUTPUT_DIR",
    "AssistantResult",
    "AssistantSettings",
    "Backend",
    "BackendError",
    "CheckedAnswer",
    "ExternalBackend",
    "ExternalSettings",
    "LocalSettings",
    "MockBackend",
    "OllamaBackend",
    "OllamaUnavailable",
    "Prompt",
    "Redactor",
    "ask_assistant",
    "build_prompt",
    "check_allowed",
    "check_answer",
    "engine_result",
    "get_backend",
    "load_settings",
    "local_backend",
    "read_data_block",
    "relaxed_schema",
    "result_markdown",
    "save_result",
    "verify_public_files",
]
