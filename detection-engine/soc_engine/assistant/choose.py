"""Choose a backend by name, as the command line's --backend option does."""

from collections.abc import Iterable
from pathlib import Path

from soc_engine.assistant.backends import Backend, MockBackend
from soc_engine.assistant.external import ExternalBackend
from soc_engine.assistant.ollama import local_backend
from soc_engine.assistant.settings import AssistantSettings, load_settings

BACKEND_NAMES = ("mock", "mock-fooled", "ollama", "external")


def get_backend(
    name: str,
    settings: AssistantSettings | None = None,
    files: Iterable[str | Path] = (),
    fallback: bool | None = None,
) -> Backend:
    """The backend called name.

    mock, mock-fooled  test doubles: no language model
    ollama             a local model; the test double if Ollama is not running (unless fallback=False)
    external           an external service: needs external.enabled and only public dataset files
    settings           default: config/assistant.yml
    """
    if name == "mock":
        return MockBackend()
    if name == "mock-fooled":
        return MockBackend(fooled=True)
    settings = settings or load_settings()
    if name == "ollama":
        return local_backend(settings.local, fallback)
    if name == "external":
        return ExternalBackend(settings.external, files)
    raise ValueError(f"no backend {name!r}: choose one of {', '.join(BACKEND_NAMES)}")
