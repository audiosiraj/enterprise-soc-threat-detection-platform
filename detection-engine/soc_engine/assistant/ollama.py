"""A local language model through Ollama's HTTP API: the prompt never leaves this computer.

Ollama runs models such as llama3.2:3b on the analyst's own machine and listens on
http://127.0.0.1:11434 (API: https://docs.ollama.com/api). This client:
  - talks to this computer only: the URL must be a loopback address (settings.py), proxies are
    switched off (a proxy would carry the prompt to another machine) and redirects are refused;
  - asks Ollama to constrain the answer to the answer schema (the "format" option);
  - refuses a prompt that might not fit the context window. Ollama's documentation does not say
    what happens to a chat prompt that is too long, so we never send one (fail closed);
  - gives the model no tools: its answer is text, and answer.py checks it like any other.
local_backend() returns the test double instead, labelled as such, if Ollama is not running.
Tested here against a fake Ollama server only; the first real run is on the personal (lab) laptop.
"""

import json
import urllib.error
import urllib.request

from soc_engine.assistant.backends import Backend, BackendError, MockBackend
from soc_engine.assistant.schema import relaxed_schema
from soc_engine.assistant.settings import LocalSettings, check_loopback_url
from soc_engine.reports.markdown import shorten

CHARS_PER_TOKEN = 2  # cautious: JSON, IDs and addresses take more tokens per character than prose
TEMPLATE_TOKENS = 256  # room for the chat template around the two messages
MAX_REPLY_BYTES = 2_000_000


class OllamaUnavailable(BackendError):
    """Nothing answers at the URL: Ollama is not installed or not running."""


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    """Refuse redirects: a 3xx answer could send the prompt to another address."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # no new request: urllib raises HTTPError for the 3xx answer instead


# An opener is urllib's configured "browser". ProxyHandler({}) means no proxy at all, even if
# Windows or an environment variable sets one for everything else.
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirects())


class OllamaBackend:
    """A model that Ollama runs on this computer."""

    local = True  # settings.check_loopback_url makes sure of it

    def __init__(self, settings: LocalSettings):
        self.settings = settings
        self.url = check_loopback_url(settings.url)
        self.name = "ollama"
        self.description = f"ollama {settings.model} (local language model at {self.url})"

    def check_model(self) -> None:
        """Raise OllamaUnavailable if Ollama does not answer, BackendError if the model is missing."""
        reply = self._request("GET", "/api/tags")  # the models this Ollama has downloaded
        names = set()
        for model in reply.get("models") or []:
            if isinstance(model, dict):
                names.update(str(model[key]) for key in ("name", "model") if model.get(key))
        model = self.settings.model
        wanted = model if ":" in model else f"{model}:latest"  # Ollama's name for a model without a tag
        if wanted not in names:
            raise BackendError(f"Ollama has no model {model}: run 'ollama pull {model}' first")

    def complete(self, system: str, user: str) -> str:
        settings = self.settings
        estimate = (len(system) + len(user)) // CHARS_PER_TOKEN + TEMPLATE_TOKENS
        if estimate + settings.max_answer_tokens > settings.context_tokens:
            raise BackendError(
                f"the prompt (about {estimate} tokens) and the answer ({settings.max_answer_tokens} tokens) "
                f"may not fit the context window ({settings.context_tokens} tokens), so nothing was sent; "
                "raise local.context_tokens in config/assistant.yml")
        reply = self._request("POST", "/api/chat", {
            "model": settings.model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "stream": False,  # one JSON reply instead of a stream of pieces
            "format": relaxed_schema(),  # Ollama constrains the answer to this JSON Schema
            "options": {"temperature": 0, "num_ctx": settings.context_tokens,
                        "num_predict": settings.max_answer_tokens},
        })
        reason = reply.get("done_reason")  # "stop" in Ollama's documented example of a finished answer
        if reply.get("done") is not True or reason not in (None, "stop"):
            raise BackendError(f"Ollama stopped before the answer was complete (done_reason {reason!r}); if the "
                               "answer was cut off, raise local.max_answer_tokens")
        counts = [reply.get("prompt_eval_count"), reply.get("eval_count")]  # tokens read, tokens written
        if all(isinstance(count, int) for count in counts) and sum(counts) >= settings.context_tokens:
            raise BackendError("the context window was full, so the prompt may have been cut; "
                               "raise local.context_tokens")
        message = reply.get("message")
        content = message.get("content") if isinstance(message, dict) else None
        if not isinstance(content, str):
            raise BackendError("Ollama's reply holds no answer text")
        return content

    def _request(self, method: str, path: str, body: dict | None = None) -> dict:
        """One HTTP request to Ollama; its JSON reply as a dict."""
        data = None if body is None else json.dumps(body).encode("utf-8")
        request = urllib.request.Request(self.url + path, data=data, method=method,
                                         headers={"Content-Type": "application/json"})
        timeout = self.settings.timeout_seconds
        try:
            with _OPENER.open(request, timeout=timeout) as response:  # with: always closes the connection
                raw = response.read(MAX_REPLY_BYTES + 1)
        except urllib.error.HTTPError as error:  # Ollama answered, with an error status
            raise BackendError(f"Ollama answered HTTP {error.code} to {path}{_error_detail(error)}") from None
        except urllib.error.URLError as error:  # nothing answered (refused, unknown host ...)
            if isinstance(error.reason, TimeoutError):
                raise BackendError(f"Ollama did not answer within {timeout} seconds") from None
            raise OllamaUnavailable(f"Ollama does not answer at {self.url} ({error.reason})") from None
        except TimeoutError:  # connected, but the reply took too long
            raise BackendError(f"Ollama did not answer within {timeout} seconds; "
                               "raise local.timeout_seconds") from None
        except OSError as error:  # for example, the connection was reset
            raise OllamaUnavailable(f"the connection to Ollama at {self.url} failed ({error})") from None
        if len(raw) > MAX_REPLY_BYTES:
            raise BackendError(f"Ollama's reply to {path} is larger than {MAX_REPLY_BYTES} bytes")
        try:
            reply = json.loads(raw)
        except ValueError:
            raise BackendError(f"Ollama's reply to {path} is not JSON") from None
        if not isinstance(reply, dict):
            raise BackendError(f"Ollama's reply to {path} is not a JSON object")
        return reply


def _error_detail(error: urllib.error.HTTPError) -> str:
    """Ollama's own error message ({"error": "..."}), shortened, or nothing."""
    try:
        message = json.loads(error.read(2000)).get("error")
    except (OSError, ValueError, AttributeError):  # AttributeError: the JSON was not an object
        return ""
    return f": {shorten(str(message), 200)}" if message else ""


def local_backend(settings: LocalSettings, fallback: bool | None = None) -> Backend:
    """The Ollama backend; the test double instead if Ollama is not running and fallback is on.

    fallback=None follows local.fallback_to_mock in the settings. A missing model is an error,
    never a fallback: the analyst asked for a model, so they should hear that it is not there.
    """
    backend = OllamaBackend(settings)
    try:
        backend.check_model()
    except OllamaUnavailable as error:
        if not (settings.fallback_to_mock if fallback is None else fallback):
            raise
        mock = MockBackend()
        mock.description += f"; FALLBACK, because {error}"
        return mock
    return backend
