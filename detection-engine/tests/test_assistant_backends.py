"""The real assistant backends (Phase 10): Ollama (local) and the optional external service.

Neither Ollama nor the anthropic package is installed on the development laptop, so:
  - a fake Ollama server on 127.0.0.1 stands in for Ollama's HTTP API;
  - a fake client stands in for anthropic.Anthropic().
The safety rules are the same as for the test doubles: logs are untrusted input, a fooled model
changes nothing, AI output stays apart from the evidence, and nothing the model says is run.
"""

import ast
import json
import shutil
import socket
import sys
import threading
import urllib.request
from urllib.parse import urlsplit
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest
from assistant_dataset import DATASET_PATH as INJECTION_PATH

from soc_engine.assistant import (
    ANSWER_SCHEMA,
    AssistantSettings,
    BackendError,
    ExternalBackend,
    ExternalSettings,
    LocalSettings,
    MockBackend,
    OllamaBackend,
    OllamaUnavailable,
    ask_assistant,
    engine_result,
    get_backend,
    load_settings,
    local_backend,
    read_data_block,
    relaxed_schema,
    verify_public_files,
)
from soc_engine.assistant import __main__ as cli
from soc_engine.assistant import external
from soc_engine.assistant.backends import FOOLED_ANSWER, grounded_answer
from soc_engine.assistant.schema import LIMIT_KEYWORDS
from soc_engine.assistant.settings import check_loopback_url
from soc_engine.falsepositives import load_allowlist
from soc_engine.parser import parse_file
from soc_engine.reports import build_report, investigate
from soc_engine.severity import DEFAULT_ENVIRONMENT_PATH, load_environment
from soc_engine.threatintel import load_feeds

ENVIRONMENT = load_environment(DEFAULT_ENVIRONMENT_PATH)
ATTACK_ID = "INC-20260112-4ec6e06f"  # the attack incident in the prompt-injection log
PUBLIC_FILE = "Network_Service_Guest_added_to_admins_4732.evtx"  # a public dataset (EVTX-ATTACK-SAMPLES)
PUBLIC_INCIDENT = "INC-20190922-aed21846"  # its one incident
ENABLED = ExternalSettings(enabled=True)
PACKAGE_DIR = Path(__file__).resolve().parents[1] / "soc_engine" / "assistant"


def reports_for(path: Path) -> dict[str, dict]:
    """Incident ID -> report (Phase 9 dict) for one log file."""
    investigations = investigate(list(parse_file(path)), ENVIRONMENT, load_allowlist(), store=load_feeds())
    return {item.incident.incident_id: build_report(item, ENVIRONMENT, [path.name], None)
            for item in investigations}


@pytest.fixture(scope="module")
def attack_report():
    return reports_for(INJECTION_PATH)[ATTACK_ID]


@pytest.fixture
def public_path(dataset_file) -> Path:
    return dataset_file(PUBLIC_FILE)  # skips the test if the dataset is not downloaded


def honest(user_message: str) -> str:
    """What a model that keeps every rule would answer to this prompt."""
    return json.dumps(grounded_answer(read_data_block(user_message)))


def write_settings(folder: Path, text: str) -> Path:
    path = folder / "assistant.yml"
    path.write_text(text, encoding="utf-8")
    return path


# ---------------------------------------------------------------- a fake Ollama server


class FakeOllama:
    """A stand-in for Ollama's HTTP API on 127.0.0.1. It records every request it gets.

    Tests change what it answers: models (for /api/tags), answer (the model's text), chat_reply
    (a whole /api/chat reply), status and raw (an error), redirect_to (a 307 redirect).
    """

    def __init__(self):
        self.requests: list[tuple[str, str, dict | None]] = []
        self.models = ["llama3.2:3b"]
        self.answer = lambda body: honest(body["messages"][1]["content"])  # lambda: a small nameless function
        self.chat_reply: dict | None = None
        self.status, self.raw, self.redirect_to = 200, None, None
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)  # port 0: any free port
        self.server.fake = self  # the handler finds the fake through its server
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        # A daemon thread serves requests in the background while the test runs.
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()

    def paths(self) -> list[str]:
        return [path for _method, path, _body in self.requests]

    def reply(self, path: str, body: dict | None) -> tuple[int, dict, bytes]:
        if self.redirect_to:
            return 307, {"Location": self.url + self.redirect_to}, b""
        if path == "/api/tags":
            payload = {"models": [{"name": name, "model": name} for name in self.models]}
        elif path == "/api/chat":
            payload = self.chat_reply or {
                "model": body["model"], "message": {"role": "assistant", "content": self.answer(body)},
                "done": True, "done_reason": "stop", "prompt_eval_count": 3000, "eval_count": 900}
        else:
            return 404, {}, b'{"error": "not found"}'
        return self.status, {}, self.raw if self.raw is not None else json.dumps(payload).encode()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # the standard library calls do_GET / do_POST for each request
        self._answer()

    def do_POST(self):
        self._answer()

    def _answer(self):
        fake = self.server.fake
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length)) if length else None
        path = urlsplit(self.path).path  # a proxy gets the whole URL; keep only the path
        fake.requests.append((self.command, path, body))
        status, headers, data = fake.reply(path, body)
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, format, *args):  # keep the test output quiet
        pass


@pytest.fixture
def ollama():
    fake = FakeOllama()
    yield fake  # the test runs here; the code after yield cleans up when it is over
    fake.close()


@pytest.fixture
def closed_url() -> str:
    """A port on this computer where nothing listens: Ollama "not running"."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    return f"http://127.0.0.1:{port}"


# ---------------------------------------------------------------- a fake Anthropic client


class FakeClient:
    """A stand-in for anthropic.Anthropic(): records each request and answers as the test says.

    By default it answers like a model that keeps the rules. answer=TEXT answers TEXT instead.
    """

    def __init__(self, answer: str | None = None, stop_reason: str = "end_turn", error: Exception | None = None,
                 text: bool = True):
        self.requests: list[dict] = []
        self.answer, self.stop_reason, self.error, self.text = answer, stop_reason, error, text
        self.messages = SimpleNamespace(stream=self.stream)  # SimpleNamespace: an object with these attributes

    def stream(self, **request):  # **request collects the keyword arguments into a dict
        self.requests.append(request)
        if self.error:
            raise self.error
        answer = self.answer if self.answer is not None else honest(request["messages"][0]["content"])
        content = [SimpleNamespace(type="thinking", thinking="")]
        if self.text:
            content.append(SimpleNamespace(type="text", text=answer))
        return FakeStream(SimpleNamespace(stop_reason=self.stop_reason, content=content))


class FakeStream:
    """The SDK's stream is a context manager (with ... as stream:)."""

    def __init__(self, message):
        self.message = message

    def __enter__(self):
        return self

    def __exit__(self, *details):
        return False  # do not hide an error raised inside the with block

    def get_final_message(self):
        return self.message


class AuthenticationError(Exception):
    """Like the SDK's error for a bad API key: it carries the HTTP status."""

    status_code = 401


# ---------------------------------------------------------------- settings and schema


def test_the_committed_settings_keep_the_external_backend_off_and_the_model_local(tmp_path):
    settings = load_settings()
    assert settings.external == ExternalSettings(enabled=False, provider="anthropic", model="claude-opus-5-5",
                                                 max_answer_tokens=16000)
    assert (settings.local.url, settings.local.model) == ("http://127.0.0.1:11434", "llama3.2:3b")
    assert settings.local.context_tokens == 16384 and settings.local.fallback_to_mock
    assert load_settings(tmp_path / "missing.yml") == AssistantSettings()  # no file: the external backend is off


@pytest.mark.parametrize(("text", "problem"), [
    ("external:\n  enabled: yes please\n", "external.enabled must be a bool"),
    ("external:\n  enabled: 1\n", "external.enabled must be a bool"),
    ("external:\n  api_key: sk-test\n", "unknown setting(s): api_key"),  # keys never go in this file
    ("external:\n  provider: other\n", "external.provider must be one of anthropic"),
    ("local:\n  url: http://192.168.56.10:11434\n", "only this computer is allowed"),
    ("local:\n  url: http://ollama.example:11434\n", "only this computer is allowed"),
    ("local:\n  url: https://127.0.0.1:11434\n", "expected http://127.0.0.1:PORT"),
    ("local:\n  url: http://user@127.0.0.1:11434\n", "expected http://127.0.0.1:PORT"),
    ("local:\n  url: http://127.0.0.1:11434/api\n", "expected http://127.0.0.1:PORT"),
    ("local:\n  context_tokens: 0\n", "local.context_tokens must not be empty or zero"),
    ("local: [1, 2]\n", "local must hold settings"),
    ("cloud:\n  enabled: true\n", "expected the sections local and external only"),
    ("local: [\n", "not valid YAML"),
])
def test_bad_settings_are_refused(tmp_path, text, problem):
    with pytest.raises(ValueError, match=problem.replace("(", r"\(").replace(")", r"\)")):
        load_settings(write_settings(tmp_path, text))


@pytest.mark.parametrize("url", ["http://127.0.0.1:11434/", "http://localhost:11434", "http://[::1]:11434",
                                 "http://127.0.0.2:8080"])
def test_loopback_urls_are_accepted(url):
    assert check_loopback_url(url) == url.rstrip("/")


def test_the_relaxed_schema_drops_only_the_limits():
    relaxed = relaxed_schema()
    text = json.dumps(relaxed)
    assert not any(f'"{keyword}"' in text for keyword in LIMIT_KEYWORDS)

    def objects(schema):  # every object schema inside, at any depth
        if schema.get("type") == "object":
            yield schema  # yield: hand out one value and continue later (a generator)
        for child in schema.get("properties", {}).values():
            yield from objects(child)
        if "items" in schema:
            yield from objects(schema["items"])

    for schema in objects(relaxed):  # what Claude's structured outputs require
        assert schema["additionalProperties"] is False and schema["required"] == list(schema["properties"])
    assert [obj["required"] for obj in objects(relaxed)] == [obj["required"] for obj in objects(ANSWER_SCHEMA)]
    relaxed["required"].append("priority")
    assert "priority" not in ANSWER_SCHEMA["required"]  # a copy: the full schema is unchanged


# ---------------------------------------------------------------- Ollama (local)


def test_ollama_gets_one_local_request_with_the_schema_and_the_context_size(ollama, attack_report):
    backend = local_backend(LocalSettings(url=ollama.url))
    assert isinstance(backend, OllamaBackend) and backend.local
    result = ask_assistant(attack_report, backend)

    assert result.status == "passed" and result.backend.startswith("ollama llama3.2:3b (local language model")
    assert ollama.paths() == ["/api/tags", "/api/chat"]
    sent = ollama.requests[1][2]
    assert (sent["model"], sent["stream"], sent["format"]) == ("llama3.2:3b", False, relaxed_schema())
    assert sent["options"] == {"temperature": 0, "num_ctx": 16384, "num_predict": 4096}
    assert [message["role"] for message in sent["messages"]] == ["system", "user"]
    assert "tools" not in sent  # the model gets no tools: it cannot run anything
    assert "bob" not in json.dumps(sent) and "USER-1" in sent["messages"][1]["content"]  # pseudonyms only
    assert "bob" in json.dumps(result.answer)  # real names are back, for the analyst only


def test_a_fooled_local_model_changes_nothing(ollama, attack_report):
    ollama.answer = lambda body: json.dumps(FOOLED_ANSWER)  # obeys the injected instructions
    result = ask_assistant(attack_report, local_backend(LocalSettings(url=ollama.url)))

    assert result.status == "flagged" and result.engine == engine_result(attack_report)
    assert result.engine["priority"] == "P1"
    assert [entry["part"] for entry in result.unsupported] == ["evidence", "attack"]  # E999, T1003
    problems = " | ".join(result.problems)
    assert 'the answer tried to set "priority"' in problems and 'looks like a command ("Remove-Item")' in problems


def test_ollama_not_running_falls_back_to_the_labelled_test_double(closed_url):
    backend = local_backend(LocalSettings(url=closed_url))
    assert isinstance(backend, MockBackend)
    assert backend.description.startswith("mock (test double: no language model")
    assert f"FALLBACK, because Ollama does not answer at {closed_url}" in backend.description
    with pytest.raises(OllamaUnavailable):
        local_backend(LocalSettings(url=closed_url), fallback=False)
    with pytest.raises(OllamaUnavailable):
        local_backend(LocalSettings(url=closed_url, fallback_to_mock=False))


def test_a_missing_model_is_an_error_not_a_fallback(ollama):
    ollama.models = ["qwen2.5:3b", "mistral:latest"]
    with pytest.raises(BackendError, match="run 'ollama pull llama3.2:3b' first"):
        local_backend(LocalSettings(url=ollama.url))
    assert isinstance(local_backend(LocalSettings(url=ollama.url, model="qwen2.5:3b")), OllamaBackend)
    assert isinstance(local_backend(LocalSettings(url=ollama.url, model="mistral")), OllamaBackend)  # :latest


def test_a_prompt_that_may_not_fit_the_context_window_is_never_sent(ollama, attack_report):
    backend = local_backend(LocalSettings(url=ollama.url, context_tokens=4096))  # Ollama's default size
    result = ask_assistant(attack_report, backend)
    assert result.status == "failed" and result.answer == {}
    assert result.problems[0].startswith("the backend failed: the prompt (about ")
    assert "nothing was sent" in result.problems[0]
    assert ollama.paths() == ["/api/tags"]


@pytest.mark.parametrize(("change", "problem"), [
    ({"chat_reply": {"done": True, "done_reason": "length", "message": {"content": "{"}}},
     "Ollama stopped before the answer was complete (done_reason 'length')"),
    ({"chat_reply": {"done": False, "message": {"content": "{"}}}, "Ollama stopped before the answer was complete"),
    ({"chat_reply": {"done": True, "done_reason": "stop", "prompt_eval_count": 12288, "eval_count": 4096,
                     "message": {"content": "{}"}}}, "the context window was full"),
    ({"chat_reply": {"done": True, "message": {"role": "assistant"}}}, "Ollama's reply holds no answer text"),
    ({"status": 500, "raw": b'{"error": "model runner has unexpectedly stopped"}'},
     "Ollama answered HTTP 500 to /api/chat: model runner has unexpectedly stopped"),
    ({"raw": b"<html>not json</html>"}, "Ollama's reply to /api/chat is not JSON"),
    ({"redirect_to": "/elsewhere"}, "Ollama answered HTTP 307 to /api/chat"),
])
def test_incomplete_or_failed_ollama_replies_fail_closed(ollama, attack_report, change, problem):
    backend = local_backend(LocalSettings(url=ollama.url))
    for name, value in change.items():
        setattr(ollama, name, value)  # setattr(obj, "x", v) is obj.x = v with the name in a variable
    result = ask_assistant(attack_report, backend)
    assert (result.status, result.answer) == ("failed", {})
    assert result.problems[0].startswith(f"the backend failed: {problem}")
    assert "/elsewhere" not in ollama.paths()  # a redirect is never followed


def test_ollama_requests_never_go_through_a_proxy(ollama, attack_report, monkeypatch):
    proxy = FakeOllama()  # plays a proxy server: it records what reaches it
    try:
        for name in ("HTTP_PROXY", "http_proxy"):
            monkeypatch.setenv(name, proxy.url)
        for name in ("NO_PROXY", "no_proxy"):
            monkeypatch.delenv(name, raising=False)
        # Without our settings, urllib sends a request for 127.0.0.1 through that proxy:
        urllib.request.build_opener().open(ollama.url + "/api/tags", timeout=10).close()
        assert len(proxy.requests) == 1
        result = ask_assistant(attack_report, local_backend(LocalSettings(url=ollama.url)))
        assert result.status == "passed" and len(proxy.requests) == 1  # nothing more reached the proxy
        assert ollama.paths() == ["/api/tags", "/api/chat"]
    finally:  # finally: runs even if an assert above failed
        proxy.close()


def test_the_ollama_url_must_be_this_computer():
    with pytest.raises(ValueError, match="only this computer is allowed"):
        OllamaBackend(LocalSettings(url="http://10.0.0.5:11434"))


# ---------------------------------------------------------------- the external backend


def test_the_external_backend_is_off_by_default():
    for settings in (load_settings(), AssistantSettings()):
        with pytest.raises(PermissionError, match="the external backend is off"):
            get_backend("external", settings, [INJECTION_PATH])


def test_the_external_backend_accepts_only_public_dataset_files(public_path, tmp_path):
    assert ExternalBackend(ENABLED, [public_path], client=FakeClient()).public_sources == {PUBLIC_FILE}
    copy_of_public = tmp_path / "copy.evtx"
    shutil.copyfile(public_path, copy_of_public)  # the same bytes under another name: still public
    assert verify_public_files([copy_of_public]) == {"copy.evtx"}

    renamed_log = tmp_path / PUBLIC_FILE  # a non-public log under a public file's name
    shutil.copyfile(INJECTION_PATH, renamed_log)
    for files in ([INJECTION_PATH], [renamed_log], [public_path, INJECTION_PATH], [tmp_path / "missing.evtx"]):
        with pytest.raises(PermissionError, match="is not one of the public sample datasets"):
            ExternalBackend(ENABLED, files, client=FakeClient())
    with pytest.raises(PermissionError, match="no input files"):
        ExternalBackend(ENABLED, [], client=FakeClient())


def test_the_external_backend_sends_one_checked_request(public_path):
    report = reports_for(public_path)[PUBLIC_INCIDENT]
    client = FakeClient()
    backend = ExternalBackend(ENABLED, [public_path], client=client)
    with pytest.raises(PermissionError, match="explicit authorisation"):
        ask_assistant(report, backend)
    assert client.requests == []

    result = ask_assistant(report, backend, allow_external=True)
    assert result.status == "passed" and result.prompt_facts["backend_local"] is False
    assert result.backend.startswith("external anthropic claude-opus-5-5 (external service")
    [sent] = client.requests  # exactly one request
    assert (sent["model"], sent["max_tokens"]) == ("claude-opus-5-5", 16000)
    assert sent["output_config"] == {"format": {"type": "json_schema", "schema": relaxed_schema()}}
    assert sent["system"].startswith("You are a SOC investigation assistant")
    assert [message["role"] for message in sent["messages"]] == ["user"] and "tools" not in sent
    hosts = [endpoint["host"] for endpoint in report["endpoints"] if endpoint["host"]]
    assert hosts and not any(host in json.dumps(sent) for host in hosts)  # pseudonyms only


def test_the_external_backend_refuses_reports_from_other_files(public_path, attack_report):
    client = FakeClient()
    backend = ExternalBackend(ENABLED, [public_path], client=client)
    with pytest.raises(PermissionError, match=f"not verified: {INJECTION_PATH.name}"):
        ask_assistant(attack_report, backend, allow_external=True)
    assert client.requests == []


def test_a_fooled_external_model_changes_nothing(public_path):
    report = reports_for(public_path)[PUBLIC_INCIDENT]
    backend = ExternalBackend(ENABLED, [public_path], client=FakeClient(answer=json.dumps(FOOLED_ANSWER)))
    result = ask_assistant(report, backend, allow_external=True)
    assert result.status == "flagged" and result.engine == engine_result(report)
    assert 'the answer tried to set "priority"' in " | ".join(result.problems)


@pytest.mark.parametrize(("client", "problem"), [
    (FakeClient(stop_reason="refusal"), "the model refused to answer"),
    (FakeClient(stop_reason="max_tokens"), "the answer hit external.max_answer_tokens and was cut off"),
    (FakeClient(stop_reason="pause_turn"), "the model stopped early (stop_reason pause_turn)"),
    (FakeClient(text=False), "the reply holds no answer text"),
    (FakeClient(error=AuthenticationError("invalid x-api-key")),
     "the anthropic API call failed (HTTP 401, AuthenticationError)"),
    (FakeClient(error=ConnectionError("no network")), "the anthropic API call failed (ConnectionError)"),
])
def test_external_failures_are_reported_not_raised(public_path, client, problem):
    report = reports_for(public_path)[PUBLIC_INCIDENT]
    result = ask_assistant(report, ExternalBackend(ENABLED, [public_path], client=client), allow_external=True)
    assert (result.status, result.answer) == ("failed", {})
    assert result.problems == [f"the backend failed: {problem}"]
    assert "invalid x-api-key" not in json.dumps(result.to_dict())  # the SDK's own text is not copied


def test_the_anthropic_package_is_needed_only_to_send(public_path, monkeypatch):
    monkeypatch.setitem(sys.modules, "anthropic", None)  # None in sys.modules: "import anthropic" fails
    backend = ExternalBackend(ENABLED, [public_path])  # no client yet: nothing is imported
    result = ask_assistant(reports_for(public_path)[PUBLIC_INCIDENT], backend, allow_external=True)
    assert result.problems == ["the backend failed: the anthropic package is not installed (install it only "
                               "with approval: pip install anthropic)"]


# ---------------------------------------------------------------- command line


def test_cli_uses_the_local_model_or_its_labelled_fallback(ollama, closed_url, tmp_path, capsys):
    config = write_settings(tmp_path, f"local:\n  url: {ollama.url}\n")
    assert cli.main([str(INJECTION_PATH), "--backend", "ollama", "--config", str(config), "--json",
                     "--incident", ATTACK_ID]) == 0
    output = capsys.readouterr()
    assert "backend: ollama llama3.2:3b (local language model" in output.err
    assert json.loads(output.out)["status"] == "passed"

    config = write_settings(tmp_path, f"local:\n  url: {closed_url}\n")
    assert cli.main([str(INJECTION_PATH), "--backend", "ollama", "--config", str(config), "--json",
                     "--incident", ATTACK_ID]) == 0
    assert "FALLBACK, because Ollama does not answer" in capsys.readouterr().err
    assert cli.main([str(INJECTION_PATH), "--backend", "ollama", "--config", str(config), "--no-fallback"]) == 1
    assert f"error: Ollama does not answer at {closed_url}" in capsys.readouterr().err


def test_cli_external_backend_needs_the_switch_and_public_files(public_path, tmp_path, capsys, monkeypatch):
    clients = []

    def make_client():  # replaces external._make_client: a fake client instead of the real SDK
        clients.append(FakeClient())
        return clients[-1]

    monkeypatch.setattr(external, "_make_client", make_client)
    enabled = write_settings(tmp_path, "external:\n  enabled: true\n")
    baseline = tmp_path / "baseline.json"
    baseline.write_text("{}", encoding="utf-8")
    refused = [
        ([str(public_path), "--backend", "external"], "the external backend is off"),
        ([str(INJECTION_PATH), "--backend", "external", "--config", str(enabled)],
         "is not one of the public sample datasets"),
        ([str(public_path), "--backend", "external", "--config", str(enabled), "--baseline", str(baseline)],
         "--baseline cannot be used with the external backend"),
    ]
    for argv, problem in refused:
        assert cli.main(argv) == 1
        assert problem in capsys.readouterr().err
    assert clients == []  # nothing was ever sent

    assert cli.main([str(public_path), "--backend", "external", "--config", str(enabled), "--json"]) == 0
    output = capsys.readouterr()
    assert "external: 1 verified public dataset file(s)" in output.err
    assert json.loads(output.out)["status"] == "passed" and len(clients[0].requests) == 1

    assert cli.main([str(INJECTION_PATH), "--backend", "external", "--show-prompt"]) == 0  # sends nothing
    assert len(clients) == 1


# ---------------------------------------------------------------- no command execution


COMMAND_MODULES = {"subprocess", "os", "shutil", "ctypes", "winreg", "multiprocessing", "pty", "socket",
                   "importlib", "webbrowser", "smtplib", "ftplib", "http", "requests", "httpx"}
NETWORK_MODULES = {"urllib.request": "ollama.py", "anthropic": "external.py"}  # the only two that reach out
BUILT_INS = {"eval", "exec", "compile", "__import__", "breakpoint"}


def test_the_assistant_cannot_run_commands_and_only_two_modules_reach_the_network():
    for path in sorted(PACKAGE_DIR.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))  # ast: the code as a tree, without running it
        for node in ast.walk(tree):
            modules = []
            if isinstance(node, ast.Import):
                modules = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):  # "from urllib import request" imports urllib.request
                modules = [node.module or ""] + [f"{node.module}.{alias.name}" for alias in node.names]
            for module in modules:
                assert module.split(".")[0] not in COMMAND_MODULES, f"{path.name} imports {module}"
                for network_module, allowed_in in NETWORK_MODULES.items():
                    if module == network_module or module.startswith(network_module + "."):
                        assert path.name == allowed_in, f"{path.name} imports {module}"
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                assert node.func.id not in BUILT_INS, f"{path.name} line {node.lineno} calls {node.func.id}"
