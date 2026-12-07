"""Settings of the real backends, from config/assistant.yml. No secrets live in that file.

  local:     Ollama on this computer (http://127.0.0.1:11434 by default)
  external:  an external service, OFF unless "enabled: true". Even then it only ever sees the
             public sample datasets (external.py checks the SHA-256 of every input file).
The external service's credentials never go in the file: the Anthropic SDK finds them itself
(an `ant auth login` profile or the ANTHROPIC_API_KEY environment variable).
A missing file means the defaults below, so the external backend stays off.
"""

import ipaddress
from dataclasses import dataclass, field, fields
from pathlib import Path
from urllib.parse import urlsplit

import yaml

DEFAULT_SETTINGS_PATH = Path(__file__).resolve().parents[2] / "config" / "assistant.yml"
PROVIDERS = ("anthropic",)


@dataclass(frozen=True)
class LocalSettings:
    """Ollama on this computer."""

    url: str = "http://127.0.0.1:11434"
    model: str = "llama3.2:3b"
    context_tokens: int = 16384  # sent as num_ctx; Ollama's default (4096) is too small
    max_answer_tokens: int = 4096  # sent as num_predict
    timeout_seconds: int = 600
    fallback_to_mock: bool = True  # Ollama not running: the test double answers, labelled


@dataclass(frozen=True)
class ExternalSettings:
    """A model run by an external service. Off unless enabled is true."""

    enabled: bool = False
    provider: str = "anthropic"
    model: str = "claude-opus-5-5"
    max_answer_tokens: int = 16000


@dataclass(frozen=True)
class AssistantSettings:
    # field(default_factory=...): every AssistantSettings gets its own default object
    local: LocalSettings = field(default_factory=LocalSettings)
    external: ExternalSettings = field(default_factory=ExternalSettings)


def load_settings(path: str | Path = DEFAULT_SETTINGS_PATH) -> AssistantSettings:
    """Read and check the settings file. Raises ValueError saying what is wrong."""
    path = Path(path)
    if not path.is_file():
        return AssistantSettings()
    try:
        with path.open(encoding="utf-8") as handle:
            data = yaml.safe_load(handle) or {}  # safe_load: plain data only, never Python objects
    except yaml.YAMLError as error:
        raise ValueError(f"{path.name}: not valid YAML: {error}") from error
    if not isinstance(data, dict) or set(data) - {"local", "external"}:
        raise ValueError(f"{path.name}: expected the sections local and external only")

    local = _section(path.name, "local", data.get("local"), LocalSettings)
    external = _section(path.name, "external", data.get("external"), ExternalSettings)
    check_loopback_url(local.url)
    if external.provider not in PROVIDERS:
        raise ValueError(f"{path.name}: external.provider must be one of {', '.join(PROVIDERS)}")
    return AssistantSettings(local, external)


def _section(file_name: str, name: str, values: object, kind: type):
    """One section as a settings object. Every value must have the type of its default."""
    if values is None:
        return kind()
    if not isinstance(values, dict):
        raise ValueError(f"{file_name}: {name} must hold settings as 'key: value' lines")
    defaults = kind()
    known = [item.name for item in fields(kind)]  # fields(): the dataclass's declared fields
    unknown = sorted(set(values) - set(known))
    if unknown:
        raise ValueError(f"{file_name}: {name}: unknown setting(s): {', '.join(unknown)}")
    for key, value in values.items():
        expected = type(getattr(defaults, key))
        # type(...) is, not isinstance: in Python True is also an int, and "enabled: 1" is no yes
        if type(value) is not expected:
            raise ValueError(f"{file_name}: {name}.{key} must be a {expected.__name__}")
        if (expected is int and value <= 0) or (expected is str and not value.strip()):
            raise ValueError(f"{file_name}: {name}.{key} must not be empty or zero")
    return kind(**values)  # **values: the dict's entries as keyword arguments


def check_loopback_url(url: str) -> str:
    """The URL without a trailing slash, if it points at this computer. Otherwise ValueError.

    The local backend promises that the prompt never leaves this computer, so the address of any
    other machine is refused (even one in the lab), as is a URL with a user name, path or query.
    """
    parts = urlsplit(url)
    try:
        parts.port  # a port that is not a number raises ValueError here
    except ValueError:
        raise ValueError(f"local.url {url!r}: the port is not a number") from None
    if (parts.scheme != "http" or parts.username or parts.password or parts.path not in ("", "/")
            or parts.query or parts.fragment or not parts.hostname):
        raise ValueError(f"local.url {url!r}: expected http://127.0.0.1:PORT")
    host = parts.hostname
    if host != "localhost":
        try:
            loopback = ipaddress.ip_address(host).is_loopback
        except ValueError:  # a host name, not an address
            loopback = False
        if not loopback:
            raise ValueError(f"local.url {url!r}: only this computer is allowed (127.0.0.1, ::1 or localhost); "
                             "the local backend never sends the prompt to another machine")
    return url.rstrip("/")
