"""An optional external model (Anthropic's Claude API). OFF by default; public sample data only.

The prompt leaves this computer, so every one of these must hold before anything is sent:
  1. config/assistant.yml says "enabled: true" under external (false by default);
  2. the analyst chose it (--backend external) and used no baseline file;
  3. every input file is, byte for byte, one of the public dataset files listed in
     soc_engine/datasets.py. The check is on the SHA-256, so a lab log renamed to a public
     file's name still fails;
  4. ask_assistant() gets allow_external=True, and every source file the report names is one of
     the verified files (check_allowed in backends.py).
The prompt is still pseudonymised, and the answer still goes through every check in answer.py.
These checks stop mistakes. They cannot stop someone who edits this code.
Credentials: the Anthropic SDK finds them itself (`ant auth login` or ANTHROPIC_API_KEY); this
code never reads or stores them. The anthropic package is imported only when this backend
sends a request, so the rest of the engine and its tests do not need it.
"""

from collections.abc import Iterable
from pathlib import Path

from soc_engine.assistant.backends import BackendError
from soc_engine.assistant.schema import relaxed_schema
from soc_engine.assistant.settings import ExternalSettings
from soc_engine.datasets import MANIFEST, sha256_of


def verify_public_files(files: Iterable[str | Path]) -> frozenset[str]:
    """The names of the files, if every one is byte for byte a public dataset file.

    Raises PermissionError otherwise. A frozenset is a set that cannot be changed later.
    """
    public = {item.sha256 for item in MANIFEST}
    names = set()
    for file_name in files:
        path = Path(file_name)
        if not path.is_file() or sha256_of(path) not in public:
            raise PermissionError(
                f"{path.name} is not one of the public sample datasets (its SHA-256 is not in "
                "soc_engine/datasets.py): the external backend never sees any other logs")
        names.add(path.name)
    if not names:
        raise PermissionError("no input files: the external backend needs public dataset files")
    return frozenset(names)


class ExternalBackend:
    """A model run by an external service: the pseudonymised prompt leaves this computer."""

    local = False

    def __init__(self, settings: ExternalSettings, files: Iterable[str | Path], client=None):
        if not settings.enabled:
            raise PermissionError(
                "the external backend is off: set 'enabled: true' under external: in config/assistant.yml "
                "to switch it on (and it only ever accepts the public sample datasets)")
        self.settings = settings
        self.public_sources = verify_public_files(files)  # check_allowed() compares the reports with these
        self.client = client  # None: made from the anthropic package when the first request is sent
        self.name = "external"
        self.description = (f"external {settings.provider} {settings.model} (external service: the "
                            "pseudonymised prompt leaves this computer)")

    def complete(self, system: str, user: str) -> str:
        if self.client is None:
            self.client = _make_client()
        try:
            # A stream suits long answers; get_final_message() waits for the whole answer.
            with self.client.messages.stream(
                model=self.settings.model,
                max_tokens=self.settings.max_answer_tokens,
                system=system,
                messages=[{"role": "user", "content": user}],
                output_config={"format": {"type": "json_schema", "schema": relaxed_schema()}},
            ) as stream:
                message = stream.get_final_message()
        except Exception as error:  # the SDK's errors; its classes are not imported at the top
            status = getattr(error, "status_code", None)  # the SDK's HTTP errors carry the status
            detail = f"HTTP {status}, " if isinstance(status, int) else ""
            raise BackendError(f"the {self.settings.provider} API call failed "
                               f"({detail}{type(error).__name__})") from None
        if message.stop_reason == "refusal":
            raise BackendError("the model refused to answer")
        if message.stop_reason == "max_tokens":
            raise BackendError("the answer hit external.max_answer_tokens and was cut off")
        if message.stop_reason != "end_turn":
            raise BackendError(f"the model stopped early (stop_reason {message.stop_reason})")
        texts = [block.text for block in message.content if block.type == "text"]  # skips thinking blocks
        if not texts:
            raise BackendError("the reply holds no answer text")
        return "".join(texts)


def _make_client():
    """An Anthropic API client. The SDK finds the credentials itself."""
    try:
        import anthropic  # imported here, not at the top: only this backend needs the package
    except ImportError:
        raise BackendError("the anthropic package is not installed (install it only with approval: "
                           "pip install anthropic)") from None
    try:
        return anthropic.Anthropic()
    except Exception as error:  # e.g. no credentials found
        raise BackendError(f"the Anthropic client could not start ({type(error).__name__}): sign in with "
                           "'ant auth login' or set ANTHROPIC_API_KEY") from None
