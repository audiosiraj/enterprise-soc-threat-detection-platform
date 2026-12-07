"""Start the read-only SOC dashboard: python -m soc_engine.dashboard [FILE...]

Run it from the detection-engine folder, then open http://localhost:8501 on the same computer.
FILE: optional .evtx or OTRF .json/.jsonl/.zip log files from ONE environment, shown next to
the samples and the downloaded public datasets.

The settings below keep the dashboard on this computer: it listens on localhost only, opens no
browser, asks for no e-mail address and sends no usage statistics. They are passed on the
command line, so they hold even when .streamlit/config.toml is not read.
"""

import os
import sys
from pathlib import Path

from streamlit.web import cli as streamlit_cli

from soc_engine.dashboard.data import FILES_VARIABLE

APP = Path(__file__).with_name("app.py")
SAFE_SETTINGS = {
    "server.address": "localhost",  # this computer only, never the network
    "server.headless": "true",  # no browser window and no first-run e-mail prompt
    "server.showEmailPrompt": "false",
    "browser.gatherUsageStats": "false",  # send nothing to Streamlit
    "client.toolbarMode": "viewer",  # no developer options such as Deploy
    "runner.magicEnabled": "false",  # a stray value in app.py is never written to the page
}


def main(argv: list[str] | None = None) -> int:
    files = [Path(name).resolve() for name in (sys.argv[1:] if argv is None else argv)]
    for path in files:
        if not path.is_file():
            print(f"error: no such file: {path}", file=sys.stderr)
            return 1
    if files:
        # app.py runs in this same process, so it reads the file list from this variable.
        os.environ[FILES_VARIABLE] = os.pathsep.join(str(path) for path in files)

    arguments = ["run", str(APP)]
    for name, value in SAFE_SETTINGS.items():
        arguments += [f"--{name}", value]
    print("SOC dashboard (read-only): open http://localhost:8501 on this computer. Stop it with Ctrl+C.")
    return streamlit_cli.main(arguments, prog_name="streamlit")


if __name__ == "__main__":
    sys.exit(main())
