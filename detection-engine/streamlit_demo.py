"""Entry file for the hosted dashboard demo (for example Streamlit Community Cloud). Not deployed.

It runs the normal read-only dashboard (soc_engine/dashboard/app.py) in demo mode:
- only the pinned public dataset files (EVTX-ATTACK-SAMPLES, OTRF), downloaded here on first
  start and kept only if their SHA-256 matches the manifest;
- no synthetic samples, no files from the command line, no lab or private logs;
- a "Demo data" banner on the page.

The download lives here, outside the dashboard package, because the dashboard package itself
may not open network connections (tests/test_dashboard.py checks that).

Local try-out, from detection-engine/:
    ..\\.venv\\Scripts\\python.exe -m streamlit run streamlit_demo.py --server.address localhost
"""

import os
import runpy  # runs another Python file as a script, the way "python file.py" would
import sys
from collections.abc import Callable, Iterable
from pathlib import Path

ENGINE_DIR = Path(__file__).resolve().parent
APP_PATH = ENGINE_DIR / "soc_engine" / "dashboard" / "app.py"
sys.path.insert(0, str(ENGINE_DIR))  # a hosted demo can import soc_engine without installing it

import streamlit as st  # noqa: E402  (imports after the path change above)

from soc_engine.dashboard import data  # noqa: E402
from soc_engine.datasets import MANIFEST, DatasetFile, download, is_valid  # noqa: E402


def download_missing(
    items: Iterable[DatasetFile],
    fetch: Callable[[DatasetFile], None] = download,
    present: Callable[[DatasetFile], bool] = is_valid,
) -> list[str]:
    """Download every file not yet present with the right hash. Returns one line per failure.

    fetch and present are parameters so the tests can replace the network with fakes.
    """
    problems = []
    for item in items:
        if present(item):
            continue
        try:
            fetch(item)  # checks the SHA-256 and keeps the file only if it matches
        except (OSError, ValueError) as error:
            problems.append(f"{item.local_path.name}: {error}")
    return problems


# st.cache_resource runs the function once per server process, not on every page reload.
@st.cache_resource(show_spinner=False)
def prepare_public_datasets() -> list[str]:
    return download_missing(MANIFEST)


def main() -> None:
    os.environ[data.DEMO_VARIABLE] = "1"
    os.environ.pop(data.FILES_VARIABLE, None)  # the demo never shows files given from outside
    prepare_public_datasets()  # a failed file is simply not offered; the app lists what is present
    runpy.run_path(str(APP_PATH), run_name="__main__")


if __name__ == "__main__":  # Streamlit runs this file as __main__ on every page load
    main()
