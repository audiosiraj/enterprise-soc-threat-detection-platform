"""Entry file for the PUBLIC hosted demo on Streamlit Community Cloud (main file: streamlit_app.py).

Community Cloud runs this file from the repository root and reads requirements.txt and
.streamlit/config.toml from here. The demo itself is detection-engine/streamlit_demo.py:
- only the pinned public datasets, downloaded on first start and kept only if their SHA-256
  matches;
- a "Demo data" banner on every page;
- no lab, synthetic or private logs, and no files from outside.

The local dashboard does not use this file: run python -m soc_engine.dashboard from
detection-engine/ (localhost only, its own .streamlit/config.toml).

Local try-out of the hosted version, from the repository root:
    .venv\\Scripts\\python.exe -m streamlit run streamlit_app.py --server.address localhost
"""

import runpy  # runs another Python file as a script, the way "python file.py" would
from pathlib import Path

DEMO_PATH = Path(__file__).resolve().parent / "detection-engine" / "streamlit_demo.py"

# Streamlit runs this file again on every page load; the demo file then runs the read-only app.
runpy.run_path(str(DEMO_PATH), run_name="__main__")
