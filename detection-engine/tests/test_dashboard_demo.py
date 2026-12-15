"""Demo mode of the dashboard, for a free hosted demo (streamlit_demo.py). Nothing is deployed.

Demo mode must show public datasets only, carry a "Demo data" banner, and keep the dashboard
read-only. Downloads happen only in the entry file, never in the dashboard package.
"""

import importlib.util  # loads a Python file that is not in a package
import os
import tomllib
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from soc_engine.dashboard import data
from soc_engine.datasets import MANIFEST

ENGINE_DIR = Path(__file__).resolve().parents[1]
APP_PATH = ENGINE_DIR / "soc_engine" / "dashboard" / "app.py"
DEMO_PATH = ENGINE_DIR / "streamlit_demo.py"


def load_demo_module():
    spec = importlib.util.spec_from_file_location("streamlit_demo", DEMO_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def downloaded_labels() -> list[str]:
    return [f"Public dataset: {item.local_path.name}" for item in MANIFEST if item.local_path.is_file()]


def run_app() -> AppTest:
    app = AppTest.from_file(str(APP_PATH), default_timeout=120)
    app.run()
    assert not app.exception, [item.value for item in app.exception]
    return app


def test_demo_mode_is_off_unless_set_to_1(monkeypatch):
    monkeypatch.delenv(data.DEMO_VARIABLE, raising=False)
    assert not data.demo_mode()
    monkeypatch.setenv(data.DEMO_VARIABLE, "0")
    assert not data.demo_mode()
    monkeypatch.setenv(data.DEMO_VARIABLE, "1")
    assert data.demo_mode()


def test_demo_mode_offers_public_datasets_only(monkeypatch, tmp_path):
    monkeypatch.setenv(data.DEMO_VARIABLE, "1")
    monkeypatch.setenv(data.FILES_VARIABLE, str(tmp_path / "lab-security.evtx"))  # must be ignored

    labels = [dataset.label for dataset in data.available_datasets()]
    passed_in = [dataset.label for dataset in data.available_datasets([tmp_path / "private.evtx"])]

    assert labels == passed_in == downloaded_labels()
    assert not any(sample.label in labels for sample in data.SAMPLES)


def test_the_demo_page_shows_the_banner_and_only_public_data(monkeypatch):
    if not downloaded_labels():
        pytest.skip("no public dataset downloaded: run python -m soc_engine.datasets")
    monkeypatch.setenv(data.DEMO_VARIABLE, "1")
    monkeypatch.delenv(data.FILES_VARIABLE, raising=False)

    app = run_app()

    assert any(warning.value.startswith("Demo data.") for warning in app.warning)
    assert app.selectbox(key="dataset").options == downloaded_labels()


def test_the_demo_page_without_datasets_says_so_and_stops(monkeypatch):
    monkeypatch.setenv(data.DEMO_VARIABLE, "1")
    monkeypatch.setattr(data, "MANIFEST", ())  # as before the first download has finished

    app = run_app()

    assert app.error[0].value.startswith("No public dataset files are available yet.")
    assert not app.selectbox


def test_the_local_dashboard_has_no_demo_banner(monkeypatch):
    monkeypatch.delenv(data.DEMO_VARIABLE, raising=False)
    monkeypatch.delenv(data.FILES_VARIABLE, raising=False)

    app = run_app()

    assert not any(warning.value.startswith("Demo data.") for warning in app.warning)


def test_download_missing_fetches_only_absent_files_and_reports_failures():
    demo = load_demo_module()
    present, absent, broken = MANIFEST[0], MANIFEST[1], MANIFEST[2]
    fetched = []

    def fake_fetch(item):
        if item is broken:
            raise ValueError("SHA-256 mismatch")
        fetched.append(item)

    problems = demo.download_missing([present, absent, broken], fetch=fake_fetch,
                                     present=lambda item: item is present)

    assert fetched == [absent]
    assert problems == [f"{broken.local_path.name}: SHA-256 mismatch"]


def test_the_entry_file_turns_on_demo_mode_and_runs_the_read_only_app(monkeypatch):
    demo = load_demo_module()
    ran = []
    monkeypatch.setenv(data.DEMO_VARIABLE, "0")  # monkeypatch restores both variables afterwards
    monkeypatch.setenv(data.FILES_VARIABLE, "lab-security.evtx")
    monkeypatch.setattr(demo, "prepare_public_datasets", lambda: [])
    monkeypatch.setattr(demo.runpy, "run_path", lambda path, run_name: ran.append((path, run_name)))

    demo.main()

    assert data.demo_mode()
    assert data.FILES_VARIABLE not in os.environ
    assert ran == [(str(APP_PATH), "__main__")]
    assert DEMO_PATH.parent == ENGINE_DIR  # outside soc_engine/dashboard, which may not download


def test_demo_requirements_use_the_project_pins():
    project = tomllib.loads((ENGINE_DIR / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    pins = set(project["dependencies"]) | set(project["optional-dependencies"]["dashboard"])
    lines = (ENGINE_DIR / "requirements.txt").read_text(encoding="utf-8").splitlines()
    requirements = {line.strip() for line in lines if line.strip() and not line.startswith("#")}

    assert requirements == pins
