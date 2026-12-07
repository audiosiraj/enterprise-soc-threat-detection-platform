"""Shared test helpers. pytest loads this file automatically before running the tests."""

from pathlib import Path

import pytest

from soc_engine.datasets import MANIFEST
from soc_engine.parser.normaliser import normalise
from soc_engine.parser.readers import parse_event_xml

FIXTURES_DIR = Path(__file__).parent / "fixtures"


# A fixture is something a test asks for by naming it as a parameter; pytest supplies it.
@pytest.fixture
def fixtures_dir() -> Path:
    return FIXTURES_DIR


@pytest.fixture
def xml_event():
    """Return a function that loads one fixture XML file as a NormalisedEvent."""

    def load(file_name: str):
        text = (FIXTURES_DIR / file_name).read_text(encoding="utf-8")
        return normalise(parse_event_xml(text, file_name))

    return load


@pytest.fixture
def dataset_file():
    """Return a function that finds a downloaded public dataset file.

    If the file has not been downloaded, the test is skipped with a clear reason
    (run: python -m soc_engine.datasets).
    """

    def find(file_name: str) -> Path:
        for item in MANIFEST:
            if item.local_path.name == file_name:
                if not item.local_path.is_file():
                    pytest.skip(f"{file_name} not downloaded: run python -m soc_engine.datasets")
                return item.local_path
        raise KeyError(f"{file_name} is not in the dataset manifest")

    return find
