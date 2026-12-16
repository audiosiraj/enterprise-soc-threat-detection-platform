"""The rule counts in the portfolio documents match the rule files and the register.

The README and the interview guide quote how many rules exist and which ones are still pending
lab validation. These tests recount from the source files, so the documents cannot drift from
the truth when a rule is added or validated.
"""

import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
RULE_FILE = REPO / "wazuh" / "custom-rules" / "soc_custom_rules.xml"
SIGMA_DIR = REPO / "sigma" / "rules"
REGISTER = REPO / "test-results" / "wazuh-sigma-register.md"
DOCUMENTS = ("README.md", "documentation/interview-prep.md")

# A register row starts with "| <six-digit rule ID> |".
REGISTER_ROW = re.compile(r"^\| (1\d{5}) \|(.*)$", re.MULTILINE)


def custom_rule_ids() -> list[str]:
    return re.findall(r'<rule id="(\d+)"', RULE_FILE.read_text(encoding="utf-8"))


def register_rows() -> dict[str, str]:
    return dict(REGISTER_ROW.findall(REGISTER.read_text(encoding="utf-8")))


def pending_ids() -> list[str]:
    return sorted(rule for rule, row in register_rows().items() if "Lab-validated" not in row)


def rendered_text(name: str) -> str:
    """The document with every run of spaces and line breaks made one space, as Markdown shows it.

    A phrase wrapped across two source lines still reads as one phrase on the page.
    """
    return " ".join((REPO / name).read_text(encoding="utf-8").split())


def as_list(items: list[str]) -> str:
    """'a, b and c': how the documents write a list of rule IDs."""
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


def test_every_custom_rule_is_in_the_register() -> None:
    assert sorted(custom_rule_ids()) == sorted(register_rows())


@pytest.mark.parametrize("name", DOCUMENTS)
def test_documents_quote_the_current_counts(name: str) -> None:
    text = rendered_text(name)
    total = len(custom_rule_ids())
    validated = total - len(pending_ids())
    sigma = len(list(SIGMA_DIR.glob("*.yml")))
    assert f"{validated} of the {total} custom Wazuh rules" in text
    assert f"{sigma} Sigma rules" in text


@pytest.mark.parametrize("name", DOCUMENTS)
def test_documents_list_exactly_the_pending_rules(name: str) -> None:
    text = rendered_text(name)
    pending = pending_ids()
    assert pending, "every rule is lab-validated: update the documents' limitations sections"
    assert as_list(pending) in text


def test_as_list() -> None:
    assert as_list(["1"]) == "1"
    assert as_list(["1", "2", "3"]) == "1, 2 and 3"
