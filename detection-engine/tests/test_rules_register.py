"""The generated detection register (test-results/detection-register.md)."""

from collections import Counter

from soc_engine.datasets import MANIFEST
from soc_engine.rules import ALL_RULES
from soc_engine.rules.register import (
    EXPECTED_ON_PUBLIC_DATASETS,
    REGISTER_PATH,
    dataset_results,
    render_register,
)

PART_10_LABELS = (
    "Rule ID", "Data source", "Event ID", "Condition", "Threshold", "MITRE ATT&CK",
    "Expected result", "Actual result", "False-positive considerations", "Validation evidence",
)


def test_register_lists_every_rule_with_every_part10_field():
    text = render_register(ALL_RULES, {rule.rule_id: Counter() for rule in ALL_RULES})

    for rule in ALL_RULES:
        section = text.split(f"## {rule.rule_id}:")[1].split("\n## ")[0]
        for label in PART_10_LABELS:
            assert f"| {label} |" in section, f"{rule.rule_id}: no {label}"


def test_expected_results_name_real_rules_and_files():
    rule_ids = {rule.rule_id for rule in ALL_RULES}
    file_names = {item.local_path.name for item in MANIFEST}

    for rule_id, files in EXPECTED_ON_PUBLIC_DATASETS.items():
        assert rule_id in rule_ids
        assert set(files) <= file_names  # <= on sets means "is a subset of"


def test_register_file_is_up_to_date(dataset_file):
    for item in MANIFEST:
        dataset_file(item.local_path.name)  # skips this test if a dataset is not downloaded

    expected = render_register(ALL_RULES, dataset_results())

    assert REGISTER_PATH.read_text(encoding="utf-8") == expected, (
        "register is stale: run python -m soc_engine.rules.register"
    )
