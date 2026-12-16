"""The generated Wazuh and Sigma register (test-results/wazuh-sigma-register.md)."""

import pytest

from soc_engine.datasets import MANIFEST
from soc_engine.rulesets.register import (
    REGISTER_PATH,
    SIGMA_EXPECTED_ON_PUBLIC_DATASETS,
    WAZUH_EXPECTED_ON_PUBLIC_DATASETS,
    render_register,
    sigma_public_results,
    wazuh_public_results,
    wazuh_tree,
)
from soc_engine.rulesets.sigma import load_sigma_rules


def test_expectations_name_real_files():
    names = {item.local_path.name for item in MANIFEST}
    assert set(WAZUH_EXPECTED_ON_PUBLIC_DATASETS) <= names
    assert set(SIGMA_EXPECTED_ON_PUBLIC_DATASETS) <= names


def test_register_file_is_up_to_date(dataset_file):
    for item in MANIFEST:
        dataset_file(item.local_path.name)  # skips this test if a dataset is not downloaded
    try:
        tree, custom = wazuh_tree()
    except FileNotFoundError as error:
        pytest.skip(str(error))
    collection = load_sigma_rules()

    expected = render_register(custom, collection, wazuh_public_results(tree), sigma_public_results(collection))

    assert REGISTER_PATH.read_text(encoding="utf-8") == expected, (
        "register is stale: run python -m soc_engine.rulesets.register"
    )
    assert "DOES NOT MATCH" not in expected
    assert expected.count("Pending lab validation") >= 35  # every Wazuh and Sigma rule row not yet lab-validated
