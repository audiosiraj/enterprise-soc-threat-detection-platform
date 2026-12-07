"""Checks of the Sigma rules: the official sigma CLI check, then our evaluator on samples and on
the public datasets. The rules stay "pending lab validation" until Phase 17."""

import re
import shutil
import subprocess
import sys
from collections import Counter
from pathlib import Path

import pytest
from rule_samples import SAMPLES
from sigma.correlations import SigmaCorrelationRule
from sigma.rule import SigmaStatus

from soc_engine.datasets import MANIFEST
from soc_engine.mitre import load_catalogue
from soc_engine.parser import parse_file
from soc_engine.rules import ALL_RULES, run_rules
from soc_engine.rules.accounts import NewAccountMadePrivileged
from soc_engine.rules.authentication import BruteForce, PasswordSpray, SuccessAfterFailures
from soc_engine.rules.network import PortScan
from soc_engine.rulesets.register import NOT_EXPRESSIBLE, SIGMA_EXPECTED_ON_PUBLIC_DATASETS
from soc_engine.rulesets.sigma import (
    SIGMA_RULES_DIR,
    load_sigma_rules,
    python_counterpart,
    run_sigma,
    value_matches,
)

COLLECTION = load_sigma_rules()
BY_TITLE = {rule.title: rule for rule in COLLECTION.rules}


def test_sigma_cli_check_passes_without_issues():
    # The sigma CLI sits next to the Python interpreter in the virtual environment.
    sigma = shutil.which("sigma", path=str(Path(sys.executable).parent))
    if sigma is None:
        pytest.skip("sigma-cli is not installed: pip install -r requirements-dev.txt")
    result = subprocess.run(
        [sigma, "check", "--fail-on-issues", str(SIGMA_RULES_DIR)],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "Found 0 errors, 0 condition errors and 0 issues" in result.stdout


def test_titles_and_ids_are_unique():
    assert len(BY_TITLE) == len(COLLECTION.rules)
    assert len({rule.id for rule in COLLECTION.rules}) == len(COLLECTION.rules)


def test_every_rule_is_experimental_and_pending_lab_validation():
    python_ids = {rule.rule_id for rule in ALL_RULES}
    for rule in COLLECTION.rules:
        assert rule.status == SigmaStatus.EXPERIMENTAL, rule.title
        assert "Pending lab validation (Phase 17)" in rule.description, rule.title
        assert python_counterpart(rule), rule.title
        assert set(python_counterpart(rule)) <= python_ids, rule.title


def test_every_python_rule_has_a_sigma_rule_unless_not_expressible():
    covered = {python_id for rule in COLLECTION.rules for python_id in python_counterpart(rule)}
    for python_rule in ALL_RULES:
        assert (python_rule.rule_id in covered) != (python_rule.rule_id in NOT_EXPRESSIBLE)


def test_technique_tags_are_techniques_we_map():
    known = set(load_catalogue().techniques)  # the Python rules' techniques and their parents
    for rule in COLLECTION.rules:
        for tag in rule.tags:
            if re.fullmatch(r"t\d{4}(\.\d{3})?", tag.name):
                assert tag.name.upper() in known, f"{rule.title}: {tag.name}"


def test_correlations_use_the_python_thresholds():
    def correlation(title) -> SigmaCorrelationRule:
        return BY_TITLE[title]

    brute = correlation("Brute Force - Failed Logons for One Account from One Source")
    assert (brute.timespan.seconds, brute.condition.count) == (300, BruteForce().failures)
    assert BruteForce().window.total_seconds() == 300

    spray = correlation("Password Spray - Failed Logons for Many Accounts from One Source")
    assert (spray.timespan.seconds, spray.condition.count) == (600, PasswordSpray().accounts)
    assert spray.condition.fieldref == "TargetUserName"

    success = correlation("Successful Logon After a Brute-Force Burst")
    assert success.timespan.seconds == SuccessAfterFailures().window.total_seconds()
    burst = success.rules[0].rule  # the building block the success rule waits for
    assert burst.name == "soc_brute_force_burst" and not success.generate
    assert (burst.timespan.seconds, burst.condition.count) == (300, SuccessAfterFailures().failures)
    assert burst.group_by == brute.group_by  # same burst as PY-AUTH-001, which keeps alerting

    scan = correlation("Port Scan - One Source Reaches Many Ports on One Destination")
    assert (scan.timespan.seconds, scan.condition.count) == (60, PortScan().ports)

    new_admin = correlation("New Account Added to a Privileged Group Within an Hour")
    assert new_admin.timespan.seconds == NewAccountMadePrivileged().window.total_seconds()
    assert new_admin.generate  # the group rule keeps alerting on its own (PY-ACCT-001)


@pytest.mark.parametrize("sample", SAMPLES, ids=lambda s: s.name)
def test_sigma_rules_on_the_samples(sample):
    titles = {hit.title for hit in run_sigma(COLLECTION, list(sample.events))}

    if sample.sigma is None:
        assert titles == set()
    else:
        assert sample.sigma in titles


@pytest.mark.parametrize("sample", SAMPLES, ids=lambda s: s.name)
def test_python_rules_agree_with_the_samples(sample):
    # The same samples through the Python engine: all three layers must agree.
    fired = {alert.rule_id for alert in run_rules(list(sample.events))}

    if sample.python is None:
        assert fired == set()
    else:
        assert sample.python in fired


def test_correlations_stay_quiet_below_their_thresholds():
    from builders import failed_logon

    four = [failed_logon(at) for at in range(0, 40, 10)]  # one short of the threshold
    spread = [failed_logon(at) for at in range(0, 500, 100)]  # 5 failures over 400 s > 5 min
    assert run_sigma(COLLECTION, four) == []
    assert run_sigma(COLLECTION, spread) == []


def test_value_matching_is_case_insensitive_and_understands_wildcards():
    rule = BY_TITLE["Script Interpreter or Proxy Binary Makes an Outbound Connection"]
    condition = rule.detection.parsed_condition[0].parsed
    initiated = next(arg for arg in condition.args if getattr(arg, "field", None) == "Initiated")
    assert value_matches(initiated.value, "True")  # older Sysmon versions write "True"
    assert not value_matches(initiated.value, "false")
    assert not value_matches(initiated.value, None)


@pytest.mark.parametrize("file_name", [item.local_path.name for item in MANIFEST])
def test_sigma_on_public_datasets(dataset_file, file_name):
    hits = run_sigma(COLLECTION, list(parse_file(dataset_file(file_name))))

    assert dict(Counter(hit.title for hit in hits)) == SIGMA_EXPECTED_ON_PUBLIC_DATASETS.get(file_name, {})
