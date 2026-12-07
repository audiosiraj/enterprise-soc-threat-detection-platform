"""Regenerate the committed ATT&CK files: python -m soc_engine.mitre.build [--bundle PATH]

Run from detection-engine/ after downloading the pinned bundle (python -m soc_engine.datasets).
1. Checks the bundle's SHA-256 against the pin in soc_engine.datasets.
2. Writes mitre-attack/attack-subset.json: every tactic, the techniques the Python rules map and
   their parents. It fails if a rule maps an unknown, revoked or deprecated technique.
3. Checks every Python, Wazuh and Sigma mapping against it (coverage.check_all).
4. Writes mitre-attack/coverage-layer.json, the Navigator coverage layer.

tests/test_mitre.py fails when either committed file differs from what this module generates.
"""

import argparse
import sys
from pathlib import Path

from soc_engine.datasets import ATTACK_BUNDLE, SOURCES, sha256_of
from soc_engine.mitre.attack import SUBSET_PATH, catalogue_from_subset, extract_subset, read_bundle, subset_json
from soc_engine.mitre.coverage import all_rule_tags, check_all, detection_coverage
from soc_engine.mitre.navigator import COVERAGE_LAYER_PATH, coverage_layer, layer_json, validate_layer
from soc_engine.rules import ALL_RULES


def bundle_source() -> dict[str, str]:
    repository, commit, licence = SOURCES[ATTACK_BUNDLE.source]
    return {
        "repository": repository,
        "commit": commit,
        "path": ATTACK_BUNDLE.repo_path,
        "sha256": ATTACK_BUNDLE.sha256,
        "licence": licence,
    }


def rule_techniques() -> list[str]:
    """Every technique a Python rule can map, each once, in rule order."""
    return list(dict.fromkeys(technique for rule in ALL_RULES for technique in rule.mitre))


def build_subset(bundle_path: Path) -> dict:
    actual = sha256_of(bundle_path)
    if actual != ATTACK_BUNDLE.sha256:
        raise ValueError(f"{bundle_path.name}: SHA-256 {actual} does not match the pin {ATTACK_BUNDLE.sha256}")
    return extract_subset(read_bundle(bundle_path), rule_techniques(), bundle_source())


def main(argv: list[str] | None = None) -> int:
    arg_parser = argparse.ArgumentParser(
        prog="python -m soc_engine.mitre.build",
        description="Regenerate mitre-attack/attack-subset.json and coverage-layer.json.",
    )
    arg_parser.add_argument("--bundle", type=Path, default=ATTACK_BUNDLE.local_path,
                            help="the pinned ATT&CK bundle (default: the downloaded copy)")
    args = arg_parser.parse_args(argv)

    try:
        subset = build_subset(args.bundle)
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        if isinstance(error, FileNotFoundError):
            print("Download it first: python -m soc_engine.datasets", file=sys.stderr)
        return 1
    SUBSET_PATH.write_text(subset_json(subset), encoding="utf-8", newline="\n")
    print(f"wrote {SUBSET_PATH} ({len(subset['techniques'])} techniques, {len(subset['tactics'])} tactics)")

    catalogue = catalogue_from_subset(subset)
    problems = check_all(catalogue)
    if problems:
        print("ATT&CK mapping problems (coverage layer not written):", file=sys.stderr)
        print("\n".join(f"  - {problem}" for problem in problems), file=sys.stderr)
        return 1
    layer = coverage_layer(detection_coverage(all_rule_tags()), catalogue)
    problems = validate_layer(layer, catalogue)
    if problems:
        print("\n".join(f"invalid coverage layer: {problem}" for problem in problems), file=sys.stderr)
        return 1
    COVERAGE_LAYER_PATH.write_text(layer_json(layer), encoding="utf-8", newline="\n")
    print(f"wrote {COVERAGE_LAYER_PATH} ({len(layer['techniques'])} technique entries)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
