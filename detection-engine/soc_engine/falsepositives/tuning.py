"""Tuning records: each change made to a rule to cut false positives, with its evidence and risk
(config/tuning-records.yml).

A record has:
  id        TR-001
  rule      the rule that was changed
  date      when the decision was made
  problem   the false positive: which benign activity fired, and why
  change    what the rule does now
  evidence  tests ("file.py::test_name") proving the benign case stays quiet. Each must also be
            in the rule's detection-register entry (Rule.tests), whose tests are checked to exist.
  risk      what the change could now miss. Tuning trades detection for less noise; writing the
            risk down is what makes it a reviewed decision instead of an accident.
"""

import re
from dataclasses import dataclass
from datetime import date
from pathlib import Path

import yaml

from soc_engine.rules import ALL_RULES

DEFAULT_TUNING_PATH = Path(__file__).resolve().parents[2] / "config" / "tuning-records.yml"
RECORD_ID = re.compile(r"TR-\d{3,}")
TUNING_FIELDS = ("id", "rule", "date", "problem", "change", "evidence", "risk")
RULES = {rule.rule_id: rule for rule in ALL_RULES}


@dataclass(frozen=True)
class TuningRecord:
    record_id: str
    rule_id: str
    day: date
    problem: str
    change: str
    evidence: tuple[str, ...]
    risk: str


def load_tuning_records(path: str | Path = DEFAULT_TUNING_PATH) -> tuple[TuningRecord, ...]:
    """Read and check the tuning records. Raises ValueError naming the record and the problem."""
    path = Path(path)
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or set(data) != {"records"} or not isinstance(data["records"], list):
        raise ValueError(f"{path.name}: must hold one setting, records (a list)")
    records: list[TuningRecord] = []
    for number, raw in enumerate(data["records"], start=1):
        record = _record(raw, f"{path.name}: record {number}")
        if any(record.record_id == other.record_id for other in records):
            raise ValueError(f"{path.name}: record {number}: id {record.record_id} is used twice")
        records.append(record)
    return tuple(records)


def _record(raw: object, where: str) -> TuningRecord:
    if not isinstance(raw, dict) or set(raw) != set(TUNING_FIELDS):
        raise ValueError(f"{where}: needs exactly these settings: {', '.join(TUNING_FIELDS)}")
    record_id = str(raw["id"])
    if not RECORD_ID.fullmatch(record_id):
        raise ValueError(f"{where}: id {record_id!r} must look like TR-001")
    where = f"{where} ({record_id})"
    rule = RULES.get(str(raw["rule"]))
    if rule is None:
        raise ValueError(f"{where}: unknown rule {raw['rule']}")
    if not isinstance(raw["date"], date):
        raise ValueError(f"{where}: date must be a date (YYYY-MM-DD)")
    texts = {name: " ".join(str(raw[name] or "").split()) for name in ("problem", "change", "risk")}
    for name, text in texts.items():
        if len(text) < 20:
            raise ValueError(f"{where}: {name} must be a sentence or more")
    evidence = raw["evidence"]
    if not isinstance(evidence, list) or not evidence:
        raise ValueError(f"{where}: evidence must list at least one test (file.py::test_name)")
    for test in evidence:
        if test not in rule.tests:
            raise ValueError(f"{where}: {test} is not in {rule.rule_id}'s register entry (Rule.tests)")
    return TuningRecord(record_id, rule.rule_id, raw["date"], texts["problem"], texts["change"],
                        tuple(evidence), texts["risk"])
