"""Item 7 (plan Phase 21): re-run the software-track detections on our own lab logs.

For each lab scenario, on the same evidence, this compares:
- native Wazuh: built-in rules that fired live (from the exported Wazuh alerts)
- custom Wazuh: our rules (100100-100199) that fired live
- the Wazuh model: our offline model of the same rules, run on the endpoint's EVTX export
- Sigma: our Sigma rules on the EVTX export (offline evaluator)
- Python: the engine's rules, then the whole pipeline (correlation, severity, ATT&CK, threat
  intelligence, false-positive review), on the EVTX export and on the events Wazuh forwarded

The raw lab logs never enter the repo. They stay in C:/SOC-Lab/evidence (or the folder named by
SOC_LAB_EVIDENCE), and each file is checked against its pinned SHA-256 before it is read, so the
committed results always describe the same evidence.

Run from detection-engine/ on the host laptop, where the evidence is:
    python -m soc_engine.rulesets.lab
It rewrites ../test-results/lab-detection-comparison.md. tests/test_lab_comparison.py checks the
committed file against a fresh run whenever the evidence is present.
"""

import json
import os
import re
import sys
from collections import Counter
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path

from soc_engine.datasets import sha256_of
from soc_engine.falsepositives import load_allowlist
from soc_engine.live.wazuh import alert_to_raw
from soc_engine.parser import NormalisedEvent, normalise, parse_file
from soc_engine.reports import build_report, investigate
from soc_engine.reports.markdown import safe
from soc_engine.response.planner import plan_response
from soc_engine.response.playbooks import load_playbooks
from soc_engine.rules.engine import run_rules
from soc_engine.rules.register import cell
from soc_engine.rulesets.register import wazuh_tree
from soc_engine.rulesets.sigma import load_sigma_rules, python_counterpart, run_sigma
from soc_engine.rulesets.wazuh import CUSTOM_ID_RANGE, WazuhRule, wazuh_fields
from soc_engine.severity import DEFAULT_ENVIRONMENT_PATH, Environment, load_environment
from soc_engine.threatintel import load_feeds

EVIDENCE_VARIABLE = "SOC_LAB_EVIDENCE"
DEFAULT_EVIDENCE_ROOT = Path("C:/SOC-Lab/evidence")
COMPARISON_PATH = Path(__file__).resolve().parents[3] / "test-results" / "lab-detection-comparison.md"
WAZUH_CUSTOM_RANGE = range(100000, 120001)  # Wazuh's documented range for local rules
NATIVE_LEVEL_SHOWN = 10  # native rules at or above this level count as "native Wazuh flagged it"
PYTHON_ID = re.compile(r"PY-[A-Z]+-\d{3}")
REPORT_TIME = datetime(2026, 12, 16, tzinfo=timezone.utc)  # fixed: the plan does not use it


@dataclass(frozen=True)
class EvidenceFile:
    name: str  # path inside the evidence folder, with forward slashes
    sha256: str


@dataclass(frozen=True)
class LabScenario:
    key: str  # "S1"
    title: str
    report: str  # link from test-results/ to the scenario's report
    logs: tuple[EvidenceFile, ...]  # the endpoint's own EVTX exports (may be empty)
    alerts: EvidenceFile  # the Wazuh alerts exported for the same run


LAB_SCENARIOS = (
    LabScenario(
        "S1", "Brute force (14 Dec)", "../scenarios/brute-force/README.md",
        (EvidenceFile("scenario1/s1-security.evtx",
                      "ac642e95126b201e7cd145ff872e514b955aa181532dca5bee77ca6ff18ef5f0"),),
        EvidenceFile("scenario1/wazuh-alerts.jsonl",
                     "5e7c2e81d8a50b554548aa5e1ba6e9528c34423344948ad0b5752ac08c55820c"),
    ),
    LabScenario(
        "S1-R", "Brute force re-run (15 Dec, no EVTX export)", "../scenarios/brute-force/README.md",
        (),
        EvidenceFile("scenario1-rerun-2026-12-15/wazuh-alerts.jsonl",
                     "9d38e744126b0e339fc02c4d6f90c8406b6cf0e57d7d69321489fdbe2d2e68d3"),
    ),
    LabScenario(
        "S2", "PowerShell", "../scenarios/powershell/README.md",
        (EvidenceFile("scenario2/s2-sysmon.evtx",
                      "16c7a54573cc8da2dab0123c84d520fbdb15b4b587087d161072d59e46b78168"),
         EvidenceFile("scenario2/s2-security.evtx",
                      "07851f48cabc9906ba26a84a3901fdc3b17583ae7fe25ecf9df872c55488c428"),
         EvidenceFile("scenario2/s2-powershell.evtx",
                      "9123f0080726de5cf52ce776d6bb0785882409689d4fec833b28bd32124da67e")),
        EvidenceFile("scenario2/wazuh-alerts.jsonl",
                     "4b5b84d789317113f401b6bff7c15ea2a4012a6740f807e277d7b4d34a5ea7e4"),
    ),
    LabScenario(
        "S3", "Persistence", "../scenarios/persistence/README.md",
        (EvidenceFile("scenario3/s3-security.evtx",
                      "781b6fae761bcea014182d805bf1e4005d76599a2dedc1f82f44255e9da1d983"),
         EvidenceFile("scenario3/s3-sysmon.evtx",
                      "7f4a56f65ec60f9be7a197cd9d10f953b2700cde087ddaf35d0f1ed5acd06dd3"),
         EvidenceFile("scenario3/s3-system.evtx",
                      "fa4f29a2a10bcbaa0bf294db7226936e17171c4ea8f3158979c1ef37a14b73bb")),
        EvidenceFile("scenario3/wazuh-alerts.jsonl",
                     "a158cb659f61eef50d3717da73c4dd882290b48e98d6ef0ef29014df6b3426d7"),
    ),
    LabScenario(
        "S4", "Network", "../scenarios/network-investigation/README.md",
        (EvidenceFile("scenario4/s4-sysmon.evtx",
                      "883d3667e8adfcc9da78c9510b270b8d688fa7dbddf24d98c137d5d37d719afc"),),
        EvidenceFile("scenario4/wazuh-alerts.jsonl",
                     "b21e06284a3660cf9d7887845306423e8efc99f6b4d800fdefcf7a6630690d73"),
    ),
    LabScenario(
        "S5", "Accounts and privilege", "../scenarios/account-monitoring/README.md",
        (EvidenceFile("scenario5/s5-security.evtx",
                      "8f5a0064f7a4fadb48bed563b8e1d189b1d3e816efd2e3a9a2cd11899d490fa4"),),
        EvidenceFile("scenario5/wazuh-alerts.jsonl",
                     "2db932593ee55ac3b479a178284e642f6e2ad7b019fb3e7fa93f9593226a96b9"),
    ),
)

# Why a detection differs between the approaches, decided from the raw events and the scenario
# reports. Keyed by (scenario key, detection, kind); a difference without an entry is shown as
# UNEXPLAINED, and tests/test_lab_comparison.py fails until it is explained.
_S2_CHECK = ("the only connection (Sysmon 3, record 3163: powershell.exe to 10.10.10.10:8000 at "
             "21:17:09 UTC) was a check before the run. It is in the Wazuh export, but s2-sysmon.evtx "
             "holds only Sysmon event 1, from 21:18:36 on")
KNOWN_DIFFERENCES: dict[tuple[str, str, str], str] = {
    ("S1", "100196", "not-in-rule-file"): (
        "A temporary diagnostic rule (\"DIAG 100196: child of 92651\", level 12) used during the run to "
        "find why 100102 never fired. It proved that built-in 92651 (level 0) took every remote 4624 "
        "first, and was removed after the fix (scenario 1 report, fault 2)."),
    ("S2", "PY-NET-002", "python-vs-wazuh"): (
        f"An export gap, not a detection gap: {_S2_CHECK}. Python fired PY-NET-002 on the forwarded "
        "copy of the same event."),
    ("S2", "PY-NET-002", "evtx-vs-forwarded"): f"The same event: {_S2_CHECK}.",
    ("S2", "PY-NET-002", "model-vs-live 100140"): (
        f"The same event: {_S2_CHECK}. The model reads the EVTX export; the live 100140 alert is "
        "correct (scenario 2 report, finding 2)."),
}

# A verdict for every native Wazuh rule at NATIVE_LEVEL_SHOWN or above, keyed by (scenario, rule):
# would an analyst act on it? The tests fail when a native alert at that level has no verdict.
_NO_PARENT = ("Sysmon logged ParentImage as \"-\" for these processes and the alerts carry no parentImage, "
              "so the level-0 child that clears a normal parent ({child}) cannot match")
NATIVE_NOTES: dict[tuple[str, int], str] = {
    ("S1-R", 61618): "False positive: normal svchost.exe starts. " + _NO_PARENT.format(child="61619"),
    ("S1-R", 61634): "False positive: normal backgroundTaskHost.exe starts. " + _NO_PARENT.format(child="61635"),
    ("S1-R", 61638): "False positive: normal dllhost.exe starts. " + _NO_PARENT.format(child="61639"),
    ("S2", 61618): "False positive: normal svchost.exe starts. " + _NO_PARENT.format(child="61619"),
    ("S2", 61634): "False positive: normal backgroundTaskHost.exe starts. " + _NO_PARENT.format(child="61635"),
    ("S2", 61638): "False positive: normal dllhost.exe starts. " + _NO_PARENT.format(child="61639"),
    ("S2", 92057): ("True positive: test T1 (powershell.exe with -EncodedCommand, parent powershell.exe) and "
                    "T1b, on the cmd.exe that carried the same encoded command; in T1b our 100110 fired on "
                    "the PowerShell child as well (scenario 2 report, finding 1)."),
    ("S4", 92058): ("Benign: no test ran it. svchost.exe started `sdbinst.exe -m -bg` itself, most likely "
                    "Windows maintenance; an analyst would still confirm which shim database it installed."),
    ("S5", 60154): ("True positive for a change: test A2's re-test removing Guest from Administrators (4733). "
                    "The built-in rule says \"changed\" for adds and removals alike."),
}

# Limitations that apply to the whole comparison (shown after the per-scenario results).
LIMITATIONS = (
    "The EVTX exports and the Wazuh exports were taken separately, so their time windows differ "
    "by a few minutes; counts are compared as fired / not fired, never as exact numbers.",
    "Wazuh counts one alert per event (its final rule), and a frequency rule can fire again as "
    "more events arrive; the Python rules count one alert per burst. Counts are not comparable "
    "one-to-one.",
    "The Wazuh model is offline and stateless: rules that need earlier events (frequency, "
    "if_matched_sid, same/different field) are only checked live.",
    "win11-ep01's clock runs up to about a minute slow (VirtualBox on Hyper-V), so event times "
    "on the endpoint and alert times on the manager differ; no rule window is that short.",
    "Sysmon on win11-ep01 misses network connections of processes that exit within about a "
    "second (Scenario 4 report), so short one-shot connections reach neither Wazuh nor Python.",
    "The live feed and the Python-via-Wazuh column see only events Wazuh alerted on (level 3 or "
    "more); detections that need quieter events lose them on that path.",
    "In S5 the rule file was fixed during the run (100150 no longer fires on removals), so live "
    "alerts before about 02:24 UTC come from the old rules while the model applies today's rules "
    "to every event; the model also stops at 100150 where the live manager went on to the "
    "stateful 100152.",
    "Scenario 6 (multi-stage) was not run in the lab, so the correlated multi-stage incident is "
    "validated on the synthetic fixture only.",
)


# ---------------------------------------------------------------- evidence


def evidence_root() -> Path:
    return Path(os.environ.get(EVIDENCE_VARIABLE) or DEFAULT_EVIDENCE_ROOT)


def checked_path(root: Path, item: EvidenceFile) -> Path:
    """The file's path once its SHA-256 matches the pinned value (else an error naming the file)."""
    path = root / item.name
    if not path.is_file():
        raise FileNotFoundError(f"lab evidence missing: {item.name} (looked in {root})")
    digest = sha256_of(path)
    if digest != item.sha256:
        raise ValueError(f"{item.name}: SHA-256 {digest[:12]}... does not match the pinned "
                         f"{item.sha256[:12]}...; the evidence changed")
    return path


def read_alerts(path: Path) -> list[dict]:
    """The Wazuh alerts in an export (one JSON object per line); blank lines are skipped."""
    alerts = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            alert = json.loads(line)
            int(alert["rule"]["id"])
        except (ValueError, KeyError, TypeError) as error:
            raise ValueError(f"{path.name} line {number}: not a Wazuh alert ({error})") from None
        alerts.append(alert)
    return alerts


def events_from_alerts(alerts: list[dict]) -> list[NormalisedEvent]:
    """The Windows events inside the alerts, once each (like the live feed rebuilds them)."""
    events: dict[str, NormalisedEvent] = {}
    for alert in alerts:
        raw = alert_to_raw(alert)
        if raw is not None and raw.raw_ref not in events:
            events[raw.raw_ref] = normalise(raw)
    return sorted(events.values(), key=lambda event: (event.timestamp_utc, event.raw_ref))


# ---------------------------------------------------------------- the comparison


@dataclass(frozen=True)
class IncidentRow:
    incident_id: str
    title: str
    priority: str
    severity: str  # "high (65)"
    confidence: str
    review: str  # the false-positive review's outcome: kept, down-scored or suppressed
    rules: tuple[str, ...]
    techniques: tuple[str, ...]
    response: str  # the dry-run response plan: playbooks, actions, how many are destructive


@dataclass(frozen=True)
class NativeRule:
    rule_id: int
    level: int
    description: str
    count: int


@dataclass(frozen=True)
class Difference:
    scenario: str
    detection: str
    kind: str
    detail: str
    explanation: str | None  # None until KNOWN_DIFFERENCES explains it


@dataclass(frozen=True)
class ScenarioResult:
    scenario: LabScenario
    evtx_events: int | None  # None when the scenario has no EVTX export
    wazuh_events: int  # Windows events rebuilt from the Wazuh alerts
    alert_count: int
    python: Counter  # PY rule -> alerts, on the EVTX export (empty without one)
    python_via_wazuh: Counter  # PY rule -> alerts, on the events Wazuh forwarded
    sigma: Counter  # Sigma title -> alerts
    model: Counter  # custom Wazuh rule -> events whose final rule it is (stateless rules)
    live_custom: Counter  # custom Wazuh rule -> live alerts
    native: tuple[NativeRule, ...]  # native rules at NATIVE_LEVEL_SHOWN or above
    native_max_level: int
    incidents: tuple[IncidentRow, ...]
    differences: tuple[Difference, ...] = field(default=())


@dataclass(frozen=True)
class RuleSets:
    """Everything that does not depend on the scenario: loaded once."""

    custom: dict[int, WazuhRule]
    wazuh_python: dict[int, tuple[str, ...]]  # custom rule -> the PY rules its <info> names
    sigma_python: dict[str, tuple[str, ...]]  # Sigma title -> the PY rules it names
    tree: object
    sigma: object


def load_rule_sets() -> RuleSets:
    tree, custom = wazuh_tree()
    sigma = load_sigma_rules()
    wazuh_python = {rule.rule_id: python_ids_of(rule) for rule in custom}
    sigma_python = {rule.title: tuple(python_counterpart(rule)) for rule in sigma.rules}
    return RuleSets({rule.rule_id: rule for rule in custom}, wazuh_python, sigma_python, tree, sigma)


def python_ids_of(rule: WazuhRule) -> tuple[str, ...]:
    """The PY rules named before the first ' | ' of the rule's <info> text."""
    if not rule.info:
        return ()
    return tuple(PYTHON_ID.findall(rule.info[0].split(" | ", 1)[0]))


def incident_rows(events: list[NormalisedEvent]) -> tuple[IncidentRow, ...]:
    """The whole pipeline, with the same inputs as the dashboard and the report generator,
    then the Phase 11 response planner (a plan only: nothing is simulated or run here)."""
    environment = (load_environment(DEFAULT_ENVIRONMENT_PATH) if DEFAULT_ENVIRONMENT_PATH.is_file()
                   else Environment())
    playbooks = load_playbooks()
    rows = []
    for item in investigate(events, environment, load_allowlist(), None, load_feeds()):
        severity, confidence = item.assessment.severity, item.assessment.confidence
        plan = plan_response(build_report(item, environment, (), generated_at=REPORT_TIME), playbooks)
        destructive = sum(step.destructive for step in plan.actions)
        rows.append(IncidentRow(
            item.incident.incident_id, item.incident.title, item.assessment.priority,
            f"{severity.band} ({severity.points})", f"{confidence.band} ({confidence.points})",
            item.review.outcome,
            tuple(sorted({alert.rule_id for alert in item.incident.alerts})),
            tuple(sorted({finding.technique.technique_id for finding in item.techniques})),
            f"{', '.join(plan.playbooks) or 'no playbook'}: {len(plan.actions)} action(s), "
            f"{destructive} need approval",
        ))
    return tuple(sorted(rows, key=lambda row: (row.priority, row.incident_id)))


def compare_scenario(scenario: LabScenario, root: Path, rule_sets: RuleSets) -> ScenarioResult:
    alerts = read_alerts(checked_path(root, scenario.alerts))
    wazuh_events = events_from_alerts(alerts)
    evtx_events = [event for item in scenario.logs for event in parse_file(checked_path(root, item))]
    offline_events = evtx_events if scenario.logs else wazuh_events  # what Sigma and the model read

    model = Counter()
    for event in offline_events:
        path = rule_sets.tree.evaluate(wazuh_fields(event))
        if path and path[-1] in CUSTOM_ID_RANGE:
            model[path[-1]] += 1

    live_custom, native_counts, levels, descriptions = Counter(), Counter(), {}, {}
    for alert in alerts:
        rule_id, level = int(alert["rule"]["id"]), int(alert["rule"].get("level", 0))
        if rule_id in WAZUH_CUSTOM_RANGE:
            live_custom[rule_id] += 1
        else:
            native_counts[rule_id] += 1
            levels[rule_id] = max(level, levels.get(rule_id, 0))
            descriptions.setdefault(rule_id, str(alert["rule"].get("description", "")))
    native = tuple(sorted(
        (NativeRule(rule_id, levels[rule_id], descriptions[rule_id], count)
         for rule_id, count in native_counts.items() if levels[rule_id] >= NATIVE_LEVEL_SHOWN),
        key=lambda rule: (-rule.level, -rule.count, rule.rule_id),
    ))

    result = ScenarioResult(
        scenario=scenario,
        evtx_events=len(evtx_events) if scenario.logs else None,
        wazuh_events=len(wazuh_events),
        alert_count=len(alerts),
        python=Counter(alert.rule_id for alert in run_rules(evtx_events)) if scenario.logs else Counter(),
        python_via_wazuh=Counter(alert.rule_id for alert in run_rules(wazuh_events)),
        sigma=Counter(hit.title for hit in run_sigma(rule_sets.sigma, offline_events)),
        model=model,
        live_custom=live_custom,
        native=native,
        native_max_level=max(levels.values(), default=0),
        incidents=incident_rows(offline_events),
    )
    # replace() copies a frozen dataclass with some fields changed (it cannot be edited in place).
    return replace(result, differences=tuple(find_differences(result, rule_sets)))


def detections(result: ScenarioResult, rule_sets: RuleSets) -> list[str]:
    """The PY rules that fired in any approach, directly or through a counterpart rule."""
    found = set(result.python) | set(result.python_via_wazuh)
    for rule_id in set(result.live_custom) | set(result.model):
        found.update(rule_sets.wazuh_python.get(rule_id, ()))
    for title in result.sigma:
        found.update(rule_sets.sigma_python.get(title, ()))
    return sorted(found)


def counterparts(rule_sets: RuleSets, python_id: str) -> tuple[list[int], list[str]]:
    wazuh = sorted(rule_id for rule_id, ids in rule_sets.wazuh_python.items() if python_id in ids)
    sigma = sorted(title for title, ids in rule_sets.sigma_python.items() if python_id in ids)
    return wazuh, sigma


def find_differences(result: ScenarioResult, rule_sets: RuleSets) -> list[Difference]:
    """Fired / not fired, compared across the approaches for each detection."""
    key = result.scenario.key
    found: list[tuple[str, str, str]] = []
    for python_id in detections(result, rule_sets):
        wazuh_ids, sigma_titles = counterparts(rule_sets, python_id)
        python_fired = (result.python if result.scenario.logs else result.python_via_wazuh)[python_id] > 0
        live_fired = any(result.live_custom[rule_id] for rule_id in wazuh_ids)
        sigma_fired = any(result.sigma[title] for title in sigma_titles)
        if wazuh_ids and python_fired != live_fired:
            found.append((python_id, "python-vs-wazuh",
                          "Python fired, no custom Wazuh rule did" if python_fired
                          else "a custom Wazuh rule fired, Python did not"))
        if sigma_titles and python_fired != sigma_fired:
            found.append((python_id, "python-vs-sigma",
                          "Python fired, Sigma did not" if python_fired else "Sigma fired, Python did not"))
        if result.scenario.logs and python_fired != (result.python_via_wazuh[python_id] > 0):
            found.append((python_id, "evtx-vs-forwarded",
                          "fired on the EVTX export only" if python_fired
                          else "fired on the Wazuh-forwarded events only"))
        for rule_id in wazuh_ids:
            rule = rule_sets.custom[rule_id]
            if rule.modelled and (result.model[rule_id] > 0) != (result.live_custom[rule_id] > 0):
                found.append((python_id, f"model-vs-live {rule_id}",
                              f"{rule_id}: the offline model "
                              + ("matched, the live manager did not" if result.model[rule_id]
                                 else "did not match, the live manager did")))
    for rule_id in sorted(result.live_custom):
        if rule_id not in rule_sets.custom:
            found.append((str(rule_id), "not-in-rule-file",
                          f"{rule_id} fired live but is not in the committed rule file"))
    return [Difference(key, detection, kind, detail, KNOWN_DIFFERENCES.get((key, detection, kind)))
            for detection, kind, detail in found]


def compare_all(root: Path | None = None) -> list[ScenarioResult]:
    root = root or evidence_root()
    rule_sets = load_rule_sets()
    return [compare_scenario(scenario, root, rule_sets) for scenario in LAB_SCENARIOS]


# ---------------------------------------------------------------- the Markdown file


def _counts(counter: Counter, keys) -> str:
    parts = [f"{cell(safe(str(key)))} ×{counter[key]}" for key in keys if counter[key]]
    return ", ".join(parts) or "none"


def _model_cell(rule: WazuhRule, count: int) -> str:
    if rule.stateful:
        return f"{rule.rule_id} stateful (live only)"
    if not rule.modelled:
        return f"{rule.rule_id} not modelled"
    return f"{rule.rule_id} ×{count}"


def render(results: list[ScenarioResult], rule_sets: RuleSets) -> str:
    lines = [
        "# Lab detection comparison (item 7, plan Phase 21)",
        "",
        "> Generated by `python -m soc_engine.rulesets.lab` from the lab evidence in",
        "> `C:\\SOC-Lab\\evidence` (outside the repo; every file is checked against the SHA-256",
        "> below first). Deterministic: the same evidence gives the same file.",
        "",
        "Each scenario's evidence was run through every approach: native and custom Wazuh (live,",
        "from the exported alerts), the offline Wazuh model and Sigma (on the endpoint's EVTX",
        "export), and the Python engine (its rules and the whole pipeline: correlation, severity,",
        "ATT&CK, threat intelligence and the false-positive review). The S1 re-run has no EVTX",
        "export, so its offline columns use the events Wazuh forwarded.",
        "",
        "## Summary",
        "",
        "| Scenario | Events (EVTX / via Wazuh) | Python alerts | Incidents (priority) | "
        "Sigma alerts | Custom Wazuh alerts (live) | Native Wazuh: highest level |",
        "|---|---|---|---|---|---|---|",
    ]
    for result in results:
        priorities = Counter(row.priority for row in result.incidents)
        python = result.python if result.scenario.logs else result.python_via_wazuh
        lines.append(
            f"| [{result.scenario.key}: {cell(result.scenario.title)}]({result.scenario.report}) | "
            f"{result.evtx_events if result.evtx_events is not None else 'none'} / {result.wazuh_events} | "
            f"{sum(python.values())} | "
            f"{len(result.incidents)} ({', '.join(f'{p} ×{n}' for p, n in sorted(priorities.items())) or 'none'}) | "
            f"{sum(result.sigma.values())} | {sum(result.live_custom.values())} | {result.native_max_level} |"
        )

    for result in results:
        lines += _scenario_section(result, rule_sets)

    differences = [difference for result in results for difference in result.differences]
    lines += [
        "",
        "## Differences between the approaches",
        "",
        "Each detection is compared as fired / not fired. A difference is either explained from the",
        "raw events and the scenario report, or marked **UNEXPLAINED** (the tests fail until it is).",
        "",
        "| Scenario | Detection | Difference | Explanation |",
        "|---|---|---|---|",
    ]
    for difference in differences:
        lines.append(f"| {difference.scenario} | {difference.detection} | {cell(difference.detail)} | "
                     f"{cell(difference.explanation) if difference.explanation else '**UNEXPLAINED**'} |")
    if not differences:
        lines.append("| none | | | |")

    lines += ["", "## Limitations", ""] + [f"- {item}" for item in LIMITATIONS]
    lines += [
        "",
        "## Evidence",
        "",
        "| File | SHA-256 |",
        "|---|---|",
    ]
    for result in results:
        for item in (*result.scenario.logs, result.scenario.alerts):
            lines.append(f"| `{item.name}` | `{item.sha256}` |")
    return "\n".join(lines) + "\n"


def _scenario_section(result: ScenarioResult, rule_sets: RuleSets) -> list[str]:
    scenario = result.scenario
    lines = [
        "",
        f"## {scenario.key}: {scenario.title}",
        "",
        f"{result.alert_count} Wazuh alerts; "
        + (f"{result.evtx_events} events in the EVTX export." if result.evtx_events is not None
           else "no EVTX export."),
        "",
        "| Detection | Python (EVTX) | Python (via Wazuh) | Custom Wazuh (live) | Wazuh model (offline) | Sigma |",
        "|---|---|---|---|---|---|",
    ]
    for python_id in detections(result, rule_sets):
        wazuh_ids, sigma_titles = counterparts(rule_sets, python_id)
        model = [_model_cell(rule_sets.custom[rule_id], result.model[rule_id]) for rule_id in wazuh_ids
                 if result.model[rule_id] or result.live_custom[rule_id]]
        lines.append(
            f"| {python_id} | "
            f"{result.python[python_id] if scenario.logs else 'no EVTX'} | {result.python_via_wazuh[python_id]} | "
            f"{_counts(result.live_custom, wazuh_ids) if wazuh_ids else 'no Wazuh rule'} | "
            f"{', '.join(model) or ('none' if wazuh_ids else 'no Wazuh rule')} | "
            f"{_counts(result.sigma, sigma_titles) if sigma_titles else 'no Sigma rule'} |"
        )
    unknown = [rule_id for rule_id in sorted(result.live_custom) if rule_id not in rule_sets.custom]
    if unknown:
        lines += ["", "Custom rules that fired live but are not in the rule file: "
                  + ", ".join(f"{rule_id} ×{result.live_custom[rule_id]}" for rule_id in unknown) + "."]

    lines += ["", f"Native Wazuh rules at level {NATIVE_LEVEL_SHOWN} or above:", ""]
    if result.native:
        lines += ["| Rule | Level | Description | Alerts | Verdict |", "|---|---|---|---|---|"]
        lines += [f"| {rule.rule_id} | {rule.level} | {cell(safe(rule.description))} | {rule.count} | "
                  f"{cell(NATIVE_NOTES.get((scenario.key, rule.rule_id), '**NO VERDICT**'))} |"
                  for rule in result.native]
    else:
        lines.append(f"none (highest native level: {result.native_max_level}).")

    lines += ["", "Correlated incidents (Python pipeline):", ""]
    if result.incidents:
        lines += ["| Incident | Priority | Severity | Confidence | FP review | Rules | ATT&CK | "
                  "Response plan (dry run) | Title |",
                  "|---|---|---|---|---|---|---|---|---|"]
        lines += [f"| {row.incident_id} | {row.priority} | {row.severity} | {row.confidence} | {row.review} | "
                  f"{', '.join(row.rules)} | {', '.join(row.techniques) or 'none'} | {row.response} | "
                  f"{cell(safe(row.title))} |"
                  for row in result.incidents]
    else:
        lines.append("none.")
    return lines


def main() -> int:
    try:
        rule_sets = load_rule_sets()
        root = evidence_root()
        results = [compare_scenario(scenario, root, rule_sets) for scenario in LAB_SCENARIOS]
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    COMPARISON_PATH.write_text(render(results, rule_sets), encoding="utf-8", newline="\n")
    unexplained = [d for result in results for d in result.differences if d.explanation is None]
    for result in results:
        print(f"{result.scenario.key}: {len(result.incidents)} incident(s), "
              f"{sum(result.live_custom.values())} custom Wazuh alert(s), "
              f"{len(result.differences)} difference(s)")
    print(f"wrote {COMPARISON_PATH}; {len(unexplained)} unexplained difference(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
