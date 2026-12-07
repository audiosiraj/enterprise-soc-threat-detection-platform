# detection-engine (`soc_engine`)

The project's independent Python detection engine. Run the commands from this folder.

**[WINDOWS POWERSHELL — UNIVERSITY LAPTOP]**

```powershell
..\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt   # once
..\.venv\Scripts\python.exe -m soc_engine.datasets                   # download the pinned test datasets
..\.venv\Scripts\python.exe -m pytest                                 # run all tests
```

## Phase 1: log parser (`soc_engine.parser`)

- Reads Windows `.evtx` files and OTRF Security-Datasets JSON (`.json`, `.jsonl`, `.zip`).
- Turns every event into one `NormalisedEvent` with UTC timestamps, plus subject, target and
  group fields, logon IDs, IPs and process fields. The original fields stay in `event_data`.
- CLI: `..\.venv\Scripts\python.exe -m soc_engine.parser FILE --summary` (or `--limit N` for
  JSON lines).
- **Data quirk:** OTRF's `TimeCreated` is local time, even when it ends in `Z`. It was 16 h off in
  one file and 5 h in another. The reader measures each file's offset against Sysmon's `UtcTime`
  and refuses to guess when the offsets disagree.
- Datasets (git-ignored, pinned to a commit, SHA-256 checked): 5 EVTX-ATTACK-SAMPLES files
  (GPL-3.0) and 2 OTRF files (MIT). See `soc_engine/datasets.py`.

## Phase 2: detection rules (`soc_engine.rules`)

- 15 rules for scenarios 1–5: brute force (`PY-AUTH-*`), PowerShell (`PY-PS-*`), persistence
  (`PY-PERS-*`), network (`PY-NET-*`) and accounts (`PY-ACCT-*`). Scenario 6 is a chain test of
  all stages; Phase 4 correlates the stages into one incident.
- Each alert has a summary, reasons, evidence-backed ATT&CK techniques, a base severity, entities
  (user, logon ID, process GUID, ...) and the raw events as evidence.
- CLI: `..\.venv\Scripts\python.exe -m soc_engine.rules FILE [--json] [--rule PY-ACCT-001]`.
- Register: `..\.venv\Scripts\python.exe -m soc_engine.rules.register` rewrites
  [`test-results/detection-register.md`](../test-results/detection-register.md). It is generated
  from the rule code and a run on the 7 public files, and a test fails if it is out of date.
- On the public files: 6 alerts, all expected (2 suspicious tasks, 1 logon-script value, 2
  admin-group additions, 1 PowerShell LDAP connection); every other rule stays quiet. Lab
  validation is still pending.
