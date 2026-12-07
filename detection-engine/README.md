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
