# Enterprise SOC Threat Detection Platform

An enterprise-style mini Security Operations Centre. It combines:

- Wazuh SIEM with tuned Windows, Sysmon and PowerShell telemetry
- custom detections: Wazuh rules, Sigma rules and an independent Python detection engine
- event correlation, threat intelligence enrichment and MITRE ATT&CK mapping
- controlled incident response
- an optional AI investigation assistant with guardrails

> **Project status (2026-12-16): software track done; lab track mostly done.**
>
> - **Software track (done).** All software is built and tested on **public attack datasets**
>   (EVTX-ATTACK-SAMPLES and OTRF Security-Datasets).
> - **Lab track (mostly done).** A VirtualBox lab on the host laptop: Wazuh 4.14.11 on Ubuntu,
>   and a Windows 11 endpoint with Sysmon, PowerShell logging and the Wazuh agent.
>   - **Scenarios 1–5 were run live** on our own lab logs, with attack and benign tests.
>   - A live Python feed reads the Wazuh alerts.
>   - A local AI model ran on four real lab incidents.
>   - Every detection was re-tested on the lab evidence.
>   - **Scenario 6 (multi-stage) was not run in the lab.** It is tested only on synthetic data.
> - **Wazuh and Sigma rules** stay marked "pending lab validation" until a live test passes. So
>   far 24 of the 30 custom Wazuh rules are lab-validated.
>
> A capability is listed as done only after its tests pass. VM-dependent work is never marked
> done before it has run in the lab. See the [project plan](documentation/project-plan.md) and
> the [as-built architecture](architecture/README.md).

**Live demo:** <https://soc-detection-demo.streamlit.app/>: the read-only dashboard on public
attack datasets only (no lab or private logs). It may take a minute to wake up.

## Progress

| Phases | Track | What | Status |
|---|---|---|---|
| 0 | — | Planning & repository | ✅ Done |
| 1 | Software | Log parser & normaliser ([notes](detection-engine/README.md)) | ✅ Done (78 tests pass) |
| 2 | Software | Detection rules for the six scenarios ([register](test-results/detection-register.md)) | ✅ Done (15 rules, 203 tests pass; lab validation pending) |
| 3 | Software | Wazuh and Sigma rules ([register](test-results/wazuh-sigma-register.md)) | ✅ Written and checked offline (30 Wazuh + 23 Sigma rules). 24 Wazuh rules lab-validated (Scenarios 1–5); the rest **pending lab validation** |
| 4 | Software | Correlation engine: alerts to incidents with stages and timelines ([notes](detection-engine/README.md)) | ✅ Done (scenario 6: 7 alerts -> 2 incidents) |
| 5 | Software | Severity & confidence: explainable scores and P1–P4 priority ([notes](detection-engine/README.md)) | ✅ Done (scenario 6 = P1) |
| 6 | Software | MITRE ATT&CK mapper: evidence per mapping, Navigator layers ([notes](detection-engine/README.md)) | ✅ Done (ATT&CK v20.1) |
| 7 | Software | Threat intelligence: offline IOC feeds with expiry, optional cached online lookups ([notes](detection-engine/README.md)) | ✅ Done (offline, test IOCs) |
| 8 | Software | False-positive analyser: allowlist with expiry, baseline, tuning records ([notes](detection-engine/README.md)) | ✅ Done (synthetic data) |
| 9 | Software | Incident reports: every Module 6 field, escaped log text ([example](investigation-reports/examples/INC-20260112-bf6c1137.md)) | ✅ Done (synthetic and public data) |
| 10 | Software | AI investigation assistant: pseudonymised prompts, cited and checked answers ([guardrails](ai-investigation/README.md)) | ✅ Done: mock, local Ollama and optional external backends. Real-model run 2026-12-16: local `llama3.2:3b` on four lab incidents. Three answers passed the checks, one was flagged. All were shallow ([review](ai-investigation/README.md#lab-run-item-6-2026-12-16)) |
| 11 | Software | Response playbooks, dry run only: approval gate, hash-chained audit log, rollback plans ([controls](incident-response/README.md)) | ✅ Done (dry run; real actions in Phase 20, lab) |
| 12 | Software | Read-only Streamlit SOC dashboard on localhost: engine results, incident timelines, score factors ([notes](detection-engine/README.md)) | ✅ Done (synthetic and public data) |
| 13–14 | Lab | VirtualBox lab on the host laptop; Wazuh 4.14.11 all-in-one ([lab setup](installation/lab-setup.md)) | ✅ Done |
| 15 | Lab | Windows endpoint telemetry: audit policy, Sysmon 15.30, PowerShell logging, Wazuh agent | ✅ Done: 4624, 4625, 4634, 4672, 4688, 4698, 4720, 4104 and Sysmon 1, 3, 11, 13 and 22 confirmed in Wazuh |
| 16 | Lab | Telemetry baseline, Wazuh `logall` archive | 📋 Planned (outside the fast lab scope) |
| 17–19 | Lab | Live rule validation and attack simulations | 🟡 Scenarios 1–5 validated live ([brute force](scenarios/brute-force/README.md), [PowerShell](scenarios/powershell/README.md), [persistence](scenarios/persistence/README.md), [network](scenarios/network-investigation/README.md), [accounts](scenarios/account-monitoring/README.md)). Scenario 6 not run |
| 20 | Lab | Live feed and response on lab data | 🟡 Live Python feed done ([notes](detection-engine/README.md#item-5-live-feed-soc_enginelive)). Real response actions planned |
| 21 | Lab | Re-test every detection on our own lab logs | 🟡 Scenarios 1–5 done ([comparison](test-results/lab-detection-comparison.md)). Scenario 6 not run |
| 22–23 | Wrap-up | Portfolio documentation, interview preparation | 🟡 [Architecture](architecture/README.md), [demo video plan](documentation/demo-video-plan.md) and [interview prep](documentation/interview-prep.md) done. Remaining screenshots and the mock interview pending |

## What works (tested)

- **Endpoint telemetry.** Windows Security, System, PowerShell (4104) and Sysmon logs from the
  lab endpoint reach Wazuh.
- **Custom detections.**
  - 30 Wazuh rules (IDs 100100–100199) and 23 Sigma rules. 24 of the Wazuh rules are
    lab-validated.
  - Each rule is in a [register](test-results/wazuh-sigma-register.md) with its test evidence.
- **An independent Python engine,** which works from raw events, not only from Wazuh alerts:
  - parser and detection rules
  - correlation into incidents with timelines
  - explainable severity and confidence (P1–P4)
  - ATT&CK mapping with evidence
  - offline threat intelligence
  - false-positive review
  - incident reports
- **Live feed.** The engine reads the Wazuh alerts every 5 s and shows its incidents on a
  read-only Streamlit dashboard, next to Wazuh's own alerts.
- **Response playbooks** run as a dry run only, with an approval gate, a hash-chained audit log
  and a rollback plan.
- **Optional AI assistant.**
  - It runs on a local model and gets pseudonymised prompts.
  - Each claim must cite an event, and the answers are checked.
  - It has no execution rights, and its output is labelled "AI-generated, unverified".
- **Five lab scenarios** ran live with attack and benign tests. Each has a report, incident
  reports and evidence hashes ([lab results](#lab-results)).

## Quick start (no lab needed)

**[WINDOWS POWERSHELL — HOST LAPTOP]** (from `detection-engine`, Python 3.12 or 3.13)

```powershell
py -3.13 -m venv ..\.venv
..\.venv\Scripts\python.exe -m pip install --only-binary=:all: --no-binary=hexdump -r requirements-dev.txt
..\.venv\Scripts\python.exe -m soc_engine.datasets        # download the pinned public datasets
..\.venv\Scripts\python.exe -m pytest                     # the full test suite
..\.venv\Scripts\python.exe -m soc_engine.reports tests\fixtures\scenario6_multi_stage.jsonl --stdout
..\.venv\Scripts\python.exe -m soc_engine.dashboard       # then open http://localhost:8501
```

The report command prints two incident reports (P1 and P2) for the synthetic multi-stage
sample. The lab setup is in [installation/lab-setup.md](installation/lab-setup.md).

## Lab results

**Scenario 1, brute force (2026-12-14, re-run 2026-12-15):** password guessing and a password
spray over SMB against `win11-ep01`, from inside the isolated lab. The re-run also confirmed
live that 100102 stays quiet for another account or another source IP.
Screenshots: [alerts](screenshots/scenario1-alerts.png),
[negative tests](screenshots/scenario1-negative-tests.png).

| Test | Wazuh | Python engine |
|---|---|---|
| 6 wrong passwords, then the right one | 100100 on the 5th failure (level 10); 100102 on the success (level 12) | PY-AUTH-001, PY-AUTH-003 |
| Spray: 5 accounts that do not exist | 100101 on the 5th account, not before | PY-AUTH-002 |
| Benign: 2 typos, then the right password | No custom alert | No alert |

The lab found two faults that the offline tests had missed, both now fixed and covered by tests:

- a regex too large for Wazuh's PCRE2 engine (rule 100120)
- built-in level-0 rules that Wazuh tries first, which silently stopped 13 custom rules from
  ever matching

Full report, limitations and evidence hashes: [scenarios/brute-force/README.md](scenarios/brute-force/README.md).
Incident reports from the Python engine: [investigation-reports/lab-scenario1/](investigation-reports/lab-scenario1/).

**Scenario 2, suspicious PowerShell (2026-12-15):** encoded command, download cradle from the lab
web server, hidden window with policy bypass, Base64 decoded and run. Every attack test raised
its planned Wazuh alert (100110–100114, or built-in 92057) and Python alert (PY-PS-001/002);
`Get-Process` and a plain download stayed free of custom alerts. Open finding: Sysmon logged no
network events for HTTP downloads; 100140 was validated later on raw socket connections.
Report: [scenarios/powershell/README.md](scenarios/powershell/README.md).
Incident reports from the Python engine: [investigation-reports/lab-scenario2/](investigation-reports/lab-scenario2/).
Screenshots: [attack alerts](screenshots/scenario2-alerts.png), [benign tests](screenshots/scenario2-benign.png).

**Scenario 3, persistence (2026-12-16):** scheduled tasks (PowerShell action, user-writable
folder, hidden, SYSTEM), Run key values, Startup-folder files and a service, each created and
removed after 10 seconds. All nine attack tests raised their planned Wazuh rule (100120–100124,
100127–100130) and Python alert (PY-PERS-001 to 004) at the planned severity; tasks and services
running Defender's own tool stayed free of custom alerts.
Report: [scenarios/persistence/README.md](scenarios/persistence/README.md).
Incident reports: [investigation-reports/lab-scenario3/](investigation-reports/lab-scenario3/).

**Scenario 5, accounts and privilege (2026-12-16):** new local accounts added to Administrators
(same and separate logon sessions), Guest added to Administrators, and a benign Users-group add.
Wazuh 100150–100152 and Python PY-ACCT-001/002 fired as planned; the benign test stayed quiet.
The run found that 100150 also fired on group **removals** (built-in parents cover 4733/4729);
fixed with an eventID check and re-tested live. Report:
[scenarios/account-monitoring/README.md](scenarios/account-monitoring/README.md). Incident report:
[investigation-reports/lab-scenario5/](investigation-reports/lab-scenario5/).

**Scenario 4, network (2026-12-16):** cscript and PowerShell connections, a TEST-NET "external"
address routed inside the lab, a 12-second beacon and a 20-port scan. Wazuh 100141, 100142 and
100145 and Python PY-NET-001/002/003 fired; a 10-port control stayed below the scan threshold.
Found and fixed: the Wazuh scan rule never fired (now `if_matched_group`, frequency calibrated
live) and the Python beacon rule missed a beacon mixed with other traffic. Also found: Sysmon on
this endpoint drops network events of processes that exit within about a second. Report:
[scenarios/network-investigation/README.md](scenarios/network-investigation/README.md).
Incident reports: [investigation-reports/lab-scenario4/](investigation-reports/lab-scenario4/).

**Live Python feed (2026-12-16):** `python -m soc_engine.live` reads the Wazuh alerts every 5 s
through an SSH tunnel with a read-only indexer account, re-runs the engine on the Windows events
inside them, and the dashboard (`--live`) refreshes every 5 s next to Wazuh's own alerts. A live
burst of 7 failed logons became a P3 incident about 15 s after Wazuh's rule 100100 fired.
Replaying the Scenario 4 and 5 alert exports gives the same Python alerts as their EVTX exports.
Screenshot: [live-feed-dashboard.png](screenshots/live-feed-dashboard.png). Notes and limitations: [detection-engine/README.md](detection-engine/README.md#item-5-live-feed-soc_enginelive).

**Lab detection comparison (2026-12-16):** every detection was re-run on the lab evidence of
scenarios 1–5 and compared across native Wazuh, custom Wazuh, the offline Wazuh model, Sigma and
the Python engine, with the correlated incidents and their dry-run response plans:
[test-results/lab-detection-comparison.md](test-results/lab-detection-comparison.md). Native
Wazuh alone stayed at level 6 for the brute force and level 9 for persistence; three built-in
level-12 rules fired on normal Windows processes. Every difference between the approaches is
explained there.

## Known limitations

- **Scenario 6 (multi-stage attack) was not run in the lab.** Correlation into one multi-stage
  incident is tested on synthetic data only.
- **One endpoint, one small lab.** One Windows 11 VM and no domain controller. The SIEM server
  also acted as the attack source or lab server during tests. The baselines and thresholds were
  not checked against real enterprise traffic.
- **Six custom Wazuh rules are not lab-validated** (100115, 100125, 100126, 100131, 100143 and
  100144). The Sigma rules run in an offline evaluator only, not in a live SIEM backend.
- **The live feed sees only events Wazuh raised an alert for.** Wazuh's `logall` archive is off.
  The scenario evidence (EVTX exports) holds every event.
- **Sysmon on the endpoint drops network events** of processes that exit within about a second.
  The endpoint's clock can lag by up to about a minute (VirtualBox on Hyper-V).
- **The local AI model's answers are shallow.** Treat them as drafts, never as findings.
- **Response is a dry run only.** No real containment actions were built.

## Architecture

[architecture/README.md](architecture/README.md) has four as-built diagrams: the lab network
with its trust boundaries, the live detection path, the scenario evidence path and the engine
pipeline. It also lists what changed from the original design, and why.

## Repository layout

| Folder | Contents |
|---|---|
| `architecture/` | As-built network, data-flow and pipeline diagrams (Mermaid) |
| `installation/` | Ubuntu, Windows and Wazuh setup guides |
| `wazuh/` | Custom rules and configurations |
| `sigma/` | Sigma rules (`sigma/rules/`), vendor-neutral versions of the detections |
| `sysmon/` | Sysmon configuration |
| `detection-engine/` | The Python project. The `soc_engine` package has one sub-package per module (parser, rules, correlation, severity, ...), and `tests/` holds the pytest suite. |
| `threat-intelligence/`, `mitre-attack/` | Enrichment and ATT&CK mapping |
| `ai-investigation/` | Optional AI assistant (local-first, no execution rights) |
| `incident-response/` | Playbooks and controlled automation |
| `scenarios/` | The six scenarios, each with simulation, detection, investigation and report |
| `investigation-reports/`, `test-results/`, `screenshots/` | Evidence |
| `documentation/` | Project plan, learning log, demo video plan, interview preparation |
| `streamlit_app.py`, `requirements.txt`, `.streamlit/` | Only for the public hosted dashboard demo (public datasets only). The local dashboard runs from `detection-engine/` |

## Safety and ethics

- All attack simulation is benign and runs only in an isolated, authorised lab.
- Public datasets are downloaded at test time, pinned to a commit and hash-verified. They are
  never committed to this repository.
- This repository contains no credentials, private keys, personal data or raw security logs.
