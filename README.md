# Enterprise SOC Threat Detection Platform

An enterprise-style mini Security Operations Centre. It combines:

- Wazuh SIEM with tuned Windows, Sysmon and PowerShell telemetry
- custom detections: Wazuh rules, Sigma rules and an independent Python detection engine
- event correlation, threat intelligence enrichment and MITRE ATT&CK mapping
- controlled incident response
- an optional AI investigation assistant with guardrails

> **Project status (2026-12-15): software track done; lab track in progress.**
>
> - **Software track (done).** All software is built and tested on **public attack datasets**
>   (EVTX-ATTACK-SAMPLES and OTRF Security-Datasets).
> - **Lab track (in progress).** A VirtualBox lab on the host laptop: Wazuh 4.14.11 on Ubuntu,
>   and a Windows 11 endpoint with Sysmon, PowerShell logging and the Wazuh agent. Scenario 1
>   (brute force) and Scenario 2 (PowerShell) are validated on our own lab logs.
> - **Wazuh and Sigma rules** stay marked "pending lab validation" until a live test passes.
>
> A capability is listed as done only after its tests pass. VM-dependent work is never marked
> done before it has run in the lab. See the [project plan](documentation/project-plan.md).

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
| 10 | Software | AI investigation assistant: pseudonymised prompts, cited and checked answers ([guardrails](ai-investigation/README.md)) | ✅ Done: mock, local Ollama and optional external backends (tested with fakes; real-model run on the personal laptop pending) |
| 11 | Software | Response playbooks, dry run only: approval gate, hash-chained audit log, rollback plans ([controls](incident-response/README.md)) | ✅ Done (dry run; real actions in Phase 20, lab) |
| 12 | Software | Read-only Streamlit SOC dashboard on localhost: engine results, incident timelines, score factors ([notes](detection-engine/README.md)) | ✅ Done (synthetic and public data) |
| 13–14 | Lab | VirtualBox lab on the host laptop; Wazuh 4.14.11 all-in-one ([lab setup](installation/lab-setup.md)) | ✅ Done |
| 15 | Lab | Windows endpoint telemetry: audit policy, Sysmon 15.30, PowerShell logging, Wazuh agent | 🟡 Partial: 4624, 4625, 4634, 4672, 4688, 4104 and Sysmon 1 seen in Wazuh; 4698, 4720 and Sysmon 3/11/13/22 not checked yet |
| 17–18 | Lab | Live rule validation and attack simulations | 🟡 Scenario 1 (brute force) validated ([report](scenarios/brute-force/README.md)); Scenario 2 (PowerShell) validated ([report](scenarios/powershell/README.md)) |
| 16, 19–21 | Lab | Telemetry baseline, network and multi-stage scenarios, live response, full re-test on lab logs | 📋 Planned |
| 22–23 | Wrap-up | Portfolio documentation, interview preparation | ⬜ Not started |

## Lab results so far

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
Notes and limitations: [detection-engine/README.md](detection-engine/README.md#item-5-live-feed-soc_enginelive).

**Lab detection comparison (2026-12-16):** every detection was re-run on the lab evidence of
scenarios 1–5 and compared across native Wazuh, custom Wazuh, the offline Wazuh model, Sigma and
the Python engine, with the correlated incidents and their dry-run response plans:
[test-results/lab-detection-comparison.md](test-results/lab-detection-comparison.md). Native
Wazuh alone stayed at level 6 for the brute force and level 9 for persistence; three built-in
level-12 rules fired on normal Windows processes. Every difference between the approaches is
explained there.

## Planned capabilities

- Endpoint telemetry collection (Windows Security log, Sysmon, PowerShell logging)
- Custom Wazuh and Sigma detections, each recorded in a detection register with test evidence
- An independent Python detection, correlation and severity/confidence engine
- Six investigation scenarios:
  - brute force
  - suspicious PowerShell
  - persistence
  - network investigation
  - account and privilege monitoring
  - multi-stage attack
- Incident response playbooks with dry-run mode, human approval, audit logging and rollback
- Professional investigation reports
- A read-only Streamlit SOC dashboard over the engine's results

## Repository layout

| Folder | Contents |
|---|---|
| `architecture/` | Architecture, data-flow and network diagrams |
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
| `documentation/` | Project plan and supporting docs |

## Safety and ethics

- All attack simulation is benign and runs only in an isolated, authorised lab.
- Public datasets are downloaded at test time, pinned to a commit and hash-verified. They are
  never committed to this repository.
- This repository contains no credentials, private keys, personal data or raw security logs.
