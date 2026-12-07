# Enterprise SOC Threat Detection Platform

An enterprise-style mini Security Operations Centre. It combines:

- Wazuh SIEM with tuned Windows, Sysmon and PowerShell telemetry
- custom detections: Wazuh rules, Sigma rules and an independent Python detection engine
- event correlation, threat intelligence enrichment and MITRE ATT&CK mapping
- controlled incident response
- an optional AI investigation assistant with guardrails

> **Project status (2026-12-07): software track in progress, lab track blocked.**
>
> The Python detection engine is being built and tested on **public attack datasets**
> (EVTX-ATTACK-SAMPLES and OTRF Security-Datasets). The lab track (VMs, Wazuh, our own
> telemetry) is blocked until university IT approves Hyper-V.
>
> A capability is listed as done only after its tests pass. VM-dependent work is never marked
> done before it has run in the lab. See the [project plan](documentation/project-plan.md).

## Progress

| Phases | Track | What | Status |
|---|---|---|---|
| 0 | — | Planning & repository | ✅ Done |
| 1 | Software | Log parser & normaliser | ⏳ In progress |
| 2–10 | Software | Detection rules, Wazuh/Sigma rule authoring, correlation, severity, MITRE + threat intel, false-positive analyser, reports, AI assistant, dry-run playbooks | ⬜ Not started |
| 11–19 | Lab (VM) | Hyper-V lab, Wazuh, endpoint telemetry, rule validation, lab scenarios, live response, dashboard | ⛔ Blocked: awaiting IT approval |
| 20–21 | Wrap-up | Portfolio documentation, interview preparation | ⬜ Not started |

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

## Repository layout

| Folder | Contents |
|---|---|
| `architecture/` | Architecture, data-flow and network diagrams |
| `installation/` | Ubuntu, Windows and Wazuh setup guides |
| `wazuh/` | Custom rules and configurations |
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
