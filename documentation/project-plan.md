# Project Plan — Enterprise SOC Platform with AI-Assisted Threat Detection, Threat Hunting and Automated Incident Response

> **Status: software track in progress; lab track later.** A component is marked complete in
> the [roadmap status table](#8-project-roadmap) only after it has been built **and** its tests
> pass. VM-dependent work is never marked done until it has run in the lab.
>
> Last updated: 2026-12-07.
>
> **Order of work (section 8):**
>
> 1. **Software track (Phases 1–12): done**, built on the university laptop. Every software
>    component is built and tested on public attack datasets. Wazuh and Sigma rules are marked
>    **"pending lab validation"**.
> 2. **Next: lab track (Phases 13–21), on your personal Windows laptop with VirtualBox 7**
>    (decided 2026-12-13). VMs, Wazuh, Sysmon and attack simulations, then everything is re-tested on your
>    own lab logs.

## Contents

1. [Executive summary](#1-executive-summary)
2. [Problem statement](#2-problem-statement)
3. [Enterprise SOC architecture](#3-enterprise-soc-architecture)
4. [Component-by-component explanation](#4-component-by-component-explanation)
5. [Technology stack and justification](#5-technology-stack-and-justification)
6. [Data flow: endpoint → SIEM → investigation](#6-data-flow-endpoint--siem--investigation)
7. [Hardware and software requirements](#7-hardware-and-software-requirements)
8. [Project roadmap](#8-project-roadmap)
9. [Six practical scenarios and expected outcomes](#9-six-practical-scenarios-and-expected-outcomes)
10. [What makes this different from a basic Wazuh lab](#10-what-makes-this-different-from-a-basic-wazuh-lab)
11. [Skills and employment relevance](#11-skills-and-employment-relevance)
12. [Estimated implementation time](#12-estimated-implementation-time)
13. [Decisions](#13-decisions)
14. [Known limitations (initial)](#14-known-limitations-initial)
15. [Sources and version notes](#15-sources-and-version-notes)

---

## 1. Executive summary

This project builds a **mini Security Operations Centre (SOC)** inside a virtual lab on a single
laptop (the lab track). Its detection software is built first, and tested on public attack
datasets (the software track). A small simulated organisation (a Windows 11 workstation, with an optional Ubuntu
server endpoint) produces security telemetry. A Wazuh SIEM collects that telemetry, and a set
of custom-built tools detects, correlates, enriches, scores, investigates and responds to
suspicious activity.

The project covers the **full SOC workflow**, from the first log line to a closed incident
report:

| Stage | What the project builds |
|---|---|
| Collect | Tuned Windows audit policy, Sysmon and PowerShell logging, forwarded by Wazuh agents |
| Detect | Three independent layers: custom Wazuh rules, Sigma rules (vendor-neutral) and an independent Python detection engine |
| Correlate | A correlation engine that joins related alerts into one incident with a timeline |
| Enrich | Threat intelligence lookups (with offline fallback) and evidence-based MITRE ATT&CK mapping |
| Prioritise | Explainable severity (impact) kept separate from confidence (certainty) |
| Investigate | Six end-to-end scenarios worked through the L1 analyst workflow |
| Respond | Response playbooks with dry-run mode, human approval, audit logging and rollback |
| Assist | An optional, guard-railed AI assistant that summarises and drafts but never decides or acts |
| Report | Structured incident reports, a detection register with test evidence and a GitHub portfolio |
| Visualise | A read-only Streamlit SOC dashboard over the engine's results, plus the Wazuh dashboard in the lab |

The guiding principle: **every claim is backed by a test.** Each detection is documented with an
expected result, an actual result and validation evidence. That makes the project defensible in
an interview rather than a set of screenshots.

## 2. Problem statement

### The organisational problem (what real SOCs struggle with)

- **Too many alerts, too little context.** Default SIEM rules are noisy. Analysts waste time on
  false positives and can miss the alerts that matter.
- **Single events rarely tell the whole story.** One failed logon means little. Failed logons, then
  a success, then encoded PowerShell, then a new scheduled task tell a story. Spotting that chain
  across thousands of events by hand is hard.
- **Endpoint and network evidence are often looked at separately.** That makes it hard to answer
  basic questions such as *which process made this connection?*
- **Inconsistent triage and documentation.** Without a repeatable workflow, the quality of a
  severity call or an escalation depends on who is on shift.
- **Automation risk.** Automated containment that acts on a false positive can cause an outage, so
  response actions need controls.

### The personal problem (what this project proves)

Many entry-level candidates show a lab where a SIEM was installed and its default alerts were
screenshotted. This project instead aims to show evidence of what an L1 analyst actually does:

- validating telemetry
- writing and testing detections
- investigating alerts with Event IDs and process trees
- separating true positives from false positives
- justifying severity
- deciding when to escalate
- writing a report someone else can act on

### Questions the project must answer with evidence

1. Can the right telemetry be collected from a Windows endpoint, and can we prove it arrives?
2. Can specific attacker behaviours be detected with tested rules, and where do those rules fail?
3. Can related alerts be correlated into one incident with an accurate timeline?
4. Can severity and confidence be calculated in a way an analyst can explain?
5. Can response actions be automated safely (dry-run, approval, audit, rollback)?
6. Can AI help an analyst without becoming a security risk or an unverified decision-maker?

---

## 3. Enterprise SOC architecture

### 3.1 Logical architecture

Final PNG versions of these diagrams will go in [`architecture/`](../architecture/) in Phase 22.

This is the **lab track** design (Phases 13–21) on your personal Windows laptop with VirtualBox 7. During
the software track, the Python analysis layer and the Streamlit dashboard ran against public
datasets, with no VMs.

```mermaid
flowchart TB
    subgraph HOST["Lab host: Windows 11 Home laptop (15.7 GB) · VirtualBox 7"]
        ANALYST["Analyst workstation<br/>browser · VS Code"]
        LLM["Local LLM runtime<br/>(optional, Phase 10; only if RAM allows)"]
        subgraph LAB["Isolated host-only network 'SOC-Lab' · 10.10.10.0/24 · never bridged"]
            subgraph EP["Simulated organisation"]
                WIN["WIN11 endpoint VM<br/>Security · System · Sysmon · PowerShell logs<br/>Wazuh agent · Wireshark"]
                UBE["Ubuntu endpoint VM<br/>(stretch goal, not in core scope)"]
            end
            ATK["Attacker VM (optional, 1 GB)<br/>powered on only during simulations"]
            subgraph SOC["Ubuntu SOC server VM"]
                MGR["Wazuh manager<br/>decoders · rules · active response · API"]
                IDX[("Wazuh indexer")]
                DSH["Wazuh dashboard"]
                PY["Python analysis layer<br/>parser · detection · correlation · severity<br/>MITRE · threat intel · IR · reports"]
                ST["Streamlit SOC dashboard<br/>(read-only)"]
            end
        end
        DSW{{"Hypervisor NAT network<br/>(installs and updates only)"}}
    end
    INET(["Internet<br/>updates · threat intel APIs"])

    WIN -- "1514/TCP events (encrypted)<br/>1515/TCP enrolment (TLS)" --> MGR
    UBE -. "1514/TCP · 1515/TCP" .-> MGR
    ATK -. "lab-only simulations" .-> WIN
    MGR -- "Filebeat → 9200/TCP HTTPS" --> IDX
    DSH -- "9200/TCP HTTPS" --> IDX
    DSH -- "55000/TCP HTTPS (Wazuh API)" --> MGR
    MGR -- "archives.json · alerts.json" --> PY
    PY -- "incidents.json (read back into Wazuh)" --> MGR
    ANALYST -- "443/TCP HTTPS" --> DSH
    ANALYST -- "22/TCP SSH" --> SOC
    PY -- "alerts · incidents (JSON)" --> ST
    ANALYST -- "8501/TCP (Streamlit, host only)" --> ST
    PY -. "redacted incident JSON only" .-> LLM
    SOC -. "2nd NIC: installs/updates only" .-> DSW
    WIN -. "2nd NIC: disconnected during simulations" .-> DSW
    DSW -. "NAT via host" .-> INET
```

### 3.2 Network topology and addressing

Built in Phase 13 on your **personal Windows laptop** (the "host laptop": Windows 11 Home,
15.7 GB usable RAM, 4 cores / 8 threads; section 7.1) with **VirtualBox 7** (decided
2026-12-13).

**Why VirtualBox, not Hyper-V.** Windows 11 **Home** has no Hyper-V role or Hyper-V Manager
(that needs Pro, Enterprise or Education), so VirtualBox is the only built-in-free choice.
VirtualBox 7.0.18 is already installed. Phase 13 upgrades it to a supported 7.2.x release, after
checking virtualbox.org for the current version and its Windows 11 host support.

**Hypervisor caveat (measured 2026-12-13).** The Windows hypervisor is already running on this
laptop: virtualization-based security (VBS) is active and WSL2 is installed. VT-x is enabled
(the hypervisor could not run otherwise), but Windows keeps it for itself. VirtualBox then runs
**on top of the Windows hypervisor** (the Windows Hypervisor Platform, "NEM" mode, shown as a
turtle icon), which is noticeably slower than native VT-x.

- **Default: keep host security on** and accept the slower mode. Phase 13 measures it: it checks
  `VBox.log` for the execution engine and times the Ubuntu install and boot.
- **Only if it is unusably slow:** turning off VBS and the hypervisor (`bcdedit /set
  hypervisorlaunchtype off`) would give VirtualBox native VT-x. It lowers host security and stops
  WSL2. That is **your decision only**, and it is never done without your explicit approval.

Every VM has two network adapters:

| Adapter | VirtualBox type | Network | Addressing | Purpose |
|---|---|---|---|---|
| 1 | **Host-only adapter** | `SOC-Lab` (a dedicated "VirtualBox Host-Only Ethernet Adapter" on the host) | 10.10.10.0/24, static IPs (.2–.99); the adapter's DHCP server limited to .100–.199 or disabled | All lab traffic: agent → manager, host → dashboards and SSH, simulations |
| 2 | **NAT** (per-VM, *not* "NAT Network") | — | DHCP from VirtualBox | Internet for installs and updates only. Cable disconnected during simulations: `VBoxManage controlvm <vm> setlinkstate2 off` |

- **Windows specifics.** On Windows, VirtualBox uses host-only *adapters*. Phase 13 creates one
  with `VBoxManage hostonlyif create` and gives the host 10.10.10.1 with `VBoxManage hostonlyif
  ipconfig`. The adapter names and options are checked against the installed VirtualBox
  version's manual first. Oracle's 192.168.56.0/21 limit for host-only networks applies to Linux
  and macOS hosts, not Windows, so 10.10.10.0/24 is expected to work. If it does not, the
  fallback is **192.168.56.0/24 with the same last octets**.
- **Host firewall.** Windows treats the host-only adapter as an unidentified (Public) network.
  The Windows firewall stays on for it, and simulations target lab VMs only, never the host.
- **No routing.** Windows IP forwarding and Internet Connection Sharing stay off, so the host
  does not route lab traffic onwards. Phase 13 checks this with `Get-NetIPInterface` (the
  Forwarding column) and checks that ICS is not enabled.
- **Why NAT rather than NAT Network.** Plain NAT gives each VM its own private NAT, so VMs cannot
  talk to each other over the internet adapter. All VM-to-VM traffic is forced onto `SOC-Lab`.
- **Never bridged.** No VM gets a bridged adapter. Phase 13 checks this with
  `VBoxManage showvminfo <vm> --machinereadable`.

VM sizes (designed for 15.7 GB, 2026-12-13). VirtualBox has no dynamic memory, so each VM's RAM is
reserved while it runs.

| Host | Role | Lab IP | vCPU | RAM | Disk (dynamic VDI) | Powered on |
|---|---|---|---|---|---|---|
| Host laptop | Analyst workstation, VirtualBox host, Python engine, Streamlit | 10.10.10.1 | 8 threads | 15.7 GB usable (~5 GB kept for Windows) | ~192 GB free on C: | Always |
| `soc-server` | Ubuntu Server 24.04 LTS: Wazuh all-in-one + Python analysis layer | 10.10.10.10 | 4 | **6 GB** (below Wazuh's documented 8 GiB) | 60 GB | Every lab session |
| `win11-ep01` | Windows 11 Enterprise 25H2 evaluation (EFI, Secure Boot, TPM 2.0) | 10.10.10.20 | 2 | **4 GB** (Windows 11 minimum) | 64 GB (Windows 11 minimum) | Every lab session |
| `attacker` | Linux VM for network simulations (optional; decided in Phase 18) | 10.10.10.50 | 1 | 1 GB | 15 GB | Only during simulations, only if the RAM check passes |
| `ubuntu-ep01` | Linux endpoint (stretch goal) | 10.10.10.30 | 1 | 2 GB | 20 GB | Only while the Windows VM is off |

Core lab RAM: 6 + 4 = **10 GB for VMs**, plus about 0.5 GB of VirtualBox overhead, which leaves
about 5 GB for Windows, VS Code and one browser tab for the dashboards. In total 6 vCPUs run on
4 physical cores (8 threads). That is acceptable for an idle-heavy lab, but expect a slow Wazuh
install, especially in NEM mode.

**Disk budget.** Disk is the tighter limit on this laptop. Worst case, with all four VM disks
full plus two snapshots per core VM, is about 140 GB, which would leave about 50 GB free on C:.
Rules: keep **at least 30 GB free**, keep at most two snapshots per VM, and delete old snapshots
before taking new ones.

**Honest assessment: is 15.7 GB enough to run Wazuh and Windows together?** Only at reduced
sizes. The laptop is sold as 16 GB, but Windows reports 15.7 GB usable. A Windows 11 host with
VBS also needs more memory than macOS did, and WSL2 can hold extra memory (`vmmem`):

- Wazuh's documented all-in-one size (8 GiB) plus Windows 11 (4 GB) is 12 GB. That would leave
  the host about 3.5 GB, so it would page heavily and both VMs would stall. **Not recommended.**
- The design above (6 + 4 GB) is the largest that leaves the host enough room. It runs Wazuh
  **below its documented minimum**. That is generally fine for one or two agents and short
  retention, but it may be unstable under load (for example during a brute-force burst).
  Phase 14 sets the Wazuh indexer's JVM heap explicitly, following Wazuh's current
  documentation.
- **Measured 2026-12-13:** only **4.4 GB** was free with everyday apps open. Every lab session
  therefore starts with the RAM routine in section 7.3.

If the 6 + 4 GB design proves unstable in Phase 14, fall back in this order:

1. **Lighter Wazuh.** Shorter index retention, unused Wazuh modules disabled (for example
   vulnerability detection), and the indexer heap lowered. `soc-server` stays at 6 GB.
2. **Lightest working setup.** Run `soc-server` as a **Wazuh manager only** (no indexer or
   dashboard) in **3 GB**.
   - The manager still decodes events and runs the custom rules, and it writes `alerts.json` and
     `archives.json`.
   - The Python engine and the Streamlit dashboard read those files, so they replace the Wazuh
     dashboard as the analyst interface.
   - Phase 17's `wazuh-logtest` validation is unaffected.
   - **Trade-off:** no Wazuh dashboard screenshots or searches. Those would need a short,
     separate session with the full stack and Windows off.

### 3.3 Security boundaries

| Boundary | Control | Why it matters |
|---|---|---|
| Lab ↔ physical networks (home, university) | **No bridged adapters.** `SOC-Lab` is a VirtualBox host-only network with no physical adapter. Windows IP forwarding and Internet Connection Sharing stay off (checked in Phase 13 with `Get-NetIPInterface`), so the host laptop does not route lab traffic onwards. | Attack simulations must never reach real networks or other people's devices. |
| Lab ↔ host laptop | The host laptop is on `SOC-Lab` (it needs the dashboards and SSH), so the Windows firewall stays on for the host-only adapter and simulations target lab VMs only. Security tools are never installed on the host laptop. | A host-only network makes the host reachable from the VMs. A simulation must not touch the analyst's own machine. |
| Lab ↔ Internet | Internet only through a second VM network adapter on the hypervisor's NAT network, connected for installs and updates and **disconnected during attack simulations**. | Prevents accidental real-world traffic; mirrors an enterprise egress control. |
| Host ↔ SOC server | Dashboards (443 for Wazuh, 8501 for Streamlit) and SSH (22) reachable from the host only (Ubuntu `ufw`). | Management interfaces should not be reachable from endpoints. A compromised workstation should not be able to reach the SIEM admin plane. |
| Endpoints ↔ SOC server | Endpoints may reach only 1514/1515 on the manager. | Least privilege: agents need only the event and enrolment ports. |
| Indexer | 9200 bound locally in the all-in-one deployment. | The data store should not be exposed to the lab network. |
| Analysis layer ↔ AI | Only redacted, structured incident data goes to a **local** model. External APIs only with explicit authorisation. | Logs contain usernames, hostnames and IPs. Logs are also untrusted input (prompt injection). |
| Response automation ↔ endpoints | Dry-run default, human approval, audit log. | Automation acting on a false positive is itself an incident. |

### 3.4 Ports and protocols

| Port | Protocol | From → To | Purpose |
|---|---|---|---|
| 1514 | TCP | Agent → Manager | Event forwarding (encrypted with a per-agent key) |
| 1515 | TCP | Agent → Manager | Agent enrolment/registration (TLS) |
| 55000 | TCP/HTTPS | Dashboard/analyst → Manager | Wazuh server REST API |
| 9200 | TCP/HTTPS | Manager (Filebeat), Dashboard → Indexer | Indexing and searching data |
| 443 | TCP/HTTPS | Analyst browser → Dashboard | Web UI |
| 8501 | TCP/HTTP | Analyst browser → Streamlit dashboard | Streamlit's default port. Software track: `localhost` only. Lab: host only, via `ufw`. |
| 22 | TCP/SSH | Host → SOC server | Administration, VS Code Remote-SSH |

Exact port behaviour will be verified against the installed Wazuh version's official
documentation in Phase 14.

---

## 4. Component-by-component explanation

Each component is described by **what it is**, **its job in this project**, **how a real SOC
uses it** and **what an interviewer might ask**.

### 4.1 Windows 11 endpoint

- **What:** A Windows 11 VM acting as an employee workstation, with deliberately configured logging.
- **Job here:** Produce realistic endpoint telemetry: authentication, process execution, account
  changes, persistence and network activity.
- **Important detail:** Windows does **not** log everything by default. We will configure:
  - **Advanced Audit Policy** (`auditpol`), for example logon, account management, process
    creation and "Other Object Access Events" (needed for scheduled-task Event 4698).
  - **Command-line logging** in process creation events (4688).
  - **PowerShell Script Block Logging** (4104).

  The SOC is only as good as its telemetry. A missing audit policy is a blind spot, not a quiet
  network.
- **Real SOC:** Workstations are the most common initial-access target, and endpoint logs are the
  primary evidence source in most L1 investigations.
- **Interview angle:** "Why didn't you see Event 4698 at first?" → Audit policy.

### 4.2 Ubuntu endpoint (optional)

- **What:** A small Linux server VM with a Wazuh agent.
- **Job here:** Adds Linux authentication telemetry (SSH brute force in `auth.log`) and shows that
  the SOC monitors more than Windows.
- **Honest note:** Not essential for the six scenarios. Build it only if RAM allows. A second OS
  helps but is not required.

### 4.3 Wazuh agent

- **What:** Lightweight software on each endpoint.
- **Job here:**
  - Reads the Windows Event Log channels using the `eventchannel` format.
  - Forwards events to the manager.
  - Also provides file integrity monitoring (including registry monitoring on Windows), security
    configuration assessment and system inventory.
- **Key fact:** By default the Windows agent collects the Application, Security and System
  channels.
  - **Sysmon and PowerShell channels must be added explicitly.**
  - The default Security channel query excludes some very noisy Event IDs. Check this before
    relying on them.
  - We will push agent configuration centrally from the manager using **agent groups**
    (`agent.conf`), as an enterprise would.
- **Interview angle:** "An endpoint stopped sending logs. How do you troubleshoot?"

### 4.4 Wazuh manager

- **What:** The analysis engine on the SOC server.
- **Job here:**
  - Receives events, **decodes** them (extracts fields) and evaluates **rules** (levels 0–15).
  - Writes alerts to `alerts.json`.
  - When `logall_json` is enabled, also writes **every** event to `archives.json`. The Python
    engine needs this to stay independent of Wazuh's rules.
  - Exposes the REST API (55000) and runs **active response** scripts.
- **Custom detections:**
  - Custom rules go in `local_rules.xml` or additional rule files, using IDs **100000–120000**.
  - Tested with `wazuh-logtest` before deployment.
- **Interview angle:** "What is the difference between a decoder and a rule?" · "Why might an event
  arrive but no alert fire?"

### 4.5 Wazuh indexer

- **What:** A search engine and data store based on OpenSearch.
- **Job here:**
  - Stores alerts (`wazuh-alerts-*`) and optionally all events (`wazuh-archives-*`).
  - Enables fast search and threat hunting.
  - Retention is managed with index lifecycle policies so the VM disk does not fill up.
- **Interview angle:** "What is log retention and why does it matter?" (investigations,
  compliance, storage cost).

### 4.6 Wazuh dashboard

- **What:** A web UI based on OpenSearch Dashboards.
- **Job here:** Alert triage, threat hunting queries, agent health, MITRE ATT&CK views and custom
  visualisations for the SOC dashboard (section 4.14).
- **Interview angle:** "Walk me through how you triage an alert in your SIEM."

### 4.7 Sysmon (System Monitor)

- **What:** A Microsoft tool that logs detailed process, network, file, registry and DNS activity
  to `Microsoft-Windows-Sysmon/Operational`.
- **2026 change:** Windows 11 now includes Sysmon as a **built-in optional feature** (disabled by
  default). Microsoft states that built-in Sysmon and standalone Sysinternals Sysmon **cannot
  coexist**. We choose one in Phase 15 after checking the endpoint's build. Either way, Sysmon needs
  a **configuration file**: we start from a reputable community baseline and tune it.
- **Event IDs we will rely on most:**

  | Sysmon ID | Meaning | Used in scenarios |
  |---|---|---|
  | 1 | Process creation (image, command line, parent, user, hashes) | 2, 3, 5, 6 |
  | 3 | Network connection (links a **process** to a connection) | 4, 6 |
  | 11 | File created | 3 |
  | 12 / 13 / 14 | Registry key create-delete / value set / rename | 3 |
  | 22 | DNS query (with requesting process) | 4, 6 |
  | 7, 8, 10 | Image load / CreateRemoteThread / process access | Threat hunting (stretch) |

- **Interview angle:** "What does Sysmon give you that Windows Security logs don't?" (parent
  process and hashes, process-to-network linkage, DNS with process, registry detail).

### 4.8 PowerShell logging

- **What:**
  - Script Block Logging (Event **4104**) records the code PowerShell actually ran, including
    content that was decoded from `-EncodedCommand`.
  - Module Logging (Event **4103**) records pipeline execution.
  - Both are written to `Microsoft-Windows-PowerShell/Operational`.
- **Why it matters:** Attackers obfuscate command lines. Event 4104 often shows the de-obfuscated
  script, which is critical for the investigation.

### 4.9 Python detection engine (the core of the project)

- **What:** An independent detection system written from scratch (spec Part 6). It has seven
  modules:
  1. log parser/normaliser
  2. detection engine
  3. correlation engine
  4. severity/confidence engine
  5. MITRE ATT&CK mapper
  6. report generator
  7. false-positive analyser
- **Input:**
  - **Now (software track):** public datasets (EVTX-ATTACK-SAMPLES `.evtx` files and OTRF
    Security-Datasets JSON), plus small hand-made fixtures for unit tests
  - **Later (lab track):** Wazuh `archives.json` (raw events, **not** Wazuh alerts, so detection
    stays independent) and EVTX exports from our own endpoint
- **Output:** Alerts, incidents (JSON) and Markdown reports. Incidents are written to a JSON file
  that Wazuh reads back, so analysts see everything in one dashboard.
- **Honest value statement — Wazuh already detects many of these behaviours.** The Python engine
  adds:
  - stateful, multi-source correlation over long time windows (awkward to express in Wazuh XML
    rules)
  - severity/confidence scoring that explains itself
  - detection logic that can be unit-tested
  - portability (the logic is not tied to one SIEM)
  - learning value: you understand detection because you built it
- **What it is not:** A production streaming SIEM. It processes batches or tails files, and it is
  sized for one lab, not 10,000 endpoints.
- **Build approach:**
  - The engine is built module by module in the software track (Phases 1–12), tested with pytest
    against public datasets. It is then re-validated on our own lab telemetry in the lab track.
  - Code lives in the `soc_engine` package inside `detection-engine/` (Python module names can't
    contain hyphens), with one sub-package per module.
  - The software track is developed on the university laptop in a project virtual environment
    (`.venv`), with no VMs.
  - The code must also run on **Python 3.12**, the version Ubuntu 24.04 ships for `soc-server`,
    so no features newer than 3.12 are used. This is checked properly only in the lab track,
    because 3.12 is not installed on the university laptop.

### 4.10 Threat intelligence module

- **What:** Enriches indicators (IPs, domains, file hashes) with reputation and context.
- **Sources (free tiers; check each provider's terms and rate limits before use):**
  - AbuseIPDB (IP reputation)
  - VirusTotal public API (hashes, domains, IPs; rate-limited, non-commercial)
  - AlienVault OTX
  - abuse.ch feeds: URLhaus, ThreatFox, MalwareBazaar, Feodo Tracker (API access requires a free
    account key)
- **Offline alternative (required by the spec):**
  - downloaded feed snapshots
  - a local IOC CSV
  - Wazuh **CDB lists**, so Wazuh can match IOCs itself
  - lookup caching
- **Build order:** Phase 7 (software track) builds the offline path first, and its tests never
  need the network. Online lookups are optional. Their API keys live in a git-ignored `.env`
  file, and no log data is sent to a provider without your authorisation. Wazuh CDB lists come in
  the lab track.
- **Honest note:** In an isolated lab, most indicators will be private lab IPs with no reputation
  data. We will plant **known test indicators** in the offline feed to prove the enrichment path
  works. Even *querying* an indicator on a public service reveals interest in it; real SOCs
  consider this.

### 4.11 MITRE ATT&CK mapper

- **What:** Maps detections to ATT&CK tactics and techniques, using the official ATT&CK STIX data
  **offline** (pinned version).
- **Job here:**
  - Validates technique IDs.
  - Attaches the **evidence** that justifies each mapping.
  - Exports an ATT&CK Navigator layer to visualise detection coverage.
- **Rule:** A mapping requires evidence. A connection to an external IP is not automatically
  T1071 "Application Layer Protocol".

### 4.12 Incident response module

- **What:** Playbooks (human-readable procedures) plus controlled automation.
- **Controls:**
  - **Dry-run by default** (prints what would happen).
  - **Explicit human approval** for any change.
  - **Append-only audit log** (who, what, when, why, result).
  - **Documented rollback** for every action.
- **Example lab actions:**
  - disable a local account
  - add a Windows Firewall block rule for a lab IP
  - stop a process

  Phase 11 (software track) builds the playbooks and a dry-run executor that cannot change
  anything. Real actions come later, in Phase 20 in the lab, via Wazuh active response or a
  remote management channel; the channel is decided then.
- **Real SOC:** L1 analysts usually *recommend* containment, and L2 or the IR team *approves and
  executes* it. The approval gate models that separation of duties.

### 4.13 AI investigation assistant (optional)

- **What:** An LLM-based helper that turns structured incident data into readable summaries,
  timelines, suggested next queries and report drafts.
- **Guardrails:**
  - **Local model by default.** No logs go to an external API without explicit authorisation.
  - **Input:** Structured, redacted incident JSON, not raw logs, wherever possible.
  - **Prompt injection:** Log fields are treated as data, not instructions. Fields are delimited,
    truncated and stripped of control characters.

    Honestly, these measures *reduce* injection risk but cannot eliminate it. **The real control is
    that the model has no privileges:** it cannot run commands, call tools or change incident state.
  - **Output schema** separates *verified evidence* (each item must cite an event that exists),
    *hypotheses* and *suggested next steps*. Cited event references are checked automatically.
  - All AI output is stored separately and labelled **"AI-generated — unverified"** until an
    analyst reviews it.
- **Normal chatbot vs SOC investigation assistant:**

  | Normal chatbot | SOC investigation assistant |
  |---|---|
  | Answers anything, from general knowledge | Works only from the supplied incident evidence |
  | Free-form answers | Structured output: evidence vs hypothesis vs suggestion |
  | No accountability for claims | Every factual claim must cite an event ID that is checked |
  | Input is a trusted user | Input contains attacker-controlled text (untrusted) |
  | May take actions via plugins | No execution rights; humans approve all actions |

- **Honest note:** Phase 10 is built on the university laptop. It has 16 GB RAM and integrated
  graphics only, and new software there needs your approval. Phase 10 therefore works as follows:
  - **Always built:** a **mocked LLM backend** for tests. It is a clearly labelled test double,
    so the guardrails can be tested without any model; it never pretends to be real AI output.
  - **Then one of:**
    - a small local model working from exported incident JSON. It runs on the host laptop (CPU
      only, with the VMs off); installing a model runtime needs your approval first.
    - an external API using public or synthetic data, **only with your explicit authorisation**
    - scoping the phase down

### 4.14 SOC dashboard

- **Approach:** Two dashboards, each for what it does best.
  - **Streamlit SOC dashboard (Phase 12, software track).** A small Python web app over the
    engine's own outputs (normalised events, alerts, incidents, scores, ATT&CK mappings). It
    works now, on public-dataset results, without any VM.
  - **Wazuh dashboard (lab track).** Agent health and Wazuh's own alerts. Engine incidents are
    also fed back into Wazuh (Phase 20), so Wazuh can show both data sets.
- **Honest value statement:** Wazuh already has a dashboard. Streamlit adds:
  - views of what only the engine knows: correlated incident timelines, and the factors behind
    each severity and confidence score
  - a demo that runs on a laptop without the lab, useful in interviews
  - practice building an analyst tool in Python
- **Controls:**
  - It is **read-only**: no response actions can be started from it.
  - It binds to `localhost` in the software track; in the lab it is reachable from the host only.
  - Event fields are shown as text, never rendered as HTML, because log content is
    attacker-controlled.

  | Spec requirement | Streamlit (software track, public datasets) | Wazuh (lab track) |
  |---|---|---|
  | Total security events | Count of normalised events | Archives index |
  | Total alerts; Critical/High/Medium/Low | Engine alerts and incidents (bands from Phase 5) | Wazuh alerts by rule level, plus engine incidents |
  | Endpoint health | — (no live agents in datasets) | Agent status |
  | Authentication failures | 4625 events by account, source and SubStatus | 4625 visualisation |
  | Suspicious processes | Process alerts (Sysmon 1, 4688, 4104) | Custom rule alerts |
  | Network alerts | Sysmon 3/22 detections | Custom rule alerts |
  | Incident status, investigation history | Engine incident records and timelines | Engine incidents fed back |
  | MITRE ATT&CK techniques | Mapped techniques with evidence | Wazuh MITRE view + Navigator layer |

---

## 5. Technology stack and justification

| Layer | Choice | Version policy | Why this choice | Alternatives considered |
|---|---|---|---|---|
| Hypervisor | **VirtualBox 7** (decided 2026-12-13) on the Windows 11 Home host laptop | Current 7.2.x maintenance release, pinned in Phase 13 (7.0.18 installed now) | Free; provides EFI, Secure Boot and a virtual TPM 2.0 for Windows 11. Windows 11 Home has no Hyper-V role, so Hyper-V isn't an option. With VBS on, VirtualBox runs on top of the Windows hypervisor (slower; section 3.2). | Hyper-V (needs Windows Pro), VMware Workstation Pro (free for personal use, but not chosen) |
| SIEM | **Wazuh 4.14.x (latest stable)** | Pin the exact version in Phase 14 | Free, open source, agent + SIEM + XDR in one, built-in ATT&CK mapping, widely used by SMBs and MSSPs. Concepts transfer to Splunk and Sentinel. | Wazuh 5.0 (still a **release candidate**: not for this project unless it reaches stable first), Security Onion (heavier), Elastic (licensing and resource cost) |
| SOC server OS | **Ubuntu 24.04 LTS Server** | LTS, supported by the Wazuh quickstart | Long-term support; well documented | Ubuntu 26.04 (Wazuh 4.14 support unconfirmed) |
| Endpoint OS | **Windows 11 Enterprise 25H2, 90-day evaluation** (licensed for test environments) | Install in Phase 13; snapshot immediately | Matches typical UK corporate workstations | Windows 10 (end of support) |
| Endpoint telemetry | Windows Security log + Advanced Audit Policy, **Sysmon** (built-in or standalone), PowerShell 4103/4104 | Sysmon config versioned in Git | These are the core evidence sources for L1 Windows investigations | — |
| Network analysis | **Wireshark / tshark** inside the Windows VM, tcpdump on Linux VMs, Sysmon 3 and 22 | Current stable | Manual packet analysis plus endpoint-side network telemetry. Wireshark runs inside the Windows VM only, never on a host laptop. | Suricata/Zeek as an optional stretch (see note) |
| Detection | Wazuh XML rules, **Sigma**, Python 3.12+ (developed on 3.14) | Rules versioned and tested; Wazuh and Sigma rules marked **"pending lab validation"** until Phase 17 | Sigma is the industry's vendor-neutral rule format; Python provides independent logic | — |
| Python libraries | stdlib first; `pytest`, `python-evtx` (Phase 1); later `PyYAML`, `Jinja2`, `streamlit`; `requests` only if online threat-intel lookups are added | `requirements.txt` with pinned versions | Few dependencies, each justified when introduced | Heavy frameworks (unnecessary) |
| Dashboard | **Streamlit** over the engine's outputs (Phase 12) + Wazuh dashboard (lab) | Pinned in `requirements.txt` | Pure Python, so no web front-end skills are needed; runs locally with no server set-up. Section 4.14 explains what it adds over Wazuh. | Grafana (needs a data source and server), Flask + JavaScript (much more code), Wazuh dashboard only (cannot show the engine's scoring explanations well) |
| Attack simulation | **Atomic Red Team** (`Invoke-AtomicRedTeam`), safe native PowerShell scripts | Pin the atomics commit used | Small, documented tests mapped to ATT&CK; industry standard | Caldera (heavier; not needed) |
| Threat intel | MITRE ATT&CK STIX data, AbuseIPDB, VirusTotal, OTX, abuse.ch; offline feeds + Wazuh CDB lists | ATT&CK version pinned | Free and widely used; offline path required | Commercial TI (not free) |
| AI (optional) | Mocked backend for tests; local LLM runtime with a small open-weight model; external API only with authorisation | Decided in Phase 10 | Keeps logs on the machine | — |
| Automation | Python, PowerShell, Bash, Wazuh REST API and active response | — | Skills named in L1 job descriptions | — |
| Version control | Git + GitHub | — | Portfolio and change history | — |
| Diagrams/docs | Markdown + Mermaid (exported to PNG) | — | Diffable, renders on GitHub | draw.io (optional) |

**Note on network monitoring.** Wireshark is an *analysis* tool, not a continuous monitoring
sensor. A real SOC would run an IDS or network security monitoring sensor (Suricata/Zeek) on a
SPAN port or TAP. This project uses Sysmon 3/22 for continuous, endpoint-side network telemetry
and Wireshark for deep-dive investigation. Suricata or Zeek is an **optional stretch** only if
hardware allows: it is not added just to look impressive.

---

## 6. Data flow: endpoint → SIEM → investigation

Worked example: a failed logon on the Windows endpoint.

```mermaid
sequenceDiagram
    autonumber
    participant EP as WIN11 endpoint
    participant AG as Wazuh agent
    participant MG as Wazuh manager
    participant IX as Wazuh indexer
    participant DB as Wazuh dashboard
    participant PE as Python engine
    participant AI as AI assistant (optional)
    participant AN as Analyst
    EP->>EP: Failed logon → Event 4625 written to Security log
    AG->>EP: Reads Security / Sysmon / PowerShell channels
    AG->>MG: Forwards event (1514/TCP, encrypted)
    MG->>MG: Decode fields → evaluate rules (built-in + custom 100000+)
    MG->>IX: Alerts (and archived events) via Filebeat (9200/TCP)
    AN->>DB: Triage alert in dashboard
    DB->>IX: Search query
    PE->>MG: Read archives.json (all raw events)
    PE->>PE: Normalise → detect → correlate → score → enrich → map ATT&CK
    PE->>MG: Write incidents.json (ingested back as events)
    PE->>AI: Redacted incident JSON (no execution rights)
    AI-->>AN: Draft summary labelled "AI-generated — unverified"
    AN->>AN: Verify against evidence, decide on response
    AN->>PE: Approved action → playbook (dry-run first, audit-logged)
```

**Step by step:**

1. **Generation.** Windows writes Event 4625 (with status codes explaining *why* the logon failed)
   to the Security log.
2. **Collection.** The Wazuh agent subscribes to the event channel and forwards the event,
   encrypted, to the manager.
3. **Analysis.** The manager decodes the event into fields (`win.eventdata.targetUserName`,
   `ipAddress`, ...) and evaluates rules. Matches above the alert threshold become alerts.
   With `logall_json`, every event is also archived.
4. **Storage.** Filebeat ships alerts and archives into the indexer.
5. **Triage.** The analyst sees the alert in the dashboard and begins the L1 workflow.
6. **Independent analysis.** The Python engine:
   - normalises raw archived events into a common schema
   - runs its own detectors
   - correlates alerts into incidents
   - scores severity and confidence
   - enriches with threat intelligence
   - maps to ATT&CK
7. **Feedback.** Incidents are written back so Wazuh can display them.
8. **Assistance (optional).** The AI drafts a summary. It is stored separately and labelled
   unverified.
9. **Response.** The playbook recommends actions. Nothing changes without analyst approval, and
   dry-run comes first.
10. **Closure.** The analyst writes the report, records the decision and closes or escalates the
    incident.

**Two cross-cutting requirements:**

- **Time.** All VMs must use NTP and the engine normalises to **UTC**. Correlation and timelines
  are meaningless if clocks disagree.
- **Normalised schema (draft).** `timestamp_utc`, `host`, `source` (security/sysmon/powershell/linux),
  `event_id`, `user`, `logon_id`, `src_ip`, `dst_ip`, `dst_port`, `process_guid`,
  `process_image`, `command_line`, `parent_image`, `hashes`, `raw_ref`. The field names will be
  finalised in Phase 1 (the parser), informed by common industry schemas.

---

## 7. Hardware and software requirements

From 2026-12-13 the project uses **one machine**: your personal Windows laptop (the "host
laptop") for both the lab and further engine work. The university laptop (Phases 1–12) and the
Intel MacBook (briefly planned as lab host on 2026-12-07) are no longer used.

### 7.1 Machines

**Host laptop (lab host and only development machine, from 2026-12-13).** Your own device, full
admin rights. The specs below were measured read-only on 2026-12-13.

| Item | Value | Implication |
|---|---|---|
| Device | Infinix INBOOK X2 Slim, your own | Full admin rights |
| OS | **Windows 11 Home** Single Language (build 26200) | No Hyper-V role or Hyper-V Manager, so the lab uses VirtualBox (section 3.2) |
| CPU | Intel Core i7-1195G7, 2.9 GHz: **4 cores, 8 threads** | At most about 6 vCPUs across running VMs |
| Virtualisation | VT-x on; the Windows hypervisor is running (VBS active, WSL2 installed) | VirtualBox runs on top of the Windows hypervisor (slower "NEM" mode) unless you choose to turn VBS off (section 3.2) |
| RAM | **15.7 GB usable** (16 GB nominal); 4.4 GB free with everyday apps open | Wazuh + Windows fit only at reduced sizes (section 3.2) |
| Storage | 476 GB SSD, **~192 GB free** on C: | Enough for the core VMs plus a few snapshots; keep at least 30 GB free (section 3.2) |
| Hypervisor | VirtualBox 7.0.18 installed | Upgrade to a supported 7.2.x in Phase 13 |
| Python | Python 3.13.5 (already installed, per-user) and 3.11 (system). The project `.venv` uses **3.13.5** | Code stays compatible with Python 3.12 for `soc-server` |
| Test suite | See the Phase 13 row in section 8 for the result on this laptop | The software track is reproduced on the lab host |

### 7.2 Resource allocation (lab track)

VM sizes are in [section 3.2](#32-network-topology-and-addressing), designed for the host
laptop's 15.7 GB. Two points to note:

- **Wazuh's documented minimum.** Wazuh's quickstart sizes an all-in-one deployment for 1–25
  agents at **4 vCPU, 8 GiB RAM, 50 GB disk**.
  - On this laptop the lab gives it only **6 GB**, with the indexer's memory (JVM heap) reduced to
    fit. That generally works for one or two agents, but it is **below the official minimum**.
    Section 3.2 lists the fallbacks, down to a 3 GB manager-only server.
  - Phase 14 reviews which optional Wazuh modules, and how much data retention, the VM can afford.
- **VMs running at once.** The core lab is `soc-server` plus `win11-ep01`. The attacker VM runs
  only during network-based simulations, and only if the RAM check passes. The Ubuntu endpoint is
  a stretch goal and runs only while the Windows VM is off.

### 7.3 RAM check and session routine (lab track)

**Measured on the host laptop (2026-12-13), with everyday apps open:** only about **4.4 GB** was
free. The two core VMs need about 10.5 GB, so every lab session starts with the same routine:

1. Close the browser and other heavy apps, and stop WSL2 (`wsl --shutdown`), which otherwise
   holds memory in `vmmem`. A fresh restart before a long lab session helps.
2. Check that at least **11 GB** is available (10 GB for the VMs plus a margin) before starting
   both core VMs, and **1.5 GB more** before starting `attacker`. These thresholds are
   provisional and are re-checked in Phase 13.
3. Start `soc-server` and wait for Wazuh to report healthy.
4. Start `win11-ep01`.
5. During the session, watch memory in Task Manager. If available memory drops below about
   1 GB, or the disk shows constant paging, shut down `win11-ep01` first.

If 11 GB cannot be reached even after a restart, use the lighter setups in section 3.2.

Phase 13 includes a small `[WINDOWS POWERSHELL — HOST LAPTOP]` script that does the step-2 check
(available memory from `Get-CimInstance Win32_OperatingSystem`) before starting VMs with
`VBoxManage startvm --type headless`.

### 7.4 Software (all free)

| Software | Where it runs | Status |
|---|---|---|
| Python | Host laptop: **3.13.5** (already installed) with the project `.venv`; `soc-server`: Ubuntu's Python 3.12 | `.venv` created 2026-12-13 |
| Python packages (`pytest`, `python-evtx`, `streamlit` and others) | `.venv` on the host laptop | Pinned in `requirements*.txt`; installed 2026-12-13 |
| Public datasets (EVTX-ATTACK-SAMPLES, OTRF Security-Datasets) | `detection-engine/datasets/` (git-ignored) | Pinned to a commit, SHA-256 verified; re-downloaded on the host laptop 2026-12-13 |
| Git, VS Code | Host laptop | Installed |
| VirtualBox 7 (7.2.x, Windows hosts package) | Host laptop | 7.0.18 installed; upgrade in Phase 13 |
| Ubuntu Server 24.04.x LTS ISO | `soc-server` (and optional Linux VMs) | Phase 13 |
| Windows 11 Enterprise 25H2 evaluation ISO | `win11-ep01` | Phase 13 |
| Wazuh 4.14.x | `soc-server` (agent on endpoints) | Phase 14 |
| Sysmon + configuration baseline | `win11-ep01` | Phase 15 |
| Atomic Red Team | Inside `win11-ep01` only | Phase 18 onwards |
| Wireshark | Inside `win11-ep01` only | Phase 19 |
| Local LLM runtime (optional) | Ollama with `llama3.2:3b` (or `qwen2.5:3b`), host laptop only, CPU only and with the VMs off; installing it needs your approval | Phase 10 real-model run |

All ISOs and installers are downloaded from official sources and **checksum-verified**.

### 7.5 Device and network policy

**Host laptop (lab host):**

- **Security tools inside VMs only.** Atomic Red Team, Wireshark and Sysmon are never installed on
  the host laptop itself.
- **Host security stays on.** Defender, the Windows firewall and VBS stay enabled. Turning VBS or
  the Windows hypervisor off (section 3.2) is your decision only, made explicitly, never as a
  quiet workaround.
- **New software only with your approval.** Python packages go in the project `.venv`; anything
  else is asked about first.
- **Public datasets.** Download only the files a phase needs, preferring files without
  attack-tool payloads. If Defender flags anything, work stops and you are told.
- **Contained simulations.**
  - Attack simulations run only on the isolated `SOC-Lab` host-only network, and they target lab
    VMs only, never the host laptop.
  - A snapshot is taken first (`VBoxManage snapshot <vm> take ...`), and the VMs' NAT adapters
    are disconnected (`setlinkstate2 off`).
  - No bridged adapters, ever.

---

## 8. Project roadmap

### Order of work: software track first, then the lab

The university laptop could not run VMs, so by your decision (2026-12-07) the work is split into two
tracks. The lab track runs on your personal Windows laptop (decided 2026-12-13):

1. **Done, on the university laptop: the software track (Phases 1–12).**
   - Every software component is built and tested with pytest on public attack datasets, in
     place of our own lab logs:
     - **EVTX-ATTACK-SAMPLES**: small `.evtx` files, each showing one attack technique
     - **OTRF Security-Datasets**: JSON exports of recorded attack simulations
   - Wazuh and Sigma rules are written in this track and marked **"pending lab validation"**.
2. **Next, on the host laptop with VirtualBox 7: the lab track (Phases 13–21).**
   - VM setup, Wazuh, Sysmon and attack simulations.
   - Everything from the software track is then re-tested on our own lab logs, and the Wazuh and
     Sigma rules are finally tested in Wazuh.

**Honest trade-off:** public datasets were recorded in other people's labs. Hostnames, settings
and noise levels differ from ours, so passing tests on them is necessary but not sufficient.
Every detection is re-validated in the lab track before it counts as lab-proven.

### Working method for every phase

Every phase follows the same pattern, from the teaching rules in [CLAUDE.md](../CLAUDE.md):

1. **Concepts first.** What we are building and why a SOC needs it.
2. **Exact steps.** Commands labelled by machine, with expected output.
3. **Validation.** A test procedure plus your actual output.
4. **Evidence.** Screenshots or logs saved to `screenshots/` or `test-results/`.
5. **Troubleshooting.** Common failures and how to diagnose them.
6. **Team-lead questions.** A short interview-style check of your understanding.

A phase is complete only when its exit criteria are met. In the software track, that means its
pytest tests pass. Each software phase also follows the six-step workflow in
[CLAUDE.md](../CLAUDE.md): plan → code with tests → all tests pass → status update → commit →
explanation and three team-lead questions.

### Roadmap and status

Status key: ✅ Done (tests pass) · ⏳ In progress / next · ⬜ Not started · 📋 Planned (outside the fast lab scope)

| # | Track | Phase | Main outputs | Exit criteria (must be demonstrated) | Est. hours | Status |
|---|---|---|---|---|---|---|
| 0 | — | Planning & repository | Spec, CLAUDE.md, this plan, repo skeleton, private GitHub repo | Plan reviewed by you | 2 | ✅ Reviewed 2026-12-07 (order of work updated the same day) |
| 1 | Software | Log parser & normaliser (Module 1) | Python environment, readers for EVTX and OTRF JSON datasets, normalised event schema, fixtures, dataset download script | All parser tests pass on fixtures **and** on real public dataset files | 8–12 | ✅ Done 2026-12-07 (78 tests pass, incl. 7 public files) |
| 2 | Software | Detection rules engine (Module 2) | Rule framework and detections for **all six scenario behaviours**, detection register entries | Each detection has a true-positive and a benign test, passing on dataset samples or fixtures | 12–16 | ✅ Done 2026-12-07 (15 rules; 203 tests pass; public-file results match expectations; lab validation pending) |
| 3 | Software | Wazuh & Sigma rule authoring | Custom Wazuh XML rules (IDs 100000+) and Sigma YAML for each detection; offline syntax checks | XML well-formed and Sigma rules pass the Sigma CLI check; every rule marked **"pending lab validation"** until Phase 17 | 6–8 | ✅ Done 2026-12-07 (30 Wazuh + 23 Sigma rules; `sigma check` 0 issues; offline Wazuh model and Sigma evaluator agree with the Python rules on samples and 7 public files; 479 tests pass; all rules pending lab validation) |
| 4 | Software | Correlation engine (Module 3) | Alert grouping into incidents, sequence detection, timelines | A multi-stage dataset produces one incident with the correct timeline | 10–14 | ✅ Done 2026-12-07 (synthetic scenario-6 dataset: 7 alerts -> 1 five-stage incident + 1 unrelated, exact timeline incl. context events; public files correlate as expected; 512 tests pass) |
| 5 | Software | Severity & confidence engine (Module 4) | Explainable scoring, documented weights and bands | Every score lists its contributing factors; band thresholds tested | 6–8 | ✅ Done 2026-12-07 (points model with documented weights, bands and P1–P4 matrix; scenario 6 = P1 critical/high; YAML asset inventory via safe_load; 554 tests pass; weights re-checked on lab data in Phase 21) |
| 6 | Software | MITRE ATT&CK mapper (Module 5) | Offline ATT&CK data (pinned version), evidence per mapping, Navigator layer | Every mapping validates against the pinned ATT&CK data and cites its evidence | 6–8 | ✅ Done 2026-12-07 (ATT&CK Enterprise v20.1 pinned by commit and SHA-256, committed subset; reviewed rationale and tactic per rule/technique, alert reasons and evidence events per mapping; Python, Wazuh and Sigma tags all checked; Navigator layer 4.5 coverage and incident layers; 608 tests pass) |
| 7 | Software | Threat intelligence enrichment | Offline IOC feeds and lists (pinned snapshots), enrichment of IPs, domains and hashes, caching; optional online lookups | A planted test IOC is enriched offline; the tests need no network | 4–6 | ✅ Done 2026-12-07 (IOC extraction from evidence; CSV list + pinned plain snapshots; exact, parent-domain and CIDR matching with mandatory expiry; planted TEST indicators raise scenario 6 confidence 85 -> 100 and never match public data; optional AbuseIPDB/VirusTotal lookups, off by default, public indicators only, cached; tests use no network; 694 tests pass) |
| 8 | Software | False-positive analyser (Module 7) | Allowlists with justification and expiry, baseline checks, tuning records | Benign test cases are suppressed or down-scored with a recorded reason | 6–8 | ✅ Done 2026-12-07 (allowlist with justification, owner and expiry, rule-scoped, judged on the activity day; baseline of known-good behaviour, only used after its own period; threshold review from rule hits on known-good data; 6 tuning records tied to register tests; per-incident decision so an explained alert linked to an unexplained one stays visible; review day: 1 suppressed, 4 down-scored, 1 kept; scenario 6 stays P1; 776 tests pass) |
| 9 | Software | Incident report generator (Module 6) | Markdown reports with every field the spec requires | Report generated for a dataset incident; required-fields test passes | 6–8 | ✅ Done 2026-12-07 (one Markdown report per incident from a Jinja2 template, all 12 Module 6 fields checked on scenario 6 and every public dataset incident; every log value escaped, URLs and indicators defanged, invisible characters shown; response steps per rule, approval-gated; analyst conclusion stays pending until a person records it; scenario 6 examples in investigation-reports/examples; 823 tests pass) |
| 10 | Software | AI investigation assistant (offline/local or mocked LLM) | Redaction, prompt builder, output schema, evidence-citation checks, mock backend, optional local model | Injection test log does not change behaviour; claims citing non-existent events are flagged | 10–14 | ✅ Done 2026-12-07 with mock backends (pseudonymised report data in a random-nonce JSON block; JSON-schema answer; claims citing non-existent or unseen events move to "unsupported"; engine fields, commands and verdict statements flagged; the injection log leaves every engine result unchanged and a fooled mock is caught; output git-ignored in ai-investigation/output, labelled AI-generated, unverified; 866 tests pass). Real backends ✅ written 2026-12-07, tested with a fake Ollama server and a fake API client (972 tests pass): Ollama on localhost (no proxy, no redirects, context-size check, labelled mock fallback) and an optional external API (off by default; SHA-256-verified public datasets only). Real-model run ✅ 2026-12-16 on the host laptop: Ollama 0.40.22 (official installer, SHA-256 and signature checked; 127.0.0.1 only; no auto-start) with `llama3.2:3b`, CPU only, both VMs off; 4 real lab incidents: 3 answers passed the checks, 1 flagged (over-citation), and the first try of the largest was refused by the context-size check; answers cite real events but are shallow (review in ai-investigation/README.md) |
| 11 | Software | IR playbooks & dry-run automation | Four playbooks, dry-run executor, approval gate, audit log, rollback plans | Dry-run produces the planned actions and audit entries; no real action is possible in dry-run | 8–12 | ✅ Done 2026-12-07, dry run only (four playbooks from spec Part 8; ten actions with rollback; targets from the report, never internal addresses or service accounts; destructive actions blocked without an approval by another person that names the action's digest; append-only SHA-256 hash-chained audit log whose verifier finds changed, removed or reordered entries; a static test shows the package cannot run programs, open connections or write files other than the audit log; 901 tests pass). Real actions: Phase 20 (lab) |
| 12 | Software | Streamlit SOC dashboard | Read-only dashboard over the engine's outputs: events, alerts by severity, authentication failures, suspicious processes, network alerts, incidents with timelines, ATT&CK techniques | Data functions unit-tested; the app starts and shows public-dataset results; bound to `localhost` | 8–12 | ✅ Done 2026-12-07 (Streamlit 1.68 over the engine's results for the synthetic samples, every downloaded public dataset and the user's own files: events by source, alerts by severity, incidents by priority, 4625s by account, source and SubStatus, process and network alerts, incidents with timelines, score factors, false-positive decisions, threat intelligence, ATT&CK techniques with evidence; data functions unit-tested; the app tested headless with Streamlit AppTest on samples and public data, and a hostile log value stays plain text; read-only and text-only checked statically; listens on 127.0.0.1 only (live check), no usage statistics; 924 tests pass). Visual check in a browser: ⏳ yours. 2026-12-15: demo mode for a free hosted demo prepared and tested (public datasets only, "Demo data" banner, `streamlit_demo.py`); not deployed |
| 13 | Lab (host laptop) | Lab environment | Host laptop specs recorded ✅ (2026-12-13); VirtualBox upgraded to a pinned 7.2.x; execution mode checked (native VT-x vs on top of the Windows hypervisor); `SOC-Lab` host-only adapter (10.10.10.0/24, fallback 192.168.56.0/24); checksum-verified ISOs; `soc-server` 6 GB / `win11-ep01` 4 GB (EFI, Secure Boot, TPM 2.0); snapshots within the disk budget; PowerShell RAM-check script | VMs reach each other and the host on `SOC-Lab`; no bridged adapters; NAT cable can be disconnected; Windows IP forwarding and ICS off; at least 30 GB disk free; clean snapshots exist | 4–8 | ✅ 2026-12-14: VirtualBox 7.2.22, `SOC-Lab` 10.10.10.0/24, both VMs built unattended; sizes reduced to fit RAM (`soc-server` 4 GB / 4 vCPU, `win11-ep01` 3 GB / 2 vCPU, Secure Boot and TPM off, see `installation/lab-setup.md`); offline snapshots |
| 14 | Lab (host laptop) | Wazuh SIEM deployment | Wazuh all-in-one, hardened (firewall, changed passwords, secrets off Git), `installation/wazuh-setup.md` | All Wazuh services healthy; dashboard reachable from the host only; version pinned | 4–8 | ✅ 2026-12-13: Wazuh 4.14.11 all-in-one, services healthy, ufw allowlist |
| 15 | Lab (host laptop) | Windows endpoint telemetry | Audit policy, Sysmon + config, PowerShell logging, Wazuh agent with Sysmon/PowerShell channels | Test actions produce 4624/4625/4688/4698/4720/4104 and Sysmon 1/3/11/13/22 **and** each appears in Wazuh | 6–10 | ✅ 2026-12-14: audit policy, PowerShell logging, Sysmon 15.30, agent Active; confirmed in Wazuh: 4624, 4625 (Scenario 1), 4634, 4672, 4688, 4104, Sysmon 1. 2026-12-16: 4698, 4720, Sysmon 3/11/13/22 also confirmed in Wazuh with safe test actions (details in installation/lab-setup.md) |
| 16 | Lab (host laptop) | Telemetry validation & L1 fundamentals | Telemetry coverage matrix, normal-activity baseline, `archives.json` enabled, parser extended to our own Wazuh archives and EVTX exports | Parser handles our own logs; you can find any listed Event ID and explain its key fields | 6–8 | 📋 Planned (fast scope: only the event checks Scenarios 1–2 need) |
| 17 | Lab (host laptop) | Validate Wazuh & Sigma rules | `wazuh-logtest` and live-event tests for every Phase 3 rule; detection register "actual result" filled in; "pending lab validation" replaced by the results | Each rule fires on its true-positive test and stays quiet on its benign test | 6–8 | 🟡 2026-12-14: Scenario 1 rules 100100–100102 validated live (wazuh-logtest cannot run eventchannel rules); fixed a PCRE2 size fault (100120) and level-0 sibling shadowing (13 rules). 2026-12-15: 100102 scope re-tested live; Scenario 2 rules 100110–100114 validated live; 100140 not validated (Sysmon logged no network events); the rest 📋 planned 2026-12-16: Scenario 3 (persistence) validated, 9 more Wazuh rules lab-validated. 2026-12-16: Scenario 5 (accounts) validated; 100150–100152 lab-validated after fixing removals firing 100150. 2026-12-16: Scenario 4 (network) validated except 100144; 100141, 100142, 100145 lab-validated; 100145 and PY-NET-001 fixed. |
| 18 | Lab (host laptop) | Attack simulations: scenarios 1, 2, 3 and 5 | Controlled simulations, engine run on our own logs, investigations, reports | Expected = actual in the detection register for each scenario; reports written | 16–20 | 🟡 2026-12-14: Scenario 1 done (`scenarios/brute-force/README.md`, Wazuh and Python engine on our own logs, 3 incident reports). 2026-12-15: Scenario 1 re-run after a `soc-server` restore; Scenario 2 done (`scenarios/powershell/README.md`, 7 tests, 3 incident reports). 3 and 5 📋 planned 2026-12-16: Scenario 3 (persistence) validated, 9 more Wazuh rules lab-validated. 2026-12-16: Scenario 5 (accounts) validated; 100150–100152 lab-validated after fixing removals firing 100150. 2026-12-16: Scenario 4 (network) validated except 100144; 100141, 100142, 100145 lab-validated; 100145 and PY-NET-001 fixed. |
| 19 | Lab (host laptop) | Attack simulations: scenarios 4 (network) and 6 (multi-stage) | Packet captures, beaconing analysis, correlated multi-stage incident, reports | Beaconing process identified from endpoint and packet evidence; one consolidated incident | 14–18 | 📋 Planned (outside fast scope) |
| 20 | Lab (host laptop) | Live response & dashboards on lab data | Approved real actions with rollback; engine incidents in Wazuh; Streamlit and Wazuh dashboards on lab data | Each action executed with approval, audit-logged and rolled back; every section 4.14 metric visible | 8–12 | 🟡 2026-12-16: live Python feed done (Wazuh alerts every 5 s through an SSH tunnel and a read-only indexer account; engine incidents and Wazuh alerts on the Streamlit dashboard, refreshed every 5 s; tested offline and live). Real response actions 📋 planned |
| 21 | Lab (host laptop) | Re-test everything on our own lab logs | Every software-track test and detection re-run on lab telemetry; detection comparison (native Wazuh vs custom Wazuh vs Sigma vs Python vs correlated); results summary | Results table complete, including failures and limitations | 6–8 | 🟡 2026-12-16: scenarios 1–5 re-tested on their lab evidence (`python -m soc_engine.rulesets.lab` → [lab-detection-comparison.md](../test-results/lab-detection-comparison.md)): native vs custom Wazuh vs offline Wazuh model vs Sigma vs Python vs correlated incidents, plus dry-run response plans; SHA-256-pinned evidence; 4 differences, all explained; a verdict for every native alert at level 10+; all 14 committed lab incident IDs reproduced. Scenario 6 not run (multi-stage correlation validated on the synthetic fixture only) |
| 22 | Wrap-up | Portfolio documentation | README, architecture PNGs, screenshots, installation guides | Repo readable by a recruiter; secrets scan clean | 8–12 | 🟡 2026-12-16: final README pass (status, what works, quick start, limitations), as-built Mermaid diagrams in [architecture/README.md](../architecture/README.md) instead of PNGs (no online renderer), [demo video plan](demo-video-plan.md), Streamlit Cloud notes checked against the docs (not deployed: needs the user's account), docs link test. Screenshots for Scenarios 3–5 and the live feed pending |
| 23 | Wrap-up | Interview preparation & demo | Question bank, 2/5/10-minute pitches, CV and GitHub descriptions, demo plan | Mock interview completed using only things you actually built | 6–10 | 🟡 2026-12-16: [interview-prep.md](interview-prep.md): 2/5/10-minute pitches, 18 questions with evidence links, STAR stories, limitations, "don't claim" list, CV bullets and GitHub text; [demo plan](demo-video-plan.md) done; a docs-facts test keeps the rule counts in sync. Mock interview not done |

**Fast lab scope (your decision, 2026-12-13):** shortest working path first: VMs → Wazuh → Windows endpoint, agent and Sysmon → custom rules → live validation of Scenario 1 (brute force) and Scenario 2 (PowerShell) with screenshots and reports. Everything else in Phases 16–21 is 📋 planned, to be picked up after that path works.

**Minimum viable portfolio:** Phases 1–9 give a working, tested detection engine on public data.
Adding Phases 13–18 proves it on your own lab telemetry, which is the strongest interview
evidence. If time runs short, protect those phases.

---

## 9. Six practical scenarios and expected outcomes

Every scenario will include all 18 elements required by spec Part 5. Below is the plan for each.

- **Software track (Phases 1–12):** each scenario's detections are first built and tested
  against public datasets.
- **Lab track (Phases 18–19):** the scenario is then simulated, investigated and reported on our
  own telemetry.

Simulations are **benign** and run only in the isolated lab after a snapshot.

### Scenario 1 — Brute force attack detection

| Item | Plan |
|---|---|
| Simulation | Repeated failed logons against a dedicated lab test account, followed by one successful logon. Sources: the attacker VM over the network, or scripted local attempts (method chosen in Phase 18). A benign "user mistyped password twice" run serves as the negative test. |
| Telemetry | **4625** (Status/SubStatus show *why*: e.g. `0xC000006A` wrong password, `0xC0000064` no such user), **4624** (with logon type, e.g. 3 = network, 10 = RDP), **4776** (local credential validation), **4740** (lockout, if a lockout policy is set) |
| Wazuh | Compare the built-in rule for multiple logon failures with custom rules: (a) N failures in T seconds for the same user/source; (b) **success after failures** for the same account |
| Python | Sliding-window authentication analyser per (user, source); password-spraying variant (one source, many users); failure→success correlation |
| ATT&CK | T1110.001 Password Guessing · T1110.003 Password Spraying (variant) · T1078 Valid Accounts **only if** the success is attributed to the attacker |
| Expected outcome | Medium alert for the burst; escalated (High) when followed by a success from the same source; no alert for the two-typo benign test |
| False-positive risks | User typos, services or mapped drives with stale saved credentials (failures at a fixed interval), vulnerability scanners |
| Response | Review authentication history, reset password, check other activity in the logon session, recommend lockout policy and MFA, block source after validation, escalate if success confirmed |

### Scenario 2 — Suspicious PowerShell activity

| Item | Plan |
|---|---|
| Simulation | Harmless commands that *look* suspicious, such as `-EncodedCommand` wrapping a `Write-Output` string, `-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass`, and a download-cradle pattern fetching a text file from a **lab** web server. Plus selected safe Atomic Red Team T1059.001 tests. |
| Telemetry | **Sysmon 1** (command line, parent, user, hashes) · **4104** script block (shows decoded content) · **4103** · **4688** if enabled |
| Wazuh | Custom rules for encoded commands, hidden window + bypass flags, unusual parent processes (e.g. Office app → PowerShell), download-cradle keywords in 4104 |
| Python | Command-line feature checks (encoding, flags, length/entropy), parent-child analysis, script-block keyword detection, process-tree timeline |
| ATT&CK | T1059.001 PowerShell · T1027.010 Command Obfuscation (if encoded) · T1105 Ingress Tool Transfer (only if a download is shown) |
| Expected outcome | Alert showing original *and* decoded command, parent process and user; benign admin script produces no alert, or a low-confidence one with a documented reason |
| False-positive risks | Admin and management scripts (Intune/SCCM), installers using encoded commands, the VS Code PowerShell extension |
| Response | Identify process and parent, collect script block content and hashes, check for child processes and network activity, recommend host isolation if malicious |

### Scenario 3 — Persistence detection

| Item | Plan |
|---|---|
| Simulation | A benign scheduled task (writes a timestamp to a file), a Run-key value under `HKCU\...\CurrentVersion\Run`, a file in the user Startup folder; optionally a test service |
| Telemetry | **4698** task created / 4702 updated (need "Other Object Access Events" auditing) · Task Scheduler Operational log (where enabled) · **Sysmon 1** (`schtasks.exe`, `reg.exe` command lines) · **Sysmon 12/13** registry · **Sysmon 11** Startup-folder file · **7045 / 4697** service installed · Wazuh FIM registry monitoring |
| Wazuh | Custom rules on task creation with suspicious actions (paths in user-writable folders, script interpreters), Run-key writes, Startup-folder drops |
| Python | Persistence detectors plus an "authorised vs suspicious" checklist: creator, signer, path, known software list |
| ATT&CK | T1053.005 Scheduled Task · T1547.001 Registry Run Keys / Startup Folder · T1543.003 Windows Service (if tested) |
| Expected outcome | Each persistence method detected from at least one source; Wazuh FIM compared against Sysmon for the same Run-key change |
| False-positive risks | Software updaters (browsers, OneDrive), legitimate admin tasks, installers |
| Response | Identify the creator and logon session, inspect what the task or key runs, disable/remove after approval (with rollback), hunt for the same artefact on other hosts |

### Scenario 4 — Network threat investigation

| Item | Plan |
|---|---|
| Simulation | A lab-hosted "fake C2" HTTP server on the attacker VM; a benign script on the endpoint "beacons" to it at regular intervals with jitter; DNS queries for unusual/high-entropy lab domains via lab DNS; a light port scan from the attacker VM. **No real malicious infrastructure.** |
| Telemetry | **Sysmon 3** (connection + process) · **Sysmon 22** (DNS + process) · packet captures (Wireshark/tshark) · optional Windows Firewall log |
| Wazuh | Custom rules for connections by unusual processes or to unusual ports, rare DNS queries |
| Python | Beacon detection (regular inter-connection intervals = low variance), rare-destination analysis, DNS length/entropy analysis, repeated-connection/scan detection, PCAP summary via tshark export |
| ATT&CK | Only where supported: T1071.001 Web Protocols (if a C2-like pattern is established) · T1046 Network Service Discovery (scan) · T1071.004 DNS / T1568.002 DGA (only if evidence shows it) |
| Expected outcome | The beaconing **process** identified by joining Sysmon 3 with packet evidence; a written explanation of normal vs suspicious traffic |
| False-positive risks | Update services, telemetry, NTP, CDNs, browsers, **the Wazuh agent's own regular traffic to 1514** (a useful teaching example) |
| Response | Identify destination and process, review reputation, scope other hosts talking to it, recommend blocking only after analyst validation |

### Scenario 5 — Account and privilege escalation monitoring

| Item | Plan |
|---|---|
| Simulation | Create a local user, add it to Administrators, reset its password, disable/enable it, then delete it; plus a legitimate-looking "IT onboarding" control case |
| Telemetry | **4720** created · **4722** enabled · **4725** disabled · **4724** password reset · **4738** changed · **4732 / 4733** added to / removed from local group · **4726** deleted · **4672** special privileges at logon · **4798** local group membership enumerated · Sysmon 1 (`net.exe`, PowerShell cmdlets) |
| Wazuh | Custom rules for additions to the Administrators group and new accounts that gain admin quickly |
| Python | Account-lifecycle correlation (created → admin within X minutes → used), actor analysis (who made the change, from which logon session) |
| ATT&CK | T1136.001 Create Account: Local Account · T1098 Account Manipulation · T1078.003 Valid Accounts: Local Accounts (if used) · T1087.001 Account Discovery (for 4798, if relevant) |
| Expected outcome | Admin-group addition always alerts; legitimacy decided from documented evidence (actor, time, change record) |
| False-positive risks | IT onboarding, automated local admin password rotation tools (generate regular 4724 events), installers creating service accounts |
| Response | Verify against change records, disable the account if unauthorised (approval required), review what the account did, escalate on confirmed unauthorised privilege change |

### Scenario 6 — Multi-stage attack detection (capstone)

| Item | Plan |
|---|---|
| Simulation | A chained, benign sequence: (1) failed logons → (2) successful logon for the same account → (3) encoded PowerShell → (4) unexpected scheduled task → (5) beaconing to the lab "C2". The exact delivery method is chosen in Phase 19. Stages may be executed locally under the compromised account to keep the lab simple; the correlation logic is the same. |
| Telemetry | Everything from Scenarios 1–4 |
| Correlation keys | Account, host, source IP, logon ID, Sysmon ProcessGuid, time window |
| Output | **One** consolidated incident: ordered timeline, affected accounts and hosts, ATT&CK chain (Credential Access → Initial Access/Valid Accounts → Execution → Persistence → Command and Control), severity and confidence **with explanation**, recommended response |
| Expected outcome | About 5+ separate Wazuh alerts vs 1 correlated incident. The reduction in analyst workload is shown and measured. |
| Real L1 approach | Recognise that separate alerts share an account and host → pivot on logon ID and process tree → build the timeline → assess scope → escalate to L2 with evidence (a confirmed compromise is beyond L1 containment authority) → recommend isolation and account disable |
| Response | Multi-stage playbook: consolidate evidence, identify affected endpoints, prioritise, recommend containment (approval-gated, dry-run first), generate report |

### Severity vs confidence (draft model, calibrated in Phase 5)

These are **two separate scores**, both explained by listing the factors that contributed.

- **Severity — how bad is it if true?**
  - asset criticality
  - account privilege (admin raises severity)
  - attack stage reached (recon < credential access < execution < persistence < C2)
  - success indicators (a failed attempt vs a successful logon)
  - scope (number of hosts or accounts)
- **Confidence — how sure are we it is malicious?**
  - specificity of the signal
  - corroboration from independent sources (Security + Sysmon + network)
  - threat intelligence matches
  - matches in the false-positive analyser (known admin, allowlisted activity)
  - completeness of the data
- **Priority** combines the two. For example, High severity with Low confidence means
  "investigate promptly, don't escalate blindly".

Output bands: **Critical / High / Medium / Low** for severity and **High / Medium / Low** for
confidence. Weights and thresholds will be documented and tuned against test results, not
guessed.

---

## 10. What makes this different from a basic Wazuh lab

| Typical basic lab | This project |
|---|---|
| Default Windows logging | Deliberate audit policy, Sysmon configuration and PowerShell logging, with a telemetry coverage matrix proving each source works |
| Relies on built-in rules | Custom Wazuh rules + Sigma + independent Python detections, compared against built-ins |
| "It fired once" | Detection register with expected vs actual results, benign negative tests and documented failures |
| Isolated alerts | Correlation engine producing one incident with a timeline from many alerts |
| Severity = rule level | Explainable severity, kept separate from confidence |
| No FP thinking | False-positive analyser, tuning records and allowlists with justification |
| No context | Threat intelligence enrichment with an offline fallback; evidence-based ATT&CK mapping |
| Screenshots only | Written investigation reports following the L1 workflow |
| No response, or unsafe automation | Playbooks with dry-run, approval, audit log and rollback |
| "AI-powered" label | AI with explicit guardrails: local, no execution rights, evidence vs hypothesis |

**Honest caveat to state in interviews:** this is still a lab. It has one or two endpoints,
synthetic attacks, no Active Directory domain (so no Kerberos events such as 4768/4769) and no
real user noise. Detection thresholds tuned here would need re-tuning in a real environment.

---

## 11. Skills and employment relevance

| L1 SOC skill | Where you demonstrate it | Example interview question |
|---|---|---|
| Alert triage and validation | Every scenario, L1 workflow | "Talk me through your first five minutes on an alert." |
| Windows log analysis | Scenarios 1, 3, 5 | "What's the difference between 4624 and 4625? What are logon types?" |
| Endpoint process analysis | Scenarios 2, 3, 6 | "Why does the parent process matter?" |
| Network analysis | Scenario 4 | "How would you tell beaconing from normal traffic?" |
| SIEM operation | Phases 14–17, lab scenarios | "An agent stopped reporting. What do you check?" |
| Detection engineering | Phases 1–3 and 17, detection register | "How do you know your rule works? How do you reduce false positives?" |
| MITRE ATT&CK | All scenarios, Navigator layer | "Map this activity and justify it." |
| Threat intelligence | Phase 7 | "An IP has a bad reputation score. Is that enough to block it?" |
| Dashboards and reporting | Phase 12 (Streamlit), Phase 20 (Wazuh) | "Which metrics would you show a SOC manager, and why?" |
| Incident response | Phases 11 and 20, playbooks | "When would you escalate to L2?" |
| Documentation | Investigation reports | "Show me a report you wrote." |
| Scripting/automation | Python engine, PowerShell, Bash | "What have you automated, and how did you make it safe?" |
| Responsible AI use | Phase 10 | "What are the risks of using an LLM in a SOC?" |

**UK market note.** Many UK L1 job adverts name Microsoft Sentinel or Splunk rather than Wazuh.
The concepts transfer (parsing, rules, correlation, triage). An optional stretch in Phase 23 is to
translate two or three of your detections into KQL or SPL, so you can talk across platforms
honestly.

---

## 12. Estimated implementation time

| Block | Phases | Estimated hours |
|---|---|---|
| Software track: all software built and tested on public data (university laptop) | 1–12 | 90–126 |
| Lab track: VMs, Wazuh, telemetry, simulations, re-testing on our own logs (host laptop) | 13–21 | 70–100 |
| Wrap-up: portfolio and interview preparation | 22–23 | 14–22 |
| **Total** | | **~175–250 hours** |

This is higher than the first estimate (140–200 hours) for three reasons:

- Each detection is built on public data and then re-validated in the lab.
- Python is new to you, so learning time is included.
- The Streamlit dashboard and a separate threat-intelligence phase were added.

**Your schedule (20+ hours/week):**

| Weeks (at ~20 h/week) | Phases |
|---|---|
| ~1–6 | 1–12: software track on the university laptop. It starts now. |
| ~7–11 | 13–21: lab track on the host laptop |
| ~12 | 22–23: wrap-up |

The host laptop is available (2026-12-13), so the lab track can start now that Phase 12 is done. The Windows 11 evaluation runs for 90 days from installation in
Phase 13, which comfortably covers the lab track. Expect MSc deadlines to cause slippage.

These are planning estimates. Troubleshooting (dataset formats, audit policy, indexer memory, VM
networking) regularly takes longer than expected. The main schedule risks are:

- the host laptop's 15.7 GB RAM, which runs Wazuh below its documented minimum, and VirtualBox's
  slower mode on top of the Windows hypervisor (section 3.2)
- quirks in the public datasets
- scope creep in the AI and dashboard phases

If time is short, protect Phases 1–9 and 13–18, which carry the strongest interview value.

---

## 13. Decisions

| Decision | Status | Choice / notes |
|---|---|---|
| Roadmap order | Decided 2026-12-07 (updated the same day) | Software track first, on the university laptop with public datasets; lab track on your personal Windows laptop (section 8, updated 2026-12-13). |
| Python environment | Decided 2026-12-07 | Python 3.14.10 installed per-user via winget (with your approval); project packages in `.venv`; code kept compatible with Python 3.12 for `soc-server` |
| Code layout | Decided 2026-12-07 | `detection-engine/soc_engine/`, one sub-package per engine module (section 4.9) |
| Datasets | Decided 2026-12-07 | EVTX-ATTACK-SAMPLES (GPL-3.0) and OTRF Security-Datasets (MIT). Only the files each phase needs are downloaded, pinned to a commit and SHA-256 verified; they are never committed. Small hand-made fixtures are committed for unit tests. |
| Remote repository | Decided 2026-12-07 | Private GitHub repository `audiosiraj/enterprise-soc-threat-detection-platform`; pushed at the end of every session; never made public unless you ask |
| Lab host | Decided 2026-12-13 (was the Intel MacBook) | Your personal Windows laptop (Windows 11 Home, i7-1195G7 4-core, 15.7 GB usable, ~192 GB free, full admin rights); specs in section 7.1 |
| Hypervisor | Decided 2026-12-13 | VirtualBox 7 (7.2.x) on Windows 11 Home (no Hyper-V on Home): host-only adapter `SOC-Lab` plus per-VM NAT, never bridged; VBS stays on unless you decide otherwise (sections 3.2 and 5) |
| Python on the host laptop | Decided 2026-12-13 | The already-installed Python 3.13.5 in `.venv`; code stays compatible with 3.12 for `soc-server` |
| Dashboard | Decided 2026-12-07 | Streamlit over the engine's outputs (Phase 12): read-only, `localhost` only. Wazuh dashboard in the lab. |
| Rule validation status | Decided 2026-12-07 | Wazuh and Sigma rules written in Phase 3 are marked "pending lab validation" until Phase 17 |
| VM count and sizes | Decided; sizes provisional | Two core VMs, an optional attacker VM, and an Ubuntu endpoint as stretch goal; sizes confirmed in Phase 13 (section 3.2) |
| Windows 11 licence | Decided | Enterprise 25H2, 90-day evaluation |
| Wireshark location | Decided | Inside the Windows VM only, never on a host laptop |
| Sysmon flavour | Open (Phase 15) | Built-in Windows feature vs standalone Sysinternals, after checking the VM's build |
| Attacker VM | Open (Phase 18) | 1 GB Linux VM vs local simulation |
| Local LLM | Decided 2026-12-07 | Ollama + a 3B model on the host laptop (CPU only, VMs off; install needs your approval); the mock stays as test double and fallback; an external API is optional, off by default, public datasets only |

## 14. Known limitations (initial)

- Single-laptop lab: limited scale, and no realistic user noise for baselining.
- No Active Directory domain planned (resource cost), so there are no Kerberos/domain events. An
  optional stretch if RAM allows.
- Simulated attacks are benign approximations of real techniques. Real adversaries evade
  differently.
- Isolated lab traffic gives little real threat-intelligence signal, so test indicators are planted.
- Public datasets come from other labs (different hosts, configurations and noise). Software-track
  results must be re-validated on our own telemetry before a detection counts as lab-proven.
- Some public datasets contain real attack-tool strings. On the managed university laptop only
  low-risk files are downloaded, so a few techniques are first tested in the lab track instead.
- The lab host has 16 GB RAM and 4 CPU cores. Only two VMs run at once, and Wazuh runs below its
  documented memory minimum (6 GB vs 8 GiB), so it may be unstable under load. The fallback is a
  manager-only Wazuh server, which has no Wazuh dashboard (section 3.2).
- The Windows 11 evaluation expires 90 days after installation.
- The software track runs on a university-managed laptop without admin rights, so its tooling is
  limited to per-user Python packages.
- Compatibility with Python 3.12 (the version on `soc-server`) is only tested in the lab track.
- The Python engine is batch/near-real-time and lab-scale, not production.

## 15. Sources and version notes

Checked on 2026-12-07. Version facts below came from secondary sources and **must be re-verified
against official documentation** in the relevant phase.

- **Wazuh release status:** latest stable reported as **4.14.10**; **5.0 is at release-candidate
  stage** (not for production). Sources: [Tech Insider — Wazuh SIEM setup 2026](https://tech-insider.org/wazuh-siem-setup-2026-2/),
  [Wazuh 5 installation overview (unofficial blog)](https://wazuh.blog/en/blog/wazuh-5-installation/).
  Verify at the official [Wazuh quickstart](https://documentation.wazuh.com/current/quickstart.html)
  and [GitHub releases](https://github.com/wazuh/wazuh/releases) in Phase 14.
- **Wazuh all-in-one sizing (1–25 agents: 4 vCPU, 8 GiB RAM, 50 GB):** consistent across the
  sources above; verify in the official quickstart.
- **Built-in Sysmon in Windows 11:** optional feature, disabled by default; cannot coexist with
  standalone Sysmon. Sources: [Microsoft Learn — Sysmon overview](https://learn.microsoft.com/windows/security/operating-system-security/sysmon/overview),
  [Microsoft Tech Community — Native Sysmon functionality coming to Windows](https://techcommunity.microsoft.com/blog/Windows-ITPro-blog/native-sysmon-functionality-coming-to-windows/4468112).
  Rollout timing varies by build; verify on the endpoint in Phase 15.
- **Windows 11 Enterprise evaluation:** 90-day evaluation; 25H2 x64 ISO, offered in English (Great
  Britain); licensed for test environments. Sources: [Microsoft Evaluation Center — Windows 11 Enterprise](https://www.microsoft.com/en-gb/evalcenter/evaluate-windows-11-enterprise),
  [download page](https://www.microsoft.com/en-gb/evalcenter/download-windows-11-enterprise).
- **Public datasets:** [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES)
  (GPL-3.0, pinned commit `4ceed2f`) and [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets)
  (MIT, pinned commit `d9d40ef`). Licences and commits were checked via the GitHub API on
  2026-12-07.
- **Official references used throughout:** [Wazuh documentation](https://documentation.wazuh.com/),
  [Microsoft Sysinternals Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon),
  [MITRE ATT&CK](https://attack.mitre.org/), [SigmaHQ](https://github.com/SigmaHQ/sigma),
  [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team).
