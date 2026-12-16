# Architecture (as built, 2026-12-16)

These diagrams show what was actually built and run in the lab, not the original design. The
original design is in [project plan section 3](../documentation/project-plan.md#3-enterprise-soc-architecture),
and the [differences](#planned-vs-built) are listed at the end. GitHub draws the diagrams from
the Mermaid code below. They are never sent to an online renderer.

## 1. Lab network

```mermaid
flowchart LR
    subgraph HOST["Host laptop · Windows 11 Home · VirtualBox 7.2.22 · 10.10.10.1"]
        BR["Analyst browser"]
        ENG["Python engine soc_engine<br/>.venv · Python 3.13, 3.12-compatible"]
        ST["Streamlit dashboard<br/>127.0.0.1:8501 · read-only"]
        OL["Ollama · llama3.2:3b<br/>127.0.0.1:11434<br/>only while both VMs are off"]
        EV[("Evidence folder<br/>EVTX and alert exports<br/>SHA-256 recorded · outside git")]
    end
    subgraph LAB["Host-only network SOC-Lab · 10.10.10.0/24 · never bridged"]
        subgraph SOC["soc-server · Ubuntu 24.04 · 10.10.10.10 · 4 GB · ufw default deny"]
            MGR["Wazuh manager 4.14.11<br/>built-in rules + custom 100100–100199"]
            IDX[("Wazuh indexer<br/>listens on 127.0.0.1:9200 only")]
            DSH["Wazuh dashboard · 443"]
        end
        subgraph WIN["win11-ep01 · Windows 11 Enterprise eval · 10.10.10.20 · 3 GB"]
            LOGS["Security · System · PowerShell<br/>Sysmon 15.30 logs"]
            AG["Wazuh agent"]
        end
    end
    NAT{{"VirtualBox NAT<br/>installs and updates only<br/>cable unplugged during tests"}}

    LOGS --> AG
    AG -- "1514/TCP events · 1515/TCP enrolment" --> MGR
    MGR -- "alerts via Filebeat" --> IDX
    DSH --> IDX
    BR -- "443/TCP" --> DSH
    ENG -- "SSH tunnel 22/TCP to 9200<br/>read-only account soc-feed" --> IDX
    ENG -- "SSH 22/TCP key-only<br/>exports after each run" --> EV
    ENG --> ST
    ENG -. "pseudonymised incident only" .-> OL
    SOC -.-> NAT
    WIN -.-> NAT
```

| Boundary | How it is enforced | Checked |
|---|---|---|
| Lab traffic stays in the lab | Host-only network, no bridged adapter. Each VM's NAT cable is unplugged during simulations | Before every scenario run |
| `soc-server` inbound | `ufw` default deny. 22, 443 and 55000 only from 10.10.10.1. 1514 and 1515 from 10.10.10.0/24 | [wazuh-setup.md](../installation/wazuh-setup.md) |
| Indexer | Listens on `soc-server`'s localhost only. The engine reaches it through an SSH tunnel with a read-only account (writing and other indices gave HTTP 403) | [live feed notes](../detection-engine/README.md#item-5-live-feed-soc_enginelive) |
| Endpoint remote access | OpenSSH, key-only, from 10.10.10.1 only | [lab-setup.md](../installation/lab-setup.md) |
| Streamlit and Ollama | Bound to 127.0.0.1 on the host. Checked live: Streamlit refused connections on the network address, and Ollama's listener was on 127.0.0.1 only | [detection-engine/README.md](../detection-engine/README.md), [lab-setup.md](../installation/lab-setup.md) |
| AI assistant | No execution rights. Gets pseudonymised incident data only. Its answers are stored apart from the evidence and labelled "AI-generated, unverified" | [ai-investigation/README.md](../ai-investigation/README.md) |
| Response | Playbooks run as a dry run, with an approval gate and a hash-chained audit log | [incident-response/README.md](../incident-response/README.md) |

## 2. Live detection path

The worked example is a failed logon, as tested live on 2026-12-16 (7 failures for a
non-existent account).

```mermaid
sequenceDiagram
    autonumber
    participant EP as win11-ep01
    participant AG as Wazuh agent
    participant MG as Wazuh manager
    participant IX as Wazuh indexer
    participant LF as Live feed (host)
    participant DB as Streamlit (host)
    participant AN as Analyst
    EP->>EP: Failed logon, event 4625 in the Security log
    AG->>MG: Forward the event (1514/TCP, encrypted)
    MG->>MG: Decode, built-in rule 60122, custom rule 100100 on the 5th failure
    MG->>IX: Alert via Filebeat
    loop every 5 seconds
        LF->>IX: Read new alerts (SSH tunnel, read-only account, TLS checked)
    end
    LF->>LF: Rebuild the Windows event, run rules, correlate, score, map ATT&CK
    LF->>DB: state.json, swapped in atomically
    DB-->>AN: P3 incident next to the Wazuh alerts, about 15 s after rule 100100
    AN->>AN: L1 workflow: check evidence, decide, escalate or close
```

The live path sees only events that Wazuh raised an alert for (level 3 and above). The scenario
evidence below holds every event of a run.

## 3. Scenario evidence path

The lab scenario runs (Scenarios 1–5) followed this path. The Scenario 1 re-run kept only the
Wazuh alert export.

```mermaid
flowchart LR
    RUN["Scenario run on win11-ep01<br/>snapshot first · NAT unplugged<br/>attack tests + benign tests"]
    EVTX["EVTX exports<br/>time window of the run"]
    WA["Wazuh alert export<br/>wazuh-alerts.jsonl"]
    EV[("Evidence folder on the host<br/>SHA-256 recorded · outside git")]
    CMP["soc_engine.rulesets.lab<br/>native and custom Wazuh · Sigma · Python"]
    ENG["Engine: incidents, reports,<br/>dry-run response plans"]
    TR["test-results/<br/>lab-detection-comparison.md"]
    IR["investigation-reports/<br/>lab-scenario1 to 5"]
    AI["Local AI draft (optional)<br/>AI-generated, unverified<br/>git-ignored"]

    RUN --> EVTX
    RUN --> WA
    EVTX -- "SSH" --> EV
    WA -- "SSH" --> EV
    EV --> CMP --> TR
    EV --> ENG --> IR
    ENG -. "only with both VMs off" .-> AI
```

Only sanitised reports and hashes are committed. The raw exports stay in the evidence folder on
the host. The comparison checks each export's SHA-256 before using it.

## 4. Engine pipeline (`detection-engine/soc_engine`)

```mermaid
flowchart LR
    RAW["Raw events<br/>EVTX · XML · JSON · Wazuh alerts"]
    P["parser<br/>one UTC schema"]
    R["rules<br/>PY-* detections"]
    FP["falsepositives + correlation<br/>review alerts, group into incidents"]
    TI["threatintel<br/>offline IOC feeds"]
    S["severity<br/>score + confidence to P1–P4"]
    M["mitre<br/>techniques with evidence"]
    REP["reports<br/>incident report"]
    RESP["response<br/>dry run · approval gate · audit log"]
    AI["assistant (optional)<br/>pseudonymised, cited, checked"]
    D["dashboard<br/>read-only Streamlit"]
    RS["rulesets<br/>Wazuh XML model · Sigma"]

    RAW --> P --> R --> FP --> TI --> S --> M --> REP --> RESP
    REP -.-> AI
    M --> D
    P -. "same events" .-> RS
```

Wazuh and Sigma do not decide what the engine reports. `rulesets` runs the same events through
an offline model of the Wazuh rules and through the Sigma rules, so the three can be compared.

## Planned vs built

| Planned (project plan 3.1) | Built | Why |
|---|---|---|
| Attacker VM for simulations | None. `soc-server` was the attack source or lab server during tests (SMB logons, a web server on 8000, a network listener), each removed afterwards | RAM: 15.7 GB host. Documented as a lab compromise in each scenario report |
| Python engine and Streamlit on `soc-server` | On the host laptop | `soc-server` has only 4 GB. Wazuh needs it |
| Engine reads `archives.json` (every event) | Live: Wazuh alerts through the indexer. Offline: full EVTX exports | Wazuh's `logall` archive was left off (Phase 16, not done). So the live path misses events without an alert |
| Incidents written back into Wazuh | Not built. Incidents appear in Streamlit next to the Wazuh alerts | Outside the fast lab scope |
| `soc-server` 6 GB, `win11-ep01` 4 GB | 4 GB / 4 vCPU and 3 GB / 2 vCPU | RAM: both VMs must run together |
| Secure Boot and TPM on the endpoint | Off | The firmware hung on a second vCPU under VirtualBox on Hyper-V ([lab-setup.md](../installation/lab-setup.md)) |
| Ubuntu endpoint | Not built | Stretch goal |
| Real containment actions | Dry run only | Phase 20, not built |
