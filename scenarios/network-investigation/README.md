# Scenario 4: network investigation (lab validation)

**Result: partly passed (2026-12-16), with three detection gaps found and two of them fixed.**
Script hosts and PowerShell talking to the network, connections to a non-private address, a
beacon and a port scan were all detected live by both Wazuh and the Python engine. The run found
that the endpoint's Sysmon drops network events of short-lived processes, that the Wazuh port-scan
rule never fired, and that the Python beacon rule was blind to a beacon mixed with other traffic.
The last two were fixed and re-tested live. The cscript DNS rule (100144) could not be validated.
Defender detected nothing. The plan is checked offline in
`detection-engine/tests/test_scenario4_plan.py`.

## Files

| File | What it is |
|---|---|
| [s4-tests.json](s4-tests.json) | The test plan: each connection or lookup and the Wazuh and Python result expected for it |
| [s4-run-tests.ps1](s4-run-tests.ps1) | Runs ONE test per call on `win11-ep01` only; `-Linger` keeps the process alive after its last connection |
| [s4-listener.py](s4-listener.py) | Lab listener on `soc-server`: accepts connections on the planned ports, answers "ok", logs each one, stops by itself |
| [../../investigation-reports/lab-scenario4/](../../investigation-reports/lab-scenario4/) | The five incident reports the Python engine generated from the lab logs |

## Setup

| Item | Value |
|---|---|
| Endpoint | `win11-ep01` (Windows 11, Sysmon 15.30 with the project config, Wazuh agent 4.14.11) |
| Manager | `soc-server`, Wazuh 4.14.11; rule file `353414a1…` at the start, `7e3ee2e2…` / `addb4be9…` while 100145 was changed and calibrated, `f8322f75…` final |
| "External" address | `203.0.113.10` (TEST-NET-3, RFC 5737, documentation only), added to `soc-server` for the run and reached through a host route on the endpoint: every packet stayed on the host-only `SOC-Lab` network |
| Isolation | NAT cables unplugged on both VMs; temporary firewall openings on `soc-server` for `10.10.10.20` only, removed afterwards |
| Rollback | Offline snapshots `utc-2026-12-16` on both VMs |
| Clean-up check | Route, DNS server setting, VBS file, listener, extra address and firewall rules all removed and verified |

## Results (2026-12-16, UTC)

First run 02:37–02:44, re-runs with `-Linger 20` 02:46–03:08.

| Test | Action | Wazuh (live) | Python engine | Result |
|---|---|---|---|---|
| N1 | cscript fetches a page from `10.10.10.10:8080` | **100141** L6 (re-run) | PY-NET-002 low | ✅ after `-Linger` |
| N2 | cscript looks up a made-up name | nothing: Sysmon logged no event 22 | nothing | ❌ not validated |
| N3 | PowerShell connects to `203.0.113.10:443` | **100142** L10 (re-run) | PY-NET-002 medium | ✅ after `-Linger` |
| N4 | cscript fetches a page from `203.0.113.10:8080` | **100142** L10 (re-run) | PY-NET-002 medium | ✅ after `-Linger` |
| N5 | cscript beacon, 7 requests every 12 s | **100141** L6 ×7 (no Wazuh beacon rule, by design) | **PY-NET-001** medium (after the fix), PY-NET-002 low | ✅ after fix |
| N6 | PowerShell connects to 20 ports in ~6 s | 100140 ×20; **100145** L10 once, after the fix | **PY-NET-003** medium | ✅ after fix |
| B1 | PowerShell connects to 10 ports (benign, below threshold) | 100140 ×10, no 100145 | PY-NET-002 low, no PY-NET-003 | ✅ |

## Findings

1. **Sysmon drops network events of short-lived processes.** In the first run, Sysmon logged
   nothing for N1–N4 (each process connected once and exited) and missed the last connections of
   N6 and B1. Long-running processes (the N5 beacon) were logged completely. With the process
   kept alive 20 s (`-Linger 20`) every connection was logged. The first event of a new process
   also arrives with an empty `ProcessGuid`. So Sysmon handles these events a few seconds late
   and cannot match the image filter once the process is gone. This also explains the Scenario 2
   finding that an `Invoke-WebRequest` download left no event 3. **Impact:** a quick one-shot
   download cradle can leave no network event; 100111/100113 (command line and script block)
   remain the main detections for those.
2. **Wazuh port-scan rule 100145 never fired (fixed).** It counted only events whose final rule
   was 61605, but PowerShell and script-host connections end at 100140/100141. It now uses
   `if_matched_group scenario_4`. With `frequency="15"` it then fired after only 7 distinct ports
   (Wazuh stored about two events per connection), so the 10-port benign test fired it.
   `frequency="30"` was calibrated live: one alert at the 16th port of N6, none for B1. This is
   an empirical value; re-check it after a Wazuh upgrade.
3. **Python beacon rule PY-NET-001 was blind to a beacon among other traffic (fixed).** It
   measured jitter over every connection from one program to one server and port. Earlier
   one-off cscript connections to `10.10.10.10:8080` made the jitter huge, so the clean beacon
   (gaps 12.04 s on the server side) was missed. It now looks for the longest run of at least 6
   consecutive connections with machine-like timing. Regression test:
   `test_beacon_inside_irregular_traffic_to_the_same_server_fires`. Public-dataset results did
   not change.
4. **No Sysmon DNS event for cscript (100144 not validated).** Names ending in `.invalid` are
   answered by Windows without sending a query. Even with a `.example` name and a DNS server set
   on the lab adapter, cscript's WinHTTP lookup produced no event 22 attributed to `cscript.exe`.
   PowerShell's own lookups were logged in Phase 15. 100144 stays "pending lab validation".
5. **VM stalls distort timing.** The first beacon run had gaps of 12, 12, 23 and 133 s because
   the endpoint stalled; the Python engine uses the endpoint clock (Windows `TimeCreated`), which
   also runs slow. The re-run was clean enough (jitter 16% on the endpoint clock).

## Evidence

Stored outside the repo in `C:\SOC-Lab\evidence\scenario4\` (raw logs are never committed):

| File | SHA-256 |
|---|---|
| `s4-run.log` (runner log, UTC times) | `f9f905f28060cd24c54280fb3710a89942adb07c2c2214d543eb361cd31598e1` |
| `s4-sysmon.evtx` (128 Sysmon 3/22 events, 02:36–03:10) | `883d3667e8adfcc9da78c9510b270b8d688fa7dbddf24d98c137d5d37d719afc` |
| `s4-listener.log` (138 connections seen by `soc-server`) | `3ab88375d2f4ac80d88a382676ba3f776591e70562fca878fd27b1e56756fa1b` |
| `wazuh-alerts.jsonl` (829 alerts from `win11-ep01`, 02:37–03:09) | `b21e06284a3660cf9d7887845306423e8efc99f6b4d800fdefcf7a6630690d73` |

## Limitations

- The "external" address is a documentation address routed inside the lab, not the internet.
- 100143 (PowerShell DNS) fired in Phase 15 but has no benign test yet; 100144 (cscript DNS) is
  unvalidated; Sysmon logs connections only for the interpreters and LOLBins in its config.
- 100145's `frequency` is calibrated on one Wazuh version and one scan speed.
- Screenshots: pending (see the request table in the project status).
