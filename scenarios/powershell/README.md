# Scenario 2: suspicious PowerShell on a Windows endpoint (lab validation)

**Result: passed with findings (2026-12-15).** Every attack test raised its planned Wazuh alert
and its planned Python alert; both benign tests stayed free of custom alerts. Defender detected
nothing. Two findings: T1b also raised built-in 92057 on `cmd.exe` itself, and Sysmon logged no
network event (3) for T2 or B2. 100140 was validated separately on 2026-12-16 (see Findings). The plan is checked offline in
`tests/test_scenario2_plan.py`.

## Files

| File | What it is |
|---|---|
| [s2-tests.json](s2-tests.json) | The test plan: each command, and the rules it should and should not trigger |
| [s2-run-tests.ps1](s2-run-tests.ps1) | Runs the plan on `win11-ep01` and logs each test's UTC start time and process ID |
| [s2-hello.ps1](s2-hello.ps1) | The payload the lab web server hands to the download cradle (T2). It only prints a marker. |

Every payload only prints a `SOC-LAB-S2` marker. Nothing is downloaded from the internet: the
cradle fetches `s2-hello.ps1` from `soc-server` on the isolated lab network.

## Setup

| Item | Value |
|---|---|
| Target | `win11-ep01` (10.10.10.20): Sysmon 15.30, PowerShell script block logging (4104), process creation with command line (4688), Wazuh agent 4.14.11 |
| Web server | `soc-server` (10.10.10.10), port 8000, serving only `s2-hello.ps1`, stopped after the run |
| Isolation | Both NAT cables disconnected. Offline snapshots of both VMs before the run. Defender stays on. |

Run order:

1. `[WINDOWS POWERSHELL — HOST LAPTOP]` shut both VMs down cleanly, take offline snapshots, start
   them, then `VBoxManage controlvm <vm> setlinkstate1 off` for each.
2. `[UBUNTU VM TERMINAL]` on `soc-server`, open port 8000 to the endpoint only (ufw allows only
   listed ports) and start the lab web server:
   ```bash
   sudo ufw allow from 10.10.10.20 to any port 8000 proto tcp
   mkdir -p /tmp/s2web && cp s2-hello.ps1 /tmp/s2web/ && cd /tmp/s2web
   python3 -m http.server 8000 --bind 10.10.10.10
   ```
   Afterwards: Ctrl+C, then `sudo ufw delete allow from 10.10.10.20 to any port 8000 proto tcp`.
3. `[WINDOWS VM POWERSHELL (ADMIN)]` on `win11-ep01`, from the folder holding the three files:
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\s2-run-tests.ps1
   ```
   Working: one line per test (`T1 … exit=0: SOC-LAB-S2-T1`), and `C:\SOC-Stage\s2-run.log`.
   To run some tests only: `-Only B1,B2` (accepted with `-File` too since 2026-12-15).
4. Stop the web server and remove the ufw rule (step 2), export the three logs (Security, Sysmon/Operational,
   PowerShell/Operational) and the Wazuh alerts for the run window.

## Expected events

| Event | Log | Why it matters here |
|---|---|---|
| Sysmon 1 | Microsoft-Windows-Sysmon/Operational | Process start with full command line, parent and hashes; feeds 100110–100112 and PY-PS-001 |
| Security 4688 | Security | The same process start from Windows' own auditing; PY-PS-001 pairs it with Sysmon 1 |
| PowerShell 4104 | Microsoft-Windows-PowerShell/Operational | The script text PowerShell actually ran, after decoding; feeds 100113, 100114 and PY-PS-002 |
| Sysmon 3 | Sysmon | T2 and B2 connect to 10.10.10.10:8000. **Not logged in the run** (see Findings) |
| Sysmon 11 | Sysmon | Not expected after all: the Sysmon config logs file creation only in Startup folders, and B2 writes to `%TEMP%` |

## Tests and results

"Wazuh alert" is what the analyst should see: the last rule matched, built-in rules included
(from the offline model). "Custom rule" is our rule, if reached.

| Test | What it does | Custom rule (process / script block) | Wazuh alert (process / script block) | Python | Result |
|---|---|---|---|---|---|
| T1 | `-EncodedCommand`, parent powershell.exe | – / – | 92057 / 91802 | PY-PS-001 | ✅ 92057 (level 12). 4104 matched 91802 (level 0: no alert, as planned). PY-PS-001 |
| T1b | Same, started from cmd.exe | 100110 / – | 100110 / 91802 | PY-PS-001 | ✅ 100110 (level 10) on powershell.exe, **plus** 92057 on cmd.exe (finding 1). PY-PS-001 |
| T2 | Download cradle (`IEX … DownloadString`) from the lab web server | 100111 / 100113 | 100111 / 100113 | PY-PS-001, PY-PS-002 | ✅ 100111 (level 12), 100113 (level 12). PY-PS-001 (high), PY-PS-002. No Sysmon 3 (finding 2) |
| T3 | `-WindowStyle Hidden -ExecutionPolicy Bypass` | 100112 / – | 100112 / 91802 | PY-PS-001 | ✅ 100112 (level 10). PY-PS-001 |
| T4 | `FromBase64String` then `Invoke-Expression` | – / 100114 | 92027 / 100114 | PY-PS-002 | ✅ 92027 (level 4), 100114 (level 12). PY-PS-002 |
| B1 | Benign: `Get-Process` | – / – | 92027 / 91815 | none | ✅ 92027 and 91815 (level 4), no 1001xx. No Python alert |
| B2 | Benign: download a file with `Invoke-WebRequest`, not run it | – / – | 92028 / 91816 | none | ✅ 91816 (level 4); 92028 is level 0 (no alert). No 1001xx. No Python alert |
| T5 | Office app starts PowerShell (100115, PY-PS-003) | not run: Office is not installed | | | planned |

**Offline finding (2026-12-15):** in T1 the built-in rule 92057 (level 12, "Powershell.exe spawned
a powershell process which executed a base64 encoded command") is tried before our 100110
(level 10), because the parent is powershell.exe. The attack is still alerted on, by the
built-in rule. T1b checks that 100110 fires when the parent is something else.

## Live run (2026-12-15)

| Item | Value |
|---|---|
| When | 21:19–21:31 UTC (endpoint clock; it ran up to 5 minutes behind the manager after the freezes below) |
| Rule file on the manager | SHA-256 `45279f42…` |
| Rollback point | Offline snapshots `s1-rerun-ok-2026-12-15` of both VMs |
| Isolation | Both NAT cables disconnected; ufw on `soc-server` opened TCP 8000 to 10.10.10.20 only, closed after the run |
| Defender | Real-time protection on; no detections |

How the run went:

- Both VMs froze for 6–11 minutes shortly after boot (`soc-server`: `soft lockup - CPU#1 stuck for
  340s`; VirtualBox: `win11-ep01` heartbeat lost for 661 s). The host was on AC and did not sleep.
- The runner had two bugs that only show in Windows PowerShell 5.1, both fixed: `$PSScriptRoot`
  is empty in `param()` defaults, and `$plan` (the JSON) is the same variable as the `[string]`
  parameter `$Plan`, because PowerShell names ignore case.
- T1–T4 ran over SSH. The session then stalled and was cut, after B1 and B2 had started but
  before their log lines were written. B1 and B2 were run again, one at a time, through Guest
  Additions. Both runs gave the same alerts, so B1 and B2 each appear twice in Wazuh.

### Screenshots

- [scenario2-alerts.png](../../screenshots/scenario2-alerts.png): Threat Hunting → Events, filter
  `rule.id:(100110 or 100111 or 100112 or 100113 or 100114 or 92057)`, 7 hits: 92057 at 21:19:48
  and 21:20:14, 100110 at 21:20:14, 100111 at 21:20:42, 100113 at 21:20:46, 100112 at 21:21:11,
  100114 at 21:21:40.
- [scenario2-benign.png](../../screenshots/scenario2-benign.png): the built-in level-4 rules plus all
  five custom rules, 21:33:00–21:36:30. 6 hits, all level 4 (92027, 91815, 91816 twice each) and no
  custom alert for B1 or B2.

## Findings

1. **T1b also fired built-in 92057 on `cmd.exe`.** `cmd.exe /c powershell.exe -EncodedCommand …`
   has PowerShell as its parent and the encoded command on its own command line, which is what
   92057 matches. The PowerShell child then fired 100110 as planned. An analyst sees two alerts
   for one action; that is acceptable, and the offline plan model only covers the PowerShell
   process.
2. **Sysmon logged no network connection (event 3) for T2 or B2,** and none for a diagnostic web
   request at 21:39. The config includes `powershell.exe`, Sysmon was running with no errors,
   and the whole log holds only 2 event-3 records, one of them a check at 21:17 that fired
   100140. Follow-up on 2026-12-16 (Sysmon config confirmed loaded, network logging enabled):
   - Two raw socket connections from PowerShell (`Net.Sockets.TcpClient`) to 10.10.10.10:1514 and
     :1515 were logged as event 3 within 2 s, and Wazuh raised **100140** (level 6) for each, with
     the right process ID and port. 100140 is now **lab-validated**.
   - A plain `Invoke-WebRequest` download from a temporary web server on 10.10.10.10:8000 worked
     (the server logged `GET /hello.txt` from 10.10.10.20), but Sysmon logged **no** event 3 for
     it, the same as T2 and B2.
   - So on this endpoint Sysmon 15.30 sees direct socket connections from PowerShell but misses
     its HTTP downloads. Cause still unknown. Download cradles are covered by 100111 (command
     line) and 100113 (script block), not by 100140.
   - Event times on `win11-ep01` are in US Pacific time (the VM's time zone); Wazuh shows UTC.

## Pass/fail checks

A test passes only if all of these hold:

1. **Logged:** Sysmon 1, 4688 and 4104 exist for the test's process ID from `s2-run.log`.
2. **Wazuh:** the expected Wazuh alert appears for agent `win11-ep01` within 2 minutes of the
   test's start time, with the `SOC-LAB-S2` marker in `commandLine` or `scriptBlockText`.
3. **Benign quiet:** B1 and B2 give no custom (1001xx) alert.
4. **Python:** the engine, run on the exported logs, gives exactly the listed rules per test.
5. **Defender:** if Defender blocks a test, record it as the result; never turn Defender off.

## Limitations

- The tests run from an admin session started by the analyst, so the parent of most test
  processes is powershell.exe. Real attacks more often start from Office, a browser, `cmd.exe`
  or `wmiprvse.exe`.
- String-based rules: obfuscation (concatenation, backticks, character codes) can hide the
  keywords on the command line. 4104 logs the text after PowerShell decodes it, which helps.
- T5 (Office parent) needs Microsoft Office, which is not installed.

## Evidence

- Incident reports from the Python engine (analyst conclusion pending):
  [investigation-reports/lab-scenario2/](../../investigation-reports/lab-scenario2/)
- Raw evidence, kept off Git (raw logs), in `C:\SOC-Lab\evidence\scenario2\` on the host laptop:

| File | SHA-256 | Contents |
|---|---|---|
| `s2-sysmon.evtx` | `16c7a545…46b78168` | Sysmon 1/3/11, 21:18–21:33 UTC (endpoint clock) |
| `s2-security.evtx` | `07851f48…5488c428` | Security 4688, same window |
| `s2-powershell.evtx` | `9123f008…124da67e` | PowerShell 4104, same window |
| `s2-run.log` | `3b4ae7e7…7f61d68e` | Runner log, T1–T4 |
| `s2-run-B1.log`, `s2-run-B2.log` | `55c0e92b…91673998`, `a9fbea2f…02f20364` | Runner logs of the B1/B2 re-run |
| `wazuh-alerts.jsonl` | `4b5b84d7…4a5ea7e4` | 763 Wazuh alerts from `win11-ep01`, 21:15–21:41 UTC (manager clock) |

