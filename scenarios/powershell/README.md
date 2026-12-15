# Scenario 2: suspicious PowerShell on a Windows endpoint (lab validation)

**Status: prepared, not yet run.** The tests and their expected results are fixed below and
checked offline (`tests/test_scenario2_plan.py`). The Results columns are filled in after the
live run.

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
4. Stop the web server and remove the ufw rule (step 2), export the three logs (Security, Sysmon/Operational,
   PowerShell/Operational) and the Wazuh alerts for the run window.

## Expected events

| Event | Log | Why it matters here |
|---|---|---|
| Sysmon 1 | Microsoft-Windows-Sysmon/Operational | Process start with full command line, parent and hashes; feeds 100110–100112 and PY-PS-001 |
| Security 4688 | Security | The same process start from Windows' own auditing; PY-PS-001 pairs it with Sysmon 1 |
| PowerShell 4104 | Microsoft-Windows-PowerShell/Operational | The script text PowerShell actually ran, after decoding; feeds 100113, 100114 and PY-PS-002 |
| Sysmon 3 | Sysmon | T2 and B2 connect to 10.10.10.10:8000 |
| Sysmon 11 | Sysmon | B2 writes the downloaded file |

## Tests and results

"Wazuh alert" is what the analyst should see: the last rule matched, built-in rules included
(from the offline model). "Custom rule" is our rule, if reached.

| Test | What it does | Custom rule (process / script block) | Wazuh alert (process / script block) | Python | Result |
|---|---|---|---|---|---|
| T1 | `-EncodedCommand`, parent powershell.exe | – / – | 92057 / 91802 | PY-PS-001 | pending |
| T1b | Same, started from cmd.exe | 100110 / – | 100110 / 91802 | PY-PS-001 | pending |
| T2 | Download cradle (`IEX … DownloadString`) from the lab web server | 100111 / 100113 | 100111 / 100113 | PY-PS-001, PY-PS-002 | pending |
| T3 | `-WindowStyle Hidden -ExecutionPolicy Bypass` | 100112 / – | 100112 / 91802 | PY-PS-001 | pending |
| T4 | `FromBase64String` then `Invoke-Expression` | – / 100114 | 92027 / 100114 | PY-PS-002 | pending |
| B1 | Benign: `Get-Process` | – / – | 92027 / 91815 | none | pending |
| B2 | Benign: download a file with `Invoke-WebRequest`, not run it | – / – | 92028 / 91816 | none | pending |
| T5 | Office app starts PowerShell (100115, PY-PS-003) | not run: Office is not installed | | | planned |

**Offline finding (2026-12-15):** in T1 the built-in rule 92057 (level 12, "Powershell.exe spawned
a powershell process which executed a base64 encoded command") is tried before our 100110
(level 10), because the parent is powershell.exe. The attack is still alerted on, by the
built-in rule. T1b checks that 100110 fires when the parent is something else.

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

Kept off Git (raw logs) in `C:\SOC-Lab\evidence\scenario2\` on the host laptop, with SHA-256
hashes listed here after the run.
