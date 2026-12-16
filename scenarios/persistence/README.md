# Scenario 3: persistence on a Windows endpoint (lab validation)

**Result: passed (2026-12-16).** All nine attack-style tests raised their planned Wazuh rule and
Python alert, at the planned severity. Both benign controls stayed free of custom alerts.
Defender detected nothing, and no artefact was left behind. The plan is checked offline in
`detection-engine/tests/test_scenario3_plan.py`.

## Files

| File | What it is |
|---|---|
| [s3-tests.json](s3-tests.json) | The test plan: each artefact and the Wazuh and Python result expected for it |
| [s3-run-tests.ps1](s3-run-tests.ps1) | Runs the plan on `win11-ep01` only: creates each artefact, keeps it 10 s, removes it, logs UTC times |
| [../../investigation-reports/lab-scenario3/](../../investigation-reports/lab-scenario3/) | The two incident reports the Python engine generated from the lab logs |

## Setup

| Item | Value |
|---|---|
| Endpoint | `win11-ep01` (Windows 11, Sysmon 15.30, Wazuh agent 4.14.11), time zone UTC |
| Manager | `soc-server`, Wazuh 4.14.11, custom rule file `e4e781a9…` after this run (`5b8e3a4b…` during it; the logic is identical, only labels changed) |
| Rollback | Offline snapshots `utc-2026-12-16` on both VMs, taken before the run |
| Isolation | NAT cables unplugged on both VMs; only the host-only `SOC-Lab` network |
| Safety | Nothing ever runs: tasks have no trigger, services are manual and never started, Startup files are deleted before any logon |

Run: `[WINDOWS VM POWERSHELL (ADMIN)]` on `win11-ep01`, from `C:\SOC-Stage`:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\s3-run-tests.ps1
```

## Tests and results (2026-12-16, UTC)

| Test | Artefact | Wazuh (planned = live) | Python (planned = live) |
|---|---|---|---|
| P1 | Task running `powershell.exe` | **100120** L10, 02:05:14 | PY-PERS-001 medium |
| P2 | Task running `C:\Users\Public\soc-lab-s3-p2.exe` | **100121** L10, 02:05:52 | PY-PERS-001 medium |
| P3 | Hidden task running `notepad.exe` | **100122** L10, 02:06:25 | PY-PERS-001 medium |
| P4 | Task running `cmd.exe` as SYSTEM | **100123** L12, 02:06:56 | PY-PERS-001 high |
| P5 | HKCU Run value → Defender's `MpCmdRun.exe` | **100124** L10, 02:07:28 | PY-PERS-002 low |
| P6 | HKCU Run value → hidden PowerShell | **100127** L12, 02:07:58 | PY-PERS-002 high |
| P7 | `.txt` file in the Startup folder | **100128** L10, 02:08:28 | PY-PERS-003 medium |
| P8 | `.bat` file in the Startup folder | **100129** L12, 02:08:58 | PY-PERS-003 high |
| P9 | Service whose command is `cmd.exe /c echo …` | **100130** L12, 02:09:29 | PY-PERS-004 high |
| B1 | Task running Defender's `MpCmdRun.exe -SignatureUpdate` | built-in 60228 L4 only | none |
| B2 | Service running Defender's `MpCmdRun.exe` | built-in 61138 L5 only | none |

Other alerts in the window: built-in 91818 (L4, a 4104 script block using `New-Service`, from the
runner itself) and 67027 (L3, Security 4688 for `sc.exe delete`).

## Findings and limitations

1. **Any Run key write alerts at level 10 (100124), even for a Program Files program (P5).** That is
   deliberate: Run keys are rare and worth a look. The Python rule rates P5 **low**, which is the
   better triage signal. Software updaters are the expected false positives.
2. **100131 (service via Security 4697) cannot fire in this lab:** 4697 needs the "Security System
   Extension" audit subcategory, which the endpoint script does not enable. 7045 (System log)
   covered P9.
3. **Not tested, still pending lab validation:** 100125 (logon script `UserInitMprLogonScript`)
   and 100126 (Winlogon `Userinit`/`Shell`). Changing Winlogon values is riskier on the only
   endpoint, so they were left out.
4. **Wazuh FIM was not compared with Sysmon,** as the plan suggested. The agent's default registry
   monitoring covers HKLM Run keys only, on a 12-hour scan, so it would not see these HKCU
   changes held for 10 seconds.
5. **The endpoint clock runs slow** (see `installation/lab-setup.md`), so endpoint and manager
   times can differ by up to about a minute. Matching used artefact names.

## Analyst checklist: authorised or suspicious?

For any persistence alert, check: who created it (account and logon session), what it starts
(path, signer, arguments), where that file lives (Program Files vs user-writable), whether a
change ticket or a known installer explains it, and whether the same artefact exists on other
hosts. Disable or remove only after approval, and record a rollback.

## Evidence

Stored outside the repo in `C:\SOC-Lab\evidence\scenario3\`:

| File | SHA-256 |
|---|---|
| s3-security.evtx (4698/4699/4702/4697) | 781b6fae…6d983 |
| s3-sysmon.evtx (Sysmon 1/11/12/13/23) | 7f4a56f6…dd3 |
| s3-system.evtx (7045) | fa4f29a2…bb |
| s3-run.log (runner log) | 00fe1e05…145c |
| wazuh-alerts.jsonl (387 alerts from win11-ep01, 02:04–02:12 manager UTC) | a158cb65…26d7 |
