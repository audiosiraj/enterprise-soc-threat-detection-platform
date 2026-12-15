# Scenario 1: brute force against a Windows endpoint (lab validation)

**Result: passed (2026-12-14), re-run passed (2026-12-15).** Wazuh rules 100100–100102 and
Python rules PY-AUTH-001 to PY-AUTH-003 fired on live lab events. The tests also found two
rule-tree faults, now fixed. The re-run also confirmed live that 100102 stays quiet for another
account or another source IP.

## Setup

| Item | Value |
|---|---|
| Target | `win11-ep01` (10.10.10.20), Windows 11 build 26300, Wazuh agent 4.14.11 |
| Attacker | `soc-server` (10.10.10.10) with `smbclient` 4.19.5. No RAM for a separate attacker VM, so the SIEM host doubles as the attacker. This is a lab compromise. |
| Account | Local test account `scen1user`, not an administrator. Lockout threshold 10 (Windows default). |
| Access | Windows firewall rule `SOC-Lab-SMB-In`: TCP 445 from 10.10.10.10 only |
| Isolation | Both NAT cables disconnected during the tests (`setlinkstate1 off`), internet checked unreachable. Rollback point: offline snapshots `13.3-endpoint-ready-sysmon` and `13.3-wazuh-sysmon-ingest-ok`. |
| Method | `smbclient -L //10.10.10.20 -A <credential file> -m SMB3`. Passwords sit in credential files, never on a command line, and the files are shredded after each run. |

## Tests and results

| Test | Expected | Actual (Wazuh) | Actual (Python engine) |
|---|---|---|---|
| 6 wrong passwords, then the right one | 100100 on the 5th failure; 100102 on the success | 100100 (level 10) on the 5th failure, 5 runs. 100102 (level 12) on the success after the fix below, 3 runs, the last on the committed rule file. | PY-AUTH-001 and PY-AUTH-003 |
| Spray: 5 non-existent accounts after a 10-minute quiet gap | 100101 on the 5th account, not before | alice, bob, carol, dave: 60122 only. erin: 100101 (level 10). | PY-AUTH-002 |
| Benign: 2 typos then the right password, no 100100 in the last 10 minutes | No 1001xx alert | 60122, 60122, then 92657 (built-in, level 6). Quiet. | Not independent: its 10-minute window also holds the next attack run |

Key fields seen in every 4625: `logonType 3` (network), `ipAddress 10.10.10.10`, `subStatus`
`0xc000006a` (wrong password) or `0xc0000064` (account does not exist), NTLM authentication.

## Re-run (2026-12-15)

`soc-server` had to be restored to snapshot `13.3-wazuh-sysmon-ingest-ok`, taken before the first
run (see `installation/lab-setup.md`), so the alerts of 14 Dec were no longer in Wazuh. The
current rule file was installed (SHA-256 `45279f42…`) and the scenario was run again with the
same method, plus two negative tests for 100102. For the "other source IP" test, `soc-server`
briefly used a second address, 10.10.10.11, for traffic to `win11-ep01`. The temporary firewall
rule `SOC-Lab-SMB-In` allowed TCP 445 from 10.10.10.10 and 10.10.10.11 only.

| Time (UTC) | Test | Expected | Actual (Wazuh) |
|---|---|---|---|
| 18:43:56–18:44:17 | 6 wrong passwords for `scen1user` from 10.10.10.10 | 100100 on the 5th | 60122 ×4, **100100** (level 10) at 18:44:14, 60122 |
| 18:44:28 | `labadmin` logs on from 10.10.10.10 (other account) | no 100102 | 92657 only (level 6) |
| 18:44:32 | `scen1user` logs on from 10.10.10.11 (other source IP) | no 100102 | 92657 only (level 6) |
| 18:44:38 | `scen1user` logs on from 10.10.10.10 | 100102 | **100102** (level 12) |
| 18:55:10–18:55:31 | Spray: 5 non-existent accounts after a 10-minute quiet gap | 100101 on the 5th | 60122 ×4, **100101** (level 10) on `erin` |
| 18:55:44–18:55:55 | Benign: 2 typos, then the right password | no 1001xx | 60122, 60122, 92657. Quiet. |

Screenshots (Wazuh dashboard, Threat Hunting → Events, 15 Dec):

- [scenario1-alerts.png](../../screenshots/scenario1-alerts.png): filter
  `rule.id:(100100 or 100101 or 100102)`, exactly the 3 expected alerts. It is also the evidence
  for 100102 (level 12, 18:44:38); no separate detail screenshot was taken.
- [scenario1-negative-tests.png](../../screenshots/scenario1-negative-tests.png): filter
  `rule.id:(92657 or 60122 or 100102)`, 15 hits, showing 100102 only once. The screenshot does
  not show source IPs; the `labadmin` and 10.10.10.11 logons are identified in the exported
  alerts (Evidence below).
- [wazuh-overview.png](../../screenshots/wazuh-overview.png): the Overview page with the agent
  active.

## Faults found and fixed

1. **Rule 100120 did not compile in Wazuh** (`wazuh-analysisd -t`: error 5107). Its PCRE2
   pattern repeated a group `{0,1000}` times. PCRE2 copies the group per repeat and passed its
   size limit, while Python's `re` (used offline) accepted it. Fixed with `*?`. A new test rejects
   group repeats above 500.
2. **100102 never fired at first.** Under the same parent, Wazuh tries **level-0 rules first**: the
   built-in 92651 (level 0) took every remote 4624 before 100102 (level 12) was tried. Diagnostic
   rules confirmed it: a child of 60106 at level 12 never fired, while a child of 92651 did.
   - Fix: each custom rule also names the level-0 built-in siblings as parents. 13 rules changed.
   - The offline model now tries level-0 rules first, and a regression test checks every rule.
3. **`wazuh-logtest` cannot test these rules.** Its input gets the generic `json` decoder, not
   the built-in `windows_eventchannel` decoder, even with `-l EventChannel`. Validation uses
   live events instead.

## Limitations

- `different_field` (100101) compares each earlier event with the current one, so earlier
  failures for *other* accounts from the same source also count. One test without a quiet gap
  fired on the 2nd new account because of this.
- 100102 fires on any success within 10 minutes of a 100100 alert from the same source and
  account, even if the user then only mistyped twice. A success for another account or from
  another source IP does not fire (`same_field` on both), checked offline and live (2026-12-15).
- The "other source IP" test used a second address on the same host, not a second machine.
- Only NTLM over SMB was tested. RDP (logon type 10) and Kerberos were not.
- Attacker and SIEM are the same host.

## Evidence

- Incident reports from the Python engine (analyst conclusion pending):
  [investigation-reports/lab-scenario1/](../../investigation-reports/lab-scenario1/)
- Raw evidence, kept off Git (raw logs): `C:\SOC-Lab\evidence\scenario1\` on the host laptop.
  - `s1-security.evtx`: SHA-256 `ac642e95…ef5f0`, Security 4624/4625/4634/4740, 21:33–22:04 UTC
  - `wazuh-alerts.jsonl`: SHA-256 `5e7c2e81…5820c`, 96 Wazuh alerts
- Rule file installed on the manager for the 14 Dec run: SHA-256 `6a11fe43…` (the repo file
  at commit `0bba606`).
- Re-run, 15 Dec: `C:\SOC-Lab\evidence\scenario1-rerun-2026-12-15\` on the host laptop.
  - `wazuh-alerts.jsonl`: SHA-256 `9d38e744…68d3`, 207 alerts from `win11-ep01`, 18:43:50–18:57:00 UTC
  - `s1-rerun.log`: SHA-256 `99dbb348…0696`, the run log with results and the alert summary
  - Rule file on the manager: SHA-256 `45279f42…`. The commit that records this re-run changes
    only comments and `<info>` text of 100102, so the manager gets that file at the next re-install.
- Dashboard screenshots: see the re-run section above.
