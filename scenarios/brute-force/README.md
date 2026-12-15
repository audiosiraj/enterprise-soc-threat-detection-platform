# Scenario 1: brute force against a Windows endpoint (lab validation)

**Result: passed (2026-12-14).** Wazuh rules 100100–100102 and Python rules PY-AUTH-001 to
PY-AUTH-003 fired on live lab events. The tests also found two rule-tree faults, now fixed.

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
  another source IP should not fire (`same_field` on both); that is checked offline only, and a
  live re-test is pending.
- Only NTLM over SMB was tested. RDP (logon type 10) and Kerberos were not.
- Attacker and SIEM are the same host.

## Evidence

- Incident reports from the Python engine (analyst conclusion pending):
  [investigation-reports/lab-scenario1/](../../investigation-reports/lab-scenario1/)
- Raw evidence, kept off Git (raw logs): `C:\SOC-Lab\evidence\scenario1\` on the host laptop.
  - `s1-security.evtx`: SHA-256 `ac642e95…ef5f0`, Security 4624/4625/4634/4740, 21:33–22:04 UTC
  - `wazuh-alerts.jsonl`: SHA-256 `5e7c2e81…5820c`, 96 Wazuh alerts
- Rule file installed on the manager for these tests: SHA-256 `6a11fe43…` (the repo file at commit `0bba606`). Later commits changed only comments and `<info>` text; the manager gets the new file at the next re-install.
- Dashboard screenshots: pending, `screenshots/scenario1-*.png`
