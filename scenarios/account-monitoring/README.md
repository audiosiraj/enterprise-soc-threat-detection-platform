# Scenario 5: account creation and privilege changes (lab validation)

**Result: passed, with one rule defect found and fixed (2026-12-16).** Every attack-style test
raised its planned Wazuh rule and Python alert at the planned severity, and the benign control
stayed free of custom alerts. The run also showed that the Wazuh privileged-group rules fired on
member **removals** as well as additions. That was fixed and re-tested live the same night. No
test account was left behind. The plan is checked offline in
`detection-engine/tests/test_scenario5_plan.py`.

## Files

| File | What it is |
|---|---|
| [s5-tests.json](s5-tests.json) | The test plan: each account or group change and the Wazuh and Python result expected for it |
| [s5-run-tests.ps1](s5-run-tests.ps1) | Runs ONE test per call on `win11-ep01` only, so each test gets its own logon session; random passwords, never printed |
| [../../investigation-reports/lab-scenario5/](../../investigation-reports/lab-scenario5/) | The incident report the Python engine generated from the lab logs |

## Setup

| Item | Value |
|---|---|
| Endpoint | `win11-ep01` (Windows 11, Wazuh agent 4.14.11), time zone UTC |
| Manager | `soc-server`, Wazuh 4.14.11; rule file `e4e781a9…` during the run, `68a33cb5…` for the re-test (eventID fix), `353414a1…` final (labels only) |
| Rollback | Offline snapshots `utc-2026-12-16` on both VMs, taken before the run |
| Isolation | NAT cables unplugged on both VMs; only the host-only `SOC-Lab` network |
| Safety | Local test accounts only (`s5a1`, `s5a4`, `s5b1`), random passwords never shown, all deleted by test Z; the built-in Guest stays disabled and is removed from Administrators after 10 s |

Run: `[UBUNTU VM TERMINAL]` is not needed; each test runs over SSH from the host as a separate
session, in order A1, A2, A4a, A4b, B1, Z:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File C:\SOC-Stage\s5-run-tests.ps1 -Test A1
```

## Results (2026-12-16, UTC, manager clock)

| Test | Action | Expected | Wazuh (live) | Python engine | Pass |
|---|---|---|---|---|---|
| A1 | Create `s5a1` and add it to Administrators, same session | 100152; PY-ACCT-001 high + PY-ACCT-002 high | **100152** L12 at 02:16:27 (plus built-in 60109/60110 L8) | PY-ACCT-001 high, PY-ACCT-002 high ("0 s after it was created") | ✅ |
| A2 | Add the built-in Guest (RID 501) to Administrators, hold 10 s, remove | 100151; PY-ACCT-001 critical | **100151** L14 at 02:17:02 | PY-ACCT-001 critical | ✅ |
| A4a | Create `s5a4` (setup) | built-in only | 60109/60110 L8 | none | ✅ |
| A4b | Add `s5a4` to Administrators in a NEW session, 34 s later | 100150; PY-ACCT-001 high (+ PY-ACCT-002 by design) | **100150** L12 at 02:18:22, and not 100152 | PY-ACCT-001 high, PY-ACCT-002 high ("34 s after") | ✅ |
| B1 | Create `s5b1` and add it to Users (benign) | no custom alert | built-in 60170 L5 only | none | ✅ |
| Z | Clean-up: reset, disable, enable, change, remove from Administrators, delete all three | no custom alert | ❌ **100152** L12 twice and (in A2) **100151** on the 4733 removals | none | fixed |
| A2 re-test | Same as A2 after the fix (02:24) | 100151 once | **100151** L14 for the add; the removal gave only built-in 60154 | PY-ACCT-001 critical | ✅ |

Events seen in Wazuh during the run: 4720, 4722, 4724, 4725, 4726, 4728, 4729, 4732, 4733 and
4738. Python ignored the removals, password reset and enable/disable, as designed.

## Findings

1. **Rule defect: removals were treated as additions (fixed).** Rule 100150 used the built-in
   parents 60154 ("Administrators Group Changed"), 60159 and 60161. Those parents also cover
   member **removed** (60145 = 4733, 60142 = 4729). So removing `s5a1`, `s5a4` or Guest from
   Administrators raised 100150 and its children 100151/100152: an analyst would have seen a
   critical "Guest added to Administrators" alert for the clean-up. Fix: 100150 now also requires
   `win.system.eventID` 4728, 4732 or 4756. Regression test:
   `test_wazuh_member_removal_is_not_a_privileged_addition` (failed before the fix, passes now).
   Live re-test of A2 confirmed it.
2. **The two engines correlate differently, by design.** Wazuh 100152 needs the account
   creation and the group add in the **same logon session** (`subjectLogonId`), so A4b (new
   session) gave only 100150. Python PY-ACCT-002 uses a 60-minute window per account, so it
   fired for A4b too. Wazuh is stricter (fewer false positives from an admin who creates an
   account and adds it later); Python catches the split-session case.
3. **Built-in coverage is noisy but useful.** Every account change raised level-8 built-in
   rules (60109, 60110, 60111). The custom rules add the privileged-group context that turns
   "an account changed" into "who now has admin rights".
4. **Clock drift.** `win11-ep01`'s clock was up to ~50 s behind the manager (see
   `installation/lab-setup.md`); events were matched by order and account, not exact time.

## Evidence

Stored outside the repo in `C:\SOC-Lab\evidence\scenario5\` (raw logs are never committed):

| File | SHA-256 |
|---|---|
| `s5-run.log` (runner log, UTC times) | `5ac8c60673c375daad32e78c6603e2c3a7858da6cd290c2d85249ea2f6505b71` |
| `s5-security.evtx` (41 events: 4720–4738, 02:14–02:28) | `8f5a0064f7a4fadb48bed563b8e1d189b1d3e816efd2e3a9a2cd11899d490fa4` |
| `wazuh-alerts.jsonl` (1,106 alerts from `win11-ep01`, 02:16–02:27) | `2db932593ee55ac3b479a178284e642f6e2ad7b019fb3e7fa93f9593226a96b9` |

## Limitations

- Local accounts only; no domain controller, so 4728/4756 (domain groups) were checked only
  offline.
- 4724 (password reset), 4725/4722 (disable/enable) and 4738 have no custom rule; they are
  context in the incident report only.
- Screenshots: pending (see the request table in the project status).
