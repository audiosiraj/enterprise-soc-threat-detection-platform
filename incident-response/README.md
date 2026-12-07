# incident-response

Response playbooks and the dry-run executor (Phase 11).

**Dry run only: nothing on any system is changed.** Real actions come in Phase 20, in the lab.
The channel for them (Wazuh active response or a remote management channel) is decided then.

| Folder | What it holds |
|---|---|
| `playbooks/` | The four playbooks below, as YAML. They are checked on load: unknown rules, actions or fields are refused. |
| `automation/` | Empty until Phase 20 (real actions, lab only). |
| `audit/` | The audit log, `audit-log.jsonl`. Git-ignored, because it holds incident data. |

| ID | Playbook (spec Part 8) | Used for |
|---|---|---|
| PB-001 | Brute force and account misuse | PY-AUTH-001..003, PY-ACCT-001..002 |
| PB-002 | Suspicious process and persistence | PY-PS-001..003, PY-PERS-001..004 |
| PB-003 | Suspicious network connection | PY-NET-001..003 |
| PB-004 | Multi-stage attack | any incident with alerts in 3 or more ATT&CK tactics |

## Controls

- **Manual steps** (`do`) are for the analyst.
- **Action steps** name one of ten actions in `detection-engine/soc_engine/response/actions.py`.
  Each action states what it would change and how to undo it.
- **Targets** come from the incident report. The planner:
  - never blocks internal addresses;
  - never disables service accounts (SYSTEM, machine accounts);
  - plans each action on a target once, even when several playbooks ask for it;
  - plans nothing for an incident that an approved allowlist entry suppressed.
- **Approval gate.** Every destructive action needs an approval. The approval must:
  - name the action's digest (shown in square brackets);
  - come from a person other than the one who requested the run. Names like "engine" and
    "AI assistant" are refused;
  - give a reason of at least 10 characters.

  Only `collect_evidence`, which is read-only, runs without approval.
- **Audit log.** Append-only JSON lines. Each entry records who, what, when, why and the result,
  plus the hash of the entry before it. `verify` finds entries that were changed, removed or
  reordered.
- **Rollback plan.** Listed for every simulated action, newest first. A stopped process is marked
  "NOT reversible".
- **Static test.** `tests/test_response.py` reads the package's source code. It fails if the code
  imports anything that runs programs, opens connections or edits the registry, or if the code
  writes any file except by appending to the audit log.

## Run it

`[WINDOWS POWERSHELL — UNIVERSITY LAPTOP]`, in `detection-engine`:

```powershell
..\.venv\Scripts\python.exe -m soc_engine.response playbooks
..\.venv\Scripts\python.exe -m soc_engine.response dry-run tests\fixtures\scenario6_multi_stage.jsonl --requested-by alice
..\.venv\Scripts\python.exe -m soc_engine.response dry-run tests\fixtures\scenario6_multi_stage.jsonl --requested-by alice --approvals approvals.yml
..\.venv\Scripts\python.exe -m soc_engine.response verify
```

The approvals file, written by the approver:

```yaml
approvals:
  - action: 1608c0ea2e17c34e   # the digest of "isolate WS01.lab.local" in the scenario 6 attack
    approver: dana             # not the person in --requested-by
    reason: P1 multi-stage attack, isolation agreed with the IR lead
```

## Limitations

- **Approvals are names typed into a file, not signed-in identities.** A real SOC takes
  approvals from its ticketing or SOAR system, where the approver signs in. Phase 20 must close
  this gap before any real action runs.
- **The log shows tampering but cannot prevent it.** Anyone who can rewrite the whole file can
  rebuild a valid chain, or cut off the newest entries. After every run, keep the last hash (the
  CLI prints it) in the ticket. A different last hash then shows the change.
