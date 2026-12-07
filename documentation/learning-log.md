# Learning log

One entry per software phase: a 5-line summary of the new files and 3 team-lead questions.
In autonomous build mode the questions are written here instead of waiting for answers.
Answer them in your own words before the interview-preparation phase (Phase 23).

Open questions: Phase 1 (asked in chat on 2026-12-07) and every phase below are **unanswered**.

---

## Phase 2: detection rules engine (2026-12-07)

**What the new files do**

1. `soc_engine/rules/base.py`, `helpers.py`, `engine.py`: the `Alert` and `Rule` classes, shared
   helpers (sliding windows, path checks), and `run_rules`, which runs all 15 rules over events.
2. `authentication.py`, `powershell.py`: brute force, password spray and success-after-failures
   (4625/4624); suspicious PowerShell command lines, script blocks and Office-spawned shells.
3. `persistence.py`, `network.py`, `accounts.py`: scheduled tasks, autostart registry values,
   Startup folder, services; beaconing, interpreter network use, port scans; privileged groups.
4. `register.py`, `__main__.py`: generate `test-results/detection-register.md` from the rule
   code and a run on the 7 public files; a CLI that prints alerts for any EVTX/JSON file.
5. `tests/builders.py` and `tests/test_rules_*.py`: synthetic event builders, true-positive and
   benign tests for every rule, the scenario-6 chain test and the public-dataset regression test.

**Team-lead questions (unanswered)**

1. NETWORK SERVICE was added to the local Administrators group (4732). Why is that critical, and
   what would you check before escalating?
2. PowerShell made an LDAP connection to a domain controller. Could that be legitimate admin
   work? Which events would you check next?
3. How would you link the EventCacheManager scheduled task (4698) to the 4624 logon from
   172.18.39.5, and what containment would you recommend?

---

## Phase 3: Wazuh and Sigma rules, pending lab validation (2026-12-07)

**What the new files do**

1. `wazuh/custom-rules/soc_custom_rules.xml`: 30 Wazuh rules (100100–100152) for 14 of the 15
   Python detections, built on verified Wazuh 4.14.11 parent rules; all pending lab validation.
2. `sigma/rules/*.yml`: 23 Sigma rules, including v2 correlations for brute force, spray, port
   scan and new-account-made-admin; all pass `sigma check --fail-on-issues`.
3. `soc_engine/rulesets/wazuh.py`: loads Wazuh XML and models its rule tree (level ordering,
   first matching child, OS_Regex/PCRE2 translation) so rules can be checked without Wazuh.
4. `soc_engine/rulesets/sigma.py`: loads Sigma rules with pySigma and evaluates them on our
   normalised events, including event_count, value_count and temporal_ordered correlations.
5. `soc_engine/rulesets/register.py`, `tests/rule_samples.py` and the 3 new test files: the
   generated Wazuh/Sigma register, shared samples run through all three layers, and checks.

**Team-lead questions (unanswered)**

1. On the UserHunter file, Wazuh's built-in rule 92103 (LDAP, level 6) wins over our custom
   network rule. How does sibling-rule level ordering decide which Wazuh rule fires?
2. Wazuh rule 100152 (PY-ACCT-002) joins the account creation and the group change on the
   creator's logon ID. Which real attack would it miss, and how would you still catch it?
3. Why can't beaconing (PY-NET-001) be written as a Wazuh or Sigma rule, and what does each
   detection layer (Wazuh, Sigma, Python) catch that the others miss?
