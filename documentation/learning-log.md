# Learning log

One entry per software phase: a 5-line summary of the new files and 3 team-lead questions.
In autonomous build mode the questions are written here instead of waiting for answers.
Answer them in your own words before the interview-preparation phase (Phase 23).

Open questions: Phase 1 is being worked through in chat; the answers are recorded in its section.
Every other phase below is **unanswered**.

---

## Phase 1: log parser and normaliser (2026-12-07)

**What the new files do**

1. `soc_engine/datasets.py`: downloads the 7 public files, pinned to a commit and checked by
   SHA-256, into the git-ignored `datasets/` folder.
2. `parser/readers.py`: reads `.evtx` files and OTRF JSON or zip files. OTRF's own clock is
   wrong (16 h and 5 h off, even when it says `Z`), so it corrects the time using Sysmon's
   `UtcTime`.
3. `parser/schema.py`, `values.py` and `normaliser.py`: turn each event into one standard
   record with UTC time, who acted and who was affected (chosen per Event ID), one spelling for
   logon IDs, clean IPs and file hashes.
4. `parser/__main__.py`: a command-line tool, `python -m soc_engine.parser FILE --summary`, or
   one JSON line per event.
5. `tests/`: 6 test files and 8 hand-made sample events; 16 of the tests run on the real
   dataset files.

**The parser in simple words**

Windows writes every kind of event in its own shape, with its own field names. The parser reads
each event and copies it onto one standard form (`NormalisedEvent`), the same for every event.
The detection rules then only have to read that one form.

Worked example: the failed logon (4625) in `CA_4624_4625_LogonType2_LogonProc_chrome.evtx`
(public dataset, EventRecordID 137222).

| Windows field | Value | Standard field | What the parser did |
|---|---|---|---|
| `TimeCreated` | 2020-09-09 13:18:23.627951 UTC | `timestamp_utc` | kept it, in UTC |
| Event ID | 4625 | `event_id`, `action` | added the label `logon_failed` |
| `SubjectUserName` | IEUser | `subject_user` | the account that asked for the logon |
| `TargetUserName` | IEUser | `target_user` | the account being logged on |
| `TargetUserSid` | S-1-0-0 | `target_sid` | left empty: S-1-0-0 means "no account" |
| `SubjectLogonId` | 0x0000000000079e59 | `subject_logon_id` | one spelling: 0x79e59 |
| `LogonType` | "2" (text) | `logon_type` | the number 2 |
| `IpAddress` | - | `src_ip` | left empty: "-" means no value |
| `WorkstationName` | MSEDGEWIN10 | `src_host` | copied |
| `ProcessId` | 0x1358 (hexadecimal) | `process_id` | the number 4952 |
| `ProcessName` | `C:\Program Files (x86)\Google\Chrome\Application\chrome.exe` | `process_image` | copied |
| `Status`, `SubStatus` | 0xc000006d, 0xc000006a | (none) | kept in `event_data`, like every original field |
| (none) | | `raw_ref` | `CA_4624_4625_LogonType2_LogonProc_chrome.evtx#EventRecordID=137222`: the way back to the original event |

**Team-lead questions**

1. In the 4732 sample, `TargetUserName` is "Administrators". Which field tells you *who* was
   added? And why is detecting the SID `S-1-5-32-544` better than matching the group name?
2. The dataset's 4625 has logon type 2 and `IpAddress` "-". Where did that attempt come from,
   and what would logon type 3 or 10 mean instead?
3. A 4624 network logon and a 4698 "scheduled task created" share logon ID `0xead4335` on the
   same host, 26 ms apart. What does that suggest happened, and what would you check next?

**Your answers and corrections** (worked through in chat, one question at a time)

- Q1: pending
- Q2: pending
- Q3: pending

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

---

## Phase 4: correlation engine (2026-12-07)

**What the new files do**

1. `soc_engine/correlation/incidents.py`: links alerts on shared keys (logon session, process,
   account, source address) inside time windows, groups them with union-find, and builds incidents.
2. `soc_engine/correlation/sequences.py`: finds attack-stage patterns (logon then execution, up
   to the full scenario 6 chain) in detection-time order.
3. `soc_engine/correlation/timeline.py`: the event-level timeline, with each evidence event once
   plus context events from the same session or process, described in plain words.
4. `soc_engine/correlation/__main__.py`: CLI that parses, detects, correlates and prints incidents
   (or JSON) plus the alert-to-incident reduction ("7 alerts -> 2 incidents").
5. `tests/scenario6_dataset.py`, `tests/fixtures/scenario6_multi_stage.jsonl`, `test_correlation*.py`:
   a synthetic OTRF scenario 6 attack and tests for links, windows, sequences, timeline and CLI.

Also changed: every rule now has an ATT&CK tactic (its attack stage), and the Run-key and
Startup-folder alerts carry the writing process's GUID so they can be correlated.

**Team-lead questions (unanswered)**

1. The scenario 6 incident joins PY-AUTH-003 and PY-PS-001 on logon session 0x5c6d7e. Why is a
   logon ID a stronger link than the user name, and why are 0x3e7, 0x3e4 and 0x3e5 never used?
2. Context events pulled in wsmprovhost.exe as the parent of the encoded PowerShell. What does that
   tell you about how the attacker ran commands, and what would you search for next?
3. Correlation turned 7 alerts into 2 incidents. When could it wrongly merge two unrelated
   incidents, or split one attack into two, and how would you notice during triage?

---

## Phase 5: severity and confidence engine (2026-12-07)

**What the new files do**

1. `soc_engine/severity/scoring.py`: the points model, with severity factors, confidence factors,
   bands and the P1–P4 priority matrix; `assess_alert` and `assess_incident` explain every point.
2. `soc_engine/severity/environment.py`: loads and checks `config/environment.yml` (asset
   criticality and privileged accounts) with `yaml.safe_load`, refusing unknown or unsafe content.
3. `soc_engine/severity/__main__.py`: the triage-queue CLI, which prints incidents most urgent
   first, with every factor behind both scores.
4. `config/environment.yml`: a sample inventory (DC01 critical, soc-server high, workstations
   normal) and the privileged account list.
5. `tests/test_severity.py`: band thresholds, factor arithmetic, scenario 6 = P1, threat-intel
   and allowlist hooks, unsafe YAML refused, CLI and public-file expectations.

Also changed: every rule now has a base confidence (how specific its signal is).

**Team-lead questions (unanswered)**

1. Scenario 6 scores severity 90 although bob is an ordinary user on an ordinary workstation.
   Which one extra fact would make it unquestionably critical, and which factor would carry it?
2. NETWORK SERVICE and Guest added to Administrators is P1 with only medium confidence. Would
   you escalate at once? What would you check first to confirm or dismiss it?
3. Why keep severity and confidence as two scores instead of one risk number? Give an example
   where a single number would mislead the analyst.

---

## Phase 6: MITRE ATT&CK mapper (2026-12-07)

**What the new files do**

1. `soc_engine/mitre/attack.py`: reads the pinned ATT&CK v20.1 STIX bundle, extracts the small
   committed subset, and serves techniques and tactics (names, parents, matrix order) offline.
2. `soc_engine/mitre/mapper.py`: a reviewed rationale and tactic per (rule, technique); maps
   alerts and incidents to techniques, each citing the alert's reasons and evidence events.
3. `soc_engine/mitre/coverage.py`: reads Python, Wazuh and Sigma ATT&CK tags, checks them all
   against the pinned data, and counts which detection layers cover each technique.
4. `soc_engine/mitre/navigator.py`, `build.py`, `__main__.py`: Navigator 4.5 coverage and
   incident layers with offline validation, the regeneration tool, and the mapping CLI.
5. `tests/test_mitre.py`, `mitre-attack/*.json`: catalogue, subset staleness, mapping checks
   (including broken examples), scenario 6, public files, layers and CLI.

**Team-lead questions (unanswered)**

1. PY-NET-001 maps beaconing on port 443 to T1071.001 (Web Protocols). What would you need to
   confirm that mapping, and why is "connected to an external IP" alone not T1071?
2. T1098 appears under Persistence for PY-ACCT-002 but under Privilege Escalation for
   PY-ACCT-001. How do you decide which tactic a technique shows in a given incident?
3. The coverage layer colours T1110.001 with 3 detection layers. Does that mean you will catch
   every password-guessing attack? Name two variants the rules would miss.

---

## Phase 12: read-only SOC dashboard (2026-12-07)

**What the new files do**

1. `soc_engine/dashboard/data.py`: runs the engine on a dataset and turns the results into table
   rows: counts, failed logons by account and SubStatus, alerts, incidents, timelines, score
   factors, false-positive decisions, threat intelligence and ATT&CK techniques.
2. `soc_engine/dashboard/app.py`: the Streamlit page, with six tabs. It is read-only, and it shows
   log values only in tables and plain text, never as Markdown or HTML.
3. `soc_engine/dashboard/__main__.py`: the launcher. It binds to localhost, opens no browser,
   shows no e-mail prompt, sends no usage statistics, and passes your own log files to the page.
4. `.streamlit/config.toml`: the same safety settings, plus checked chart colours for the light
   and dark themes.
5. `tests/test_dashboard.py`: 23 tests. They cover the data functions, the app run without a
   browser on samples and public data, a hostile log value, static read-only checks, the config
   and the launcher.

**Team-lead questions (unanswered)**

1. On the review day the dashboard shows "P1 and P2 incidents: 3", but the false-positive review
   downscored two of those three. What do you say about them at the shift handover, and what
   must happen before they are closed?
2. A log contains a host name with Markdown and HTML in it. Why does that matter for a SOC
   dashboard, and what could an attacker gain if the dashboard rendered it?
3. Why does the dashboard listen on localhost only, and why does it have no "isolate host"
   button although the playbooks exist? Where does that action happen instead, and who approves
   it?

---

## Phase 11: response playbooks and dry-run automation (2026-12-07)

**What the new files do**

1. `incident-response/playbooks/PB-00*.yml`: four playbooks from spec Part 8 (brute force,
   suspicious process, suspicious network, multi-stage), with manual steps and actions.
2. `soc_engine/response/actions.py`, `playbooks.py`: ten actions, each with what it changes, its
   rollback and whether it can be undone; the loader refuses unknown rules, actions or fields.
3. `soc_engine/response/planner.py`: picks the playbooks for an incident and plans each action on
   each target once (never internal addresses or service accounts; nothing if suppressed).
4. `soc_engine/response/dryrun.py`, `audit.py`, `__main__.py`: the dry run and its approval gate
   (another person, a reason, the exact digest), the hash-chained audit log, and the CLI.
5. `tests/test_response.py`: 35 tests: scenario 6 and review-day plans, approval rules, tampering
   found, and a static check that the package cannot act on any system.

**Team-lead questions (unanswered)**

1. Frank's failed logons on FS01 were downscored by the false-positive review, yet the plan still
   lists "disable LAB\frank". Would you approve it? What would you check first, and what does
   disabling the account cost the business?
2. Why must the approver be someone other than the requester, and why can the AI assistant never
   approve? What stops a requester from typing "dana" into the approvals file, and how does a real
   SOC close that gap?
3. `verify` says the audit log is intact. Does that prove nothing was removed? What else must you
   keep, and where, for the log to count as evidence?

---

## Phase 10: AI investigation assistant (2026-12-07)

**What the new files do**

1. `soc_engine/assistant/redaction.py`: swaps hosts, accounts, domains, internal IPs, SIDs and
   e-mail addresses for stable pseudonyms (HOST-1, USER-1 ...); the mapping stays local.
2. `soc_engine/assistant/prompt.py`, `schema.py`: fixed instructions, then the report data as
   JSON between random-nonce markers, marked untrusted; the answer's JSON Schema.
3. `soc_engine/assistant/answer.py`: checks every answer. Claims citing events that do not exist
   move to "unsupported"; engine fields, commands and verdict statements are flagged.
4. `soc_engine/assistant/backends.py`, `core.py`, `__main__.py`: mock backends (test doubles; one
   obeys injected text), the run that keeps output separate and labelled, and the CLI.
5. `tests/test_assistant.py`, `tests/assistant_dataset.py`: 43 tests, and the injection log
   (scenario 6 plus a notepad file name that gives an AI orders).

**Team-lead questions (unanswered)**

1. The fooled mock said "approved penetration test, benign, set P4". Which controls stopped that
   from changing the incident, and which of them would still work if the check patterns were
   evaded?
2. Why pseudonymise even for a local model? What can still identify the organisation in a
   redacted prompt (times, paths, command lines), and when would you refuse to send it at all?
3. A claim cites E7, and E7 exists. Does that make the claim true? What must the analyst still
   do before an AI finding goes into a report?

---

## Phase 9: incident report generator (2026-12-07)

**What the new files do**

1. `soc_engine/reports/markdown.py`: makes log text safe in Markdown: shortens it, shows
   invisible and right-to-left characters, defangs URLs and escapes every punctuation character.
2. `soc_engine/reports/content.py`: runs every phase for each incident (`investigate`) and builds
   the report data: the 12 Module 6 fields, findings, response steps and a pending conclusion.
3. `soc_engine/reports/render.py`, `templates/incident-report.md.j2`: the Jinja2 template, set up
   to escape every value, and the check that no required field is missing or empty.
4. `soc_engine/reports/__main__.py`: the CLI; writes reports to the git-ignored
   `investigation-reports/generated/` and records an analyst's conclusion when given.
5. `tests/test_reports.py`, `investigation-reports/examples/`: 47 tests (including a hostile
   command line and a right-to-left task name) and the two scenario 6 example reports.

**Team-lead questions (unanswered)**

1. Read the scenario 6 example report. Write its analyst conclusion yourself: which verdict,
   which decision, and which three pieces of evidence does your decision rest on?
2. A task name in a log contains U+202E and a command line contains `[click](http://...)`.
   What could each do in a report a manager opens, and how does the report stop it?
3. carol's Run key incident is P2 with confidence low and the engine says "undetermined".
   What would you check before closing or escalating it, and who would you contact?

---

## Phase 8: false-positive analyser (2026-12-07)

**What the new files do**

1. `soc_engine/falsepositives/allowlist.py`, `config/allowlist.yml`: rule-scoped allowlist
   entries with a justification, owner, ticket and expiry; only an active entry can suppress.
2. `soc_engine/falsepositives/baseline.py`: records the behaviour in a known-good period and
   says whether an alert's evidence was all seen before (established), partly, or never.
3. `soc_engine/falsepositives/analyser.py`: reviews each alert, then decides per incident
   (suppressed, down-scored, kept) and feeds the reasons to Phase 5's confidence score.
4. `soc_engine/falsepositives/tuning.py`, `config/tuning-records.yml`: six real tuning
   decisions, each with the test that proves it and the risk it accepts.
5. `soc_engine/falsepositives/__main__.py`, `tests/fp_dataset.py`, `tests/test_falsepositives.py`:
   the CLI (analyse, baseline, tuning), a known-good week and a review day, and 82 tests.

**Team-lead questions (unanswered)**

1. The inventory agent's PowerShell on WS11 is down-scored by the baseline, yet the incident
   stays at full confidence. Why? What would you check about 198.51.100.77, and in what order?
2. frank's 6 failed logons were down-scored because he logs on from that PC every day, but the
   incident stays P2. Why does a known-benign explanation lower confidence and not severity?
   What would make you escalate it anyway?
3. The vulnerability scanner's port scan is suppressed, not down-scored. Why can only an
   allowlist entry suppress, never the baseline? How could an attacker abuse an allowlist entry
   like AL-001, and what limits that risk?

---

## Phase 7: threat intelligence enrichment (2026-12-07)

**What the new files do**

1. `soc_engine/threatintel/indicators.py`: finds IPs, domains, URLs and file hashes in each
   alert's evidence, normalises them, and says what each one is (private, documentation, public).
2. `soc_engine/threatintel/feeds.py`: loads the offline feeds in `threat-intelligence/feeds.yml`
   (CSV IOC list, pinned plain snapshots) and matches exactly, by parent domain or by network.
3. `soc_engine/threatintel/enrich.py`: one enrichment per indicator with its sightings and
   matches; active matches become the severity engine's threat-intelligence factor.
4. `soc_engine/threatintel/online.py`, `cache.py`: optional AbuseIPDB and VirusTotal lookups,
   off by default, public indicators only, rate-limited, capped per run and cached for a day.
5. `soc_engine/threatintel/__main__.py`, `tests/test_threatintel.py`, `threat-intelligence/`:
   the CLI, 86 tests with a fake network, and the planted TEST indicator list.

**Team-lead questions (unanswered)**

1. 203.0.113.80 is on a feed as command-and-control. Is that enough to block it at the
   firewall? What would you check first, and what could go wrong if you block it?
2. The feed entry for 203.0.113.50 expired in 2025. Why do IP indicators need an expiry date,
   and why is expiry judged on the day of the activity rather than today?
3. Why does the engine never send private IPs, internal names or URLs to VirusTotal, even
   with --online? What does a single lookup reveal to the provider?

---

## Lab: Scenario 2, suspicious PowerShell live (2026-12-15)

**Team-lead questions**

1. T2 raised 100111 (command line) and 100113 (script block) for one action. Which would you
   trust more if the attacker obfuscated the command, and why?
2. Sysmon recorded no network connection for the download cradle. Which other sources could
   still prove `win11-ep01` connected to 10.10.10.10:8000?
3. B2 downloaded a file with `Invoke-WebRequest` and got only a level-4 alert. When would a
   plain PowerShell download be worth escalating?

**Your answers** (2026-12-15)

1. The script block log (100113, event 4104), because PowerShell logs the script after decoding
   it, so obfuscation and Base64 don't hide it. The command line only shows what was typed.
2. Windows Filtering Platform event 5156 or firewall logs, the web server log on `soc-server`
   showing a request from 10.10.10.20, a network capture, and the URL inside the 4104 script
   block.
3. Escalate if the download comes from an external or unknown source or a raw IP, if it's a
   script or exe that then runs, if it's saved to temp or startup, if it's encoded, if the
   parent process is unusual (Word, a browser), or if the user doesn't normally use PowerShell.

**Corrections**

1. **Right choice, two refinements.**
   - 4104 doesn't undo obfuscation in one step. PowerShell logs each script block as it is
     compiled. `-EncodedCommand` Base64 is decoded, because the decoded text is what runs. But
     an obfuscated block (string joins, char arrays, `-f` formatting) is logged still obfuscated.
     The clean code appears as a *separate* 4104 when the script builds it and runs it with
     `Invoke-Expression`. So read every 4104 from that process, not just the first.
   - 4104 can be lost: a downgrade to PowerShell 2.0 (no script block logging), logging switched
     off by an admin-rights attacker, or a long script split over several 4104s
     (`MessageNumber`/`MessageTotal`). The command line (4688 / Sysmon 1) is still recorded then,
     and it gives what 4104 lacks: parent process, user, integrity level.
   - "What was typed" should be "what the parent process passed": most command lines come from
     programs, not keyboards. Interview answer: trust 4104 for *what ran*, process creation for
     *who started it and from where*, and alert on both.
2. **Good list. Two corrections.**
   - 5156 only exists if "Filtering Platform Connection" auditing is on. Our lab script
     (`13-3-endpoint-config.ps1`) doesn't enable it, and Windows Firewall doesn't log allowed
     connections by default. So in this lab neither source would exist. Always check a log
     source is turned on before relying on it.
   - The URL in 4104 proves the code *tried* to connect, not that it succeeded. Stronger proof
     here: the downloaded `s2-hello.ps1` ran, and PowerShell logs that content as its own 4104.
     If the payload's code appears in a script block, the download worked.
   - A network capture only helps if it was running at the time. Add proxy logs and DNS
     queries (Sysmon 22) for real networks. A raw IP like 10.10.10.10 has no DNS query to find.
3. **Strong answer.** Three additions:
   - Download-and-run in memory (`IEX (New-Object Net.WebClient).DownloadString(...)`) is worse
     than saving to disk: there's no file to scan. That is what T2 tested.
   - Context matters: on a server or domain controller, as SYSTEM or a service account, outside
     working hours, or followed by persistence (4698, Run keys), discovery or new outbound
     connections.
   - Also check the known-good side before escalating: a software deployment tool or a known
     admin script. "The user doesn't normally use PowerShell" needs a baseline; the
     false-positive analyser (Phase 8) builds one. Escalate on a combination of signals, not one
     weak signal alone.
