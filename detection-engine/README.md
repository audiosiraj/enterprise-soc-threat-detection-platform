# detection-engine (`soc_engine`)

The project's independent Python detection engine. Run the commands from this folder.

**[WINDOWS POWERSHELL — HOST LAPTOP]** (the `.venv` uses the already-installed Python 3.13)

```powershell
py -3.13 -m venv ..\.venv                                                    # once
..\.venv\Scripts\python.exe -m pip install --only-binary=:all: --no-binary=hexdump -r requirements-dev.txt
..\.venv\Scripts\python.exe -m soc_engine.datasets                          # pinned datasets
..\.venv\Scripts\python.exe -m pytest                                       # 1164 passed (2026-12-16)
```

`hexdump` (needed by python-evtx) is published only as source; it is pure Python and builds
without a compiler.

## Phase 1: log parser (`soc_engine.parser`)

- Reads Windows `.evtx` files and OTRF Security-Datasets JSON (`.json`, `.jsonl`, `.zip`).
- Turns every event into one `NormalisedEvent` with UTC timestamps, plus subject, target and
  group fields, logon IDs, IPs and process fields. The original fields stay in `event_data`.
- CLI: `..\.venv\Scripts\python.exe -m soc_engine.parser FILE --summary` (or `--limit N` for
  JSON lines).
- **Data quirk:** OTRF's `TimeCreated` is local time, even when it ends in `Z`. It was 16 h off in
  one file and 5 h in another. The reader measures each file's offset against Sysmon's `UtcTime`
  and refuses to guess when the offsets disagree.
- Datasets (git-ignored, pinned to a commit, SHA-256 checked): 5 EVTX-ATTACK-SAMPLES files
  (GPL-3.0) and 2 OTRF files (MIT). See `soc_engine/datasets.py`.

## Phase 2: detection rules (`soc_engine.rules`)

- 15 rules for scenarios 1–5: brute force (`PY-AUTH-*`), PowerShell (`PY-PS-*`), persistence
  (`PY-PERS-*`), network (`PY-NET-*`) and accounts (`PY-ACCT-*`). Scenario 6 is a chain test of
  all stages; Phase 4 correlates the stages into one incident.
- Each alert has a summary, reasons, evidence-backed ATT&CK techniques, a base severity, entities
  (user, logon ID, process GUID, ...) and the raw events as evidence.
- CLI: `..\.venv\Scripts\python.exe -m soc_engine.rules FILE [--json] [--rule PY-ACCT-001]`.
- Register: `..\.venv\Scripts\python.exe -m soc_engine.rules.register` rewrites
  [`test-results/detection-register.md`](../test-results/detection-register.md). It is generated
  from the rule code and a run on the 7 public files, and a test fails if it is out of date.
- On the public files: 6 alerts, all expected (2 suspicious tasks, 1 logon-script value, 2
  admin-group additions, 1 PowerShell LDAP connection); every other rule stays quiet. Lab
  validation is still pending.

## Phase 3: Wazuh and Sigma rules (`soc_engine.rulesets`)

- **Lab status:** Scenario 1 rules 100100–100102 are validated live in Wazuh
  ([scenarios/brute-force/README.md](../scenarios/brute-force/README.md)); the rest are pending.
- **Lab lessons built into the checks:** Wazuh tries level-0 child rules first, so each rule also
  names its level-0 built-in siblings as parents (tested); PCRE2 rejects large `{m,n}` repeats of
  a group (tested); `wazuh-logtest` cannot run Windows eventchannel rules, so tests use live events.
- 30 Wazuh rules (IDs 100100–100152) in
  [`wazuh/custom-rules/soc_custom_rules.xml`](../wazuh/custom-rules/soc_custom_rules.xml) and
  23 Sigma rules in [`sigma/rules/`](../sigma/rules/), one or more per Python rule. Beaconing
  (`PY-NET-001`) has none: neither format can measure jitter.
- Offline checks: `sigma check --fail-on-issues`, a small model of Wazuh's rule tree (built-in
  rules from Wazuh v4.14.11, downloaded by `python -m soc_engine.datasets`) and a Sigma
  evaluator. Shared true-positive and benign samples in `tests/rule_samples.py` run through the
  Python rules, the Wazuh model and the Sigma evaluator.
- Register: `..\.venv\Scripts\python.exe -m soc_engine.rulesets.register` rewrites
  [`test-results/wazuh-sigma-register.md`](../test-results/wazuh-sigma-register.md).
- Limits: Wazuh rules that need earlier events (frequency, `if_matched_sid`) are only checked
  for structure and thresholds; Wazuh rule 100152 joins on the creator's logon ID, not the new
  account's SID.

## Phase 4: correlation engine (`soc_engine.correlation`)

- Joins alerts into incidents. Strong keys (same logon session, same Sysmon process GUID) link
  alerts up to 24 h apart; weak keys (account + source address, account on host, external
  source address) only up to 2 h. SYSTEM/service sessions, built-in and machine accounts never
  link. Every link records its reason.
- Each incident has: stages (each rule's ATT&CK tactic, in detection order), matched sequences
  (for example "suspicious logon, then suspicious execution"), affected hosts, accounts and IPs,
  and an event-level timeline. The timeline adds **context events** that no rule flagged but that
  share a logon session or process (parent included) with the alerts, within 5 minutes.
- CLI (files from ONE environment, parsed together):
  `..\.venv\Scripts\python.exe -m soc_engine.correlation tests\fixtures\scenario6_multi_stage.jsonl [--json]`
- Sample data: `tests/fixtures/scenario6_multi_stage.jsonl`, a synthetic OTRF-format scenario 6
  attack built by `tests/scenario6_dataset.py` (invented names, documentation IPs, harmless
  encoded command). Result: 7 alerts -> 2 incidents (one 5-stage attack, one unrelated).
- Limits: a stage is the rule's most likely place in an attack, not proof (PowerShell's LDAP
  traffic in the UserHunter file is really discovery); weak links can join two unrelated
  activities of one account within 2 h.

## Phase 5: severity and confidence (`soc_engine.severity`)

- Two separate scores (0–100), each the sum of named factors; every factor is listed with its
  points and reason, including those that added nothing.

  | Severity: how bad if true? | Points | Confidence: how sure it is malicious? | Points |
  |---|---|---|---|
  | Base severity (low/medium/high/critical) | 10/30/55/80 | Rule specificity (low/medium/high) | 20/40/60 |
  | Furthest stage, if 2+ stages | 5–20 | Independent log sources beyond the first | +10 each, max 20 |
  | Successful logon after failures | +15 | Further rules that fired | +5 each, max 15 |
  | Privileged account involved | +15 | Attack-stage sequences matched | +10 each, max 20 |
  | Asset criticality (high/critical) | +10/+20 | Threat-intel match (Phase 7) | +20 |
  | Extra hosts/accounts | +5 each, max 20 | Allowlist match (Phase 8) / missing context | −30 / −5 each |

- Bands: severity critical ≥ 80, high ≥ 55, medium ≥ 30; confidence high ≥ 70, medium ≥ 40.
  Severity never drops below the rule's base severity. Priority P1–P4 comes from a matrix of the
  two bands (high severity + low confidence = P2: investigate promptly, don't escalate blindly).
- `config/environment.yml`: sample asset inventory and privileged accounts (read with
  `yaml.safe_load`). Accounts match by name, ignoring the domain, so any `Administrator` counts.
- CLI (the triage queue, most urgent first):
  `..\.venv\Scripts\python.exe -m soc_engine.severity tests\fixtures\scenario6_multi_stage.jsonl [--json]`
  Scenario 6: P1 (severity critical 90, confidence high 85); the lone Run key: P2.
- The weights are a documented starting point; Phase 21 re-checks them on lab telemetry.

## Phase 6: MITRE ATT&CK mapper (`soc_engine.mitre`)

- Offline ATT&CK Enterprise **v20.1**, pinned by commit and SHA-256 in `soc_engine/datasets.py`.
  `python -m soc_engine.mitre.build` extracts `mitre-attack/attack-subset.json` (every tactic,
  the techniques the rules map and their parents; MITRE's copyright statement included).
  v20 renamed Defense Evasion to **Stealth** (TA0005) and added **Defense Impairment** (TA0112).
- Each (rule, technique) pair has a reviewed rationale in `mapper.py`: the tactic the evidence
  shows and why. A mapping also cites the alert's reasons and its evidence events (`raw_ref`).
  T1098 can be Persistence (PY-ACCT-002) or Privilege Escalation (PY-ACCT-001) in one incident.
- `check_all()` (a test) rejects unknown, revoked or deprecated techniques, wrong tactics, and
  Wazuh or Sigma tags that claim more than their Python counterpart maps.
- ATT&CK Navigator (layer format 4.5): `mitre-attack/coverage-layer.json` scores each technique
  by its detection layers (Python, Wazuh, Sigma; the last two pending lab validation). In the
  Navigator: Open Existing Layer, then Upload from local. Incident layers hold no raw log text.
- CLI: `..\.venv\Scripts\python.exe -m soc_engine.mitre tests\fixtures\scenario6_multi_stage.jsonl [--json] [--layers DIR]`
  Scenario 6: 7 techniques in matrix order, from Initial Access (T1078.002) to C2 (T1071.001).

## Phase 7: threat intelligence (`soc_engine.threatintel`)

- Indicators come from each alert's evidence: source/destination IPs, DNS queries, host names,
  process hashes (MD5/SHA1/SHA256) and URLs in command lines or script blocks.
- Offline feeds in `threat-intelligence/feeds.yml`: the project's CSV IOC list and pinned
  plain-text snapshots (git-ignored `snapshots/`). Matches are exact, by parent domain or by
  CIDR network. IP, network, domain and URL entries must expire; expiry is judged on the day of
  the activity, and an expired match is shown but never counts.
- The committed list holds **planted TEST indicators only** (RFC 5737 addresses, RFC 2606
  names). A test proves they never match the real public datasets.
- Active matches feed Phase 5's confidence factor: scenario 6 goes from confidence 85 to 100
  (C2 IP and domain); severity is unchanged. A reputation alone is never a reason to block.
- Optional online lookups (AbuseIPDB for IPs; VirusTotal for IPs, domains, hashes): only with
  `--online` and a key in the environment or the git-ignored `.env`
  (`ABUSEIPDB_API_KEY=...`, `VIRUSTOTAL_API_KEY=...`). Only public IPs, public domains and
  hashes are sent, never URLs or log lines; at most 20 requests per run, rate-limited, cached
  for a day in `threat-intelligence/cache/` (git-ignored). VirusTotal adds every queried
  indicator to its dataset, and its public API is for non-commercial use only.
- CLI: `..\.venv\Scripts\python.exe -m soc_engine.threatintel tests\fixtures\scenario6_multi_stage.jsonl [--json] [--online]`

## Phase 8: false-positive analyser (`soc_engine.falsepositives`)

- **Allowlist** (`config/allowlist.yml`): each entry names its rules, the entity values that must
  all match (wildcards; an address or a /24-or-narrower network for `*_ip`), an action, a
  justification, an owner and an expiry (at most 365 days). Dates are judged on the day of the
  activity; expired entries are shown, never applied. Only an allowlist entry can **suppress**.
- **Baseline**: behaviour seen in a known-good period (logons by source, process and command
  lines, tasks, services, autostarts, connections, DNS, group changes). An alert whose evidence
  was all seen before is **down-scored** (Phase 5's −30 confidence factor), never hidden. A failed
  logon counts as seen when the account logs on successfully from that source (old password on
  a device). A baseline is ignored for activity inside or before its period (poisoning).
- **Threshold review**: rules that fire on the known-good data are tuning candidates.
  `config/tuning-records.yml` holds the tuning already done (problem, change, test, risk).
- **Per-incident decision**: suppressed only if every alert is suppressed; down-scored only if
  every alert is explained. An approved tool linked to unexplained activity keeps full confidence.
- Sample data: `tests/fp_dataset.py` builds a known-good week and a review day (stale password,
  inventory agent, approved admin change, approved scanner, plus the agent calling a new address).
- CLI:
  `..\.venv\Scripts\python.exe -m soc_engine.falsepositives baseline tests\fixtures\fp_baseline_week.jsonl`
  then `... analyse tests\fixtures\fp_review_day.jsonl --baseline baselines\baseline.json [--json]`
  (1 suppressed, 4 down-scored, 1 kept), and `... tuning`. `baselines/` is git-ignored: a baseline
  built from real logs holds account names, addresses and command lines.
- Limits: matching is exact, so command lines that change on every run never match the baseline;
  down-scoring lowers confidence, not severity, so a high-severity incident stays P2.

## Phase 9: incident reports (`soc_engine.reports`)

- One Markdown report per incident with every field of spec Module 6: ID, title, detection
  time, affected endpoint and user, severity, confidence, the events (timeline), investigation
  findings (alerts, links, sequences, threat intelligence, false-positive review, score factors,
  data gaps), the ATT&CK mapping, recommended response and the analyst conclusion.
  `missing_fields()` checks all twelve; a report with an empty field is never written.
- Layout: a Jinja2 template (`soc_engine/reports/templates/incident-report.md.j2`). Every value
  passes through `safe()`: log text is shortened, invisible and right-to-left characters are
  shown as (U+XXXX), URLs are defanged (hxxp), and all ASCII punctuation is backslash-escaped,
  so a log line can never add a link, HTML or a table column. The raw `.md` is heavily escaped;
  read it rendered.
- Response steps per rule (verify, then contain); containment always needs analyst approval.
- The analyst conclusion stays "Pending analyst review" until a person records a verdict
  (true positive, benign true positive, false positive), a decision, their name and notes. The
  engine's suggestion is labelled as a suggestion.
- CLI: `..\.venv\Scripts\python.exe -m soc_engine.reports FILE... [--stdout | --json] [--baseline PATH]`
  writes to `investigation-reports/generated/` (git-ignored: reports hold log data). Record a
  conclusion with `--incident ID --verdict ... --decision ... --analyst ... --notes ...`.
  Suppressed incidents are skipped unless `--include-suppressed`.
- Examples: `investigation-reports/examples/` holds the two scenario 6 reports (fixed generation
  time so a test can check they are current).

## Phase 10: AI investigation assistant (`soc_engine.assistant`)

- Input: the Phase 9 report data, never raw logs. Output: a separate, git-ignored file in
  `ai-investigation/output/`, labelled "AI-generated, unverified", next to the engine's
  unchanged result.
- `redaction.py`: stable pseudonyms (HOST-1, USER-1, IP-1 ...) for hosts, accounts, domains,
  internal addresses, SIDs and e-mail addresses. The mapping stays local and restores names in
  the answer.
- `prompt.py`: fixed instructions, then the data as JSON between random-nonce markers, marked
  untrusted. `schema.py`: the answer's JSON Schema (evidence with event citations, hypotheses,
  next steps, containment ideas ...).
- `answer.py`: claims citing events that do not exist or were not shown move to "unsupported".
  Engine fields (priority, verdict), commands and verdict statements are flagged.
- `backends.py`: the test doubles. `mock` follows the rules; `mock-fooled` obeys injected
  instructions, to show the checks.
- `ollama.py`: a local model through Ollama on 127.0.0.1 (no proxy, no redirects). It refuses a
  prompt that may not fit the context window. If Ollama is not running, the labelled test
  double answers instead (`--no-fallback` stops instead).
- `external.py`: an external API (Anthropic). Off unless `config/assistant.yml` sets
  `enabled: true`. It accepts only input files whose SHA-256 matches the public dataset manifest,
  and no `--baseline`. Settings: `settings.py` reads `config/assistant.yml`, which holds no keys.
- CLI: `..\.venv\Scripts\python.exe -m soc_engine.assistant FILE... [--backend mock|mock-fooled|ollama|external] [--config FILE] [--no-fallback] [--show-prompt]`.
  Guardrails table: [ai-investigation/README.md](../ai-investigation/README.md).

## Phase 11: response playbooks, dry run only (`soc_engine.response`)

- Input: the Phase 9 report data. Playbooks: `incident-response/playbooks/*.yml`, checked when
  loaded. Nothing on any system is changed.
- `actions.py`: ten actions, each with what it would change, its rollback and whether it can be
  undone; selectors pick targets from the report (external addresses only, no service accounts).
- `playbooks.py`: loads and checks the playbooks. `planner.py`: chooses playbooks by the
  incident's rules (PB-004 for multi-stage incidents), plans nothing for suppressed incidents and
  plans each action on each target once, with a digest that an approval must name.
- `dryrun.py`: simulates the plan. A destructive action stays blocked without a valid approval
  (another person, a reason, the exact digest). `audit.py`: append-only, hash-chained audit log
  and its verifier.
- CLI: `..\.venv\Scripts\python.exe -m soc_engine.response dry-run FILE... --requested-by NAME [--approvals FILE]`,
  plus `playbooks` and `verify`. Controls and limitations:
  [incident-response/README.md](../incident-response/README.md).

## Phase 12: read-only SOC dashboard (`soc_engine.dashboard`)

- Start: `..\.venv\Scripts\python.exe -m soc_engine.dashboard [FILE...]` in `detection-engine`, then
  open http://localhost:8501 on the same computer. FILE adds your own logs (one environment) next
  to the synthetic samples and the downloaded public datasets.
- `data.py`: the engine's results as table rows:
  - events by log source, alerts by severity, incidents by priority;
  - failed logons (4625) by account, source and SubStatus;
  - process, persistence and network alerts;
  - incidents with timelines, score factors, false-positive decisions and threat intelligence;
  - ATT&CK techniques with their evidence.
- `app.py`: shows those rows in six tabs.
  - **Read-only:** no buttons, forms or uploads, and nothing imported from `soc_engine.response`.
  - **Text only:** log values appear only in tables and plain text. Headings and captions take
    fixed text, and a test checks every call.
- **Localhost only.** A live check found it listening on 127.0.0.1:8501 only and refused on the
  network address. It opens no browser, shows no e-mail prompt, sends no usage statistics and
  has no Deploy button. The settings are in `.streamlit/config.toml`, and the launcher also
  passes them on the command line.
- **Charts.** Each chart has one series in the theme's first chart colour and a table view. The
  light and dark palettes in `config.toml` passed a colour-blind-safety check against
  Streamlit's light and dark backgrounds.
- **Demo mode, for the public hosted demo (prepared 2026-12-15, deployment files 2026-12-16).**
  - `streamlit_demo.py` turns demo mode on and runs the read-only app.
  - Shows only the pinned public datasets, downloaded on first start and kept only if their
    SHA-256 matches. No synthetic samples, no files from the command line, no lab logs, and a
    "Demo data" banner on every page.
  - The download runs in the entry file; the dashboard package still cannot open connections.
  - **Hosted entry at the repository root** (Streamlit Community Cloud runs apps from there):
    - `streamlit_app.py` runs `streamlit_demo.py`.
    - `requirements.txt` holds the same pins as this folder's (a test checks this).
    - `.streamlit/config.toml` has no `server.address`, so the host decides where the app
      listens. Otherwise it has the same safe settings and palettes as this folder's config.
    - This folder's localhost-only config is never read on the host, and stays unchanged.
  - Try the hosted version locally, from the repository root:
    `.venv\Scripts\python.exe -m streamlit run streamlit_app.py --server.address localhost`.
    Checked 2026-12-16: healthy, listening on 127.0.0.1 only.
  - **Streamlit Community Cloud facts** (docs.streamlit.io, checked 2026-12-16):
    - Main file `streamlit_app.py`, Python 3.12 (the default, under "Advanced settings").
    - **The platform always overrides some settings:** `browser.gatherUsageStats = true`,
      `client.showErrorDetails = false`, `runner.fastReruns = true`, `server.runOnSave = true`
      and `server.enableXsrfProtection = false`. So the hosted demo sends usage statistics to
      Streamlit, unlike the local dashboard. It has no forms or uploads for XSRF to matter.
    - **A private repository needs GitHub's `repo` scope,** which covers all private
      repositories. The docs admit it is more than Streamlit needs; the code itself is read
      through a read-only deploy key.
    - Streamlit copies the whole repository to run the app, hosted in the United States.
      Deleting the app deletes that copy.
    - An app from a private repository starts private. Make it public in its settings
      ("Sharing", "This app is public and searchable"). The code stays private.
    - Apps sleep after 12 hours without traffic. A visitor wakes one with "Yes, get this app
      back up!".

## Item 5: live feed (`soc_engine.live`)

Reads Wazuh alerts every few seconds, runs every engine phase on the Windows events inside them
and writes a state file that the dashboard reloads every 5 s.

- Run it (three terminals on the host laptop, from `detection-engine`; lab VMs running):
  1. Tunnel to the indexer, which listens on `soc-server`'s localhost only:
     `ssh -i C:\SOC-Lab\secrets\lab_ed25519 -N -L 127.0.0.1:19200:127.0.0.1:9200 socadmin@10.10.10.10`
  2. The feed: `..\.venv\Scripts\python.exe -m soc_engine.live --indexer https://127.0.0.1:19200
     --credentials C:\SOC-Lab\secrets\soc-feed-indexer.txt --ca C:\SOC-Lab\secrets\wazuh-root-ca.pem`
     (add `--since 2026-12-16T02:00:00Z` to start from a given time; default: 24 h back).
  3. The dashboard: `..\.venv\Scripts\python.exe -m soc_engine.dashboard --live`, then choose
     "Live lab feed". It shows a seventh tab with Wazuh's own latest alerts for comparison.
  - Offline replay of an alert export: `python -m soc_engine.live --file wazuh-alerts.jsonl`.
- `wazuh.py` turns a Wazuh alert back into the parser's raw event: Wazuh lower-cases the first
  letter of every field name and escapes values a second time (backslashes, quotes).
- `sources.py`: `IndexerSource` polls `wazuh-alerts-*` oldest first, re-reads a 2-minute overlap
  for late-indexed alerts and drops repeats by alert ID; `FileSource` reads a file like `tail -f`.
- `feed.py`: keeps 24 h of events (counted back from the newest), re-runs the engine only when
  something changed, keeps the last good results when a poll fails, and swaps the state file in
  atomically (`live-state/state.json`, git-ignored: it holds lab log data).
- **Security.** Read-only indexer account `soc-feed` (role `soc_feed_read`: read on
  `wazuh-alerts-*` only; writing, listing indices and other indices all gave HTTP 403 when
  tested). TLS is checked against the lab's own root CA and the host name. The only relaxation is
  Python 3.13's strict X.509 flag, because Wazuh's generated CA has no keyUsage extension. The
  password stays in `C:\SOC-Lab\secrets`; the dashboard still opens no connections.
- **Checked on lab data (2026-12-16).** Replaying the Scenario 4 and 5 Wazuh exports gives exactly
  the same Python alerts (rule IDs and evidence counts) as the EVTX exports of the same runs.
  Live: 7 failed logons for a non-existent account became a P3 incident (PY-AUTH-001) about 15 s
  after Wazuh's own rule 100100 fired.
- **Limitations.**
  - The feed sees only events that Wazuh raised an alert for (level 3 and above).
  - An incident's ID is a hash of its alerts, so it changes when a new alert joins.
  - Read over several hours, all lab tests run by `labadmin` on one host join into one incident
    (the account-on-host key links alerts up to 2 h apart).

## Item 7: lab detection comparison (`soc_engine.rulesets.lab`)

Re-runs every software-track detection on our own lab evidence and compares the approaches:
native and custom Wazuh (live, from the exported alerts), the offline Wazuh model and Sigma (on
the endpoint's EVTX exports), and the Python engine (rules plus the whole pipeline), both on the
EVTX exports and on the events Wazuh forwarded. Result:
[test-results/lab-detection-comparison.md](../test-results/lab-detection-comparison.md).

- Run (host laptop, VMs not needed): `..\.venv\Scripts\python.exe -m soc_engine.rulesets.lab`.
- The evidence stays outside the repo (`C:\SOC-Lab\evidence`, or `SOC_LAB_EVIDENCE`). Every file
  is checked against its pinned SHA-256 first; a changed file stops the run.
- Each detection is compared as fired / not fired. Every difference needs an explanation in
  `KNOWN_DIFFERENCES`, and every native Wazuh alert at level 10 or above needs a verdict in
  `NATIVE_NOTES`; `tests/test_lab_comparison.py` fails otherwise, and checks that the committed
  file matches a fresh run (those tests skip on a computer without the evidence).
- **Results (2026-12-16):** all 14 committed lab incident reports come out again with the same
  IDs. On the same evidence, each detection fired alike in Python, in its custom Wazuh rules and
  in its Sigma rules, apart from beaconing (PY-NET-001: only Python can express it) and 4
  explained differences: a temporary diagnostic rule (S1) and one S2 connection that is in the
  Wazuh export but not in the EVTX export.
- **Native Wazuh alone:** at most level 6 for the brute force and level 9 for persistence. Its
  level-12 alerts were 2 true positives (92057, 60154 for a removal), 1 benign (92058) and 3
  noisy rules (61618, 61634, 61638) firing on normal svchost, backgroundTaskHost and dllhost
  starts: Sysmon logged their ParentImage as "-", so the built-in "normal parent" rules cannot
  clear them.
