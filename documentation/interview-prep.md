# Interview preparation (SOC Analyst L1 and junior security roles)

Everything here comes from what was built and tested in this repository. Each answer links to
its evidence. Open the evidence while you practise, so you can answer follow-up questions from
memory, not from this page.

**Rule for every answer:** say what you did, what you saw, and what it means. If something was
not tested, say so before the interviewer finds out.

## Pitches

### 2 minutes

1. **Problem.** SOC teams drown in alerts, and many SIEM rules are either noisy or silent.
2. **What I built.** A small SOC lab:
   - Wazuh 4.14.11 on Ubuntu, and a Windows 11 endpoint with Sysmon and PowerShell logging, on
     an isolated VirtualBox network.
   - 30 custom Wazuh rules, 23 Sigma rules, and an independent Python engine that works from the
     raw Windows events.
3. **One result.** In the brute-force test, native Wazuh alone stayed at level 6. My rules
   raised level 10 on the fifth failure and level 12 when the attacker's password worked. The
   benign test, two typos then the right password, stayed quiet.
4. **What I learned.** Testing in the lab found faults that offline tests missed. Detection
   work is mostly validation and tuning.

### 5 minutes

The 2-minute pitch, plus:

- **Architecture** (use the [lab network diagram](../architecture/README.md#1-lab-network)):
  agent to manager, indexer reachable only through an SSH tunnel, engine on the host.
- **One scenario end to end** ([Scenario 1 report](../scenarios/brute-force/README.md)):
  - the attack and benign tests, and the 4625 fields you read
  - the Wazuh alerts, the Python incident and the analyst decision
- **One detection story:** built-in level-0 rules silently stopped 13 of my rules from ever
  matching (see [STAR stories](#star-stories)).
- **Honest limits:** Scenario 6 was not run in the lab, and there is one endpoint. 24 of the 30
  custom Wazuh rules are lab-validated, so 6 are still pending.

### 10 minutes

The 5-minute pitch, plus (follow the [demo video plan](demo-video-plan.md) if you can share a
screen):

- the live feed: the engine raised a P3 incident about 15 s after Wazuh's rule fired
- severity and confidence as separate scores
- the [lab detection comparison](../test-results/lab-detection-comparison.md): native vs custom
  Wazuh vs Sigma vs Python, with every difference explained
- the AI assistant's guardrails, and why its answers were not good enough to trust
- the disk failure that showed why evidence must be exported and hashed
- what you would build next (see [limitations](#limitations-expect-these-questions))

## Question bank

### SOC fundamentals

**1. Walk me through triaging a brute-force alert.**
Use [INC-20261214-6d1a7c4a](../investigation-reports/lab-scenario1/INC-20261214-6d1a7c4a.md) and
the L1 workflow (spec Part 9):
1. Validate that the 4625s are real and come from one source.
2. Identify the endpoint and the account.
3. Read the fields: `LogonType` 3 (network), `IpAddress`, `SubStatus` (`0xc000006a` = wrong
   password, `0xc0000064` = no such account) and the authentication package (NTLM).
4. Check the count and time window.
5. **The deciding event:** a 4624 success from the same source right after the failures. That
   makes it P2 and escalation-worthy.
6. Then check what the session did (4688, 4104) and recommend containment, with approval.

**2. Brute force or password spray: how do you tell them apart?**
Brute force is many failures for **one account**. Spray is a few failures each for **many
accounts** from one source, often `0xc0000064` when the names are guessed. Rule 100101 fires on
5 different accounts from one IP.
- The lab showed that Wazuh's `different_field` also counted earlier failures for other
  accounts. So check the raw 4625s before trusting the count.

**3. Which Windows Event IDs did you work with?**

| Log | Event IDs |
|---|---|
| Security | 4624 and 4625 (logon success and failure), 4634 (logoff), 4672 (special privileges), 4688 (process creation with command line), 4698 (scheduled task created), 4720 (user created), 4732 and 4733 (added to and removed from a local group), 4740 (lockout) |
| PowerShell | 4104 (script block) |
| Sysmon | 1 (process), 3 (network), 11 (file), 13 (registry), 22 (DNS) |

All of these appear in the lab logs. [lab-setup.md](../installation/lab-setup.md) records which
ones were confirmed arriving in Wazuh.

**4. Why Sysmon as well as Windows auditing?**
Sysmon adds process hashes and parent processes, plus network, file, registry and DNS events.
Two limits seen in this lab:
- It dropped network events of processes that exit within about a second.
- It logged no network event for a PowerShell HTTP download.

So never treat a missing event as proof that nothing happened.

**5. Why PowerShell script block logging (4104)?**
It records the script **after** PowerShell decodes it, so Base64 and other obfuscation don't
hide it. The command line (4688, Sysmon 1) only shows what was typed.

**6. True positive, benign true positive, false positive: give examples.**

| Verdict | Example from this lab |
|---|---|
| Benign true positive | Wazuh 92031 "Discovery activity" when an admin ran `whoami` and `ipconfig`. The rule was right, the activity was allowed |
| False positive | Built-in 61618, 61634 and 61638 at level 12 on normal Windows processes. Sysmon logged the parent as "-", so the level-0 child rules that would clear them could not match |
| True positive | 100102 on `scen1user`'s logon after the guessing burst |

**7. Severity and confidence are separate. Why?**
Severity is how bad it is if true. Confidence is how sure we are that it is true. The Scenario 5
incident scored severity 100 (an account added to Administrators) but confidence 35, so P2:
verify before escalating, don't escalate blindly
([severity notes](../detection-engine/README.md#phase-5-severity-and-confidence-soc_engineseverity)).

### Detection engineering

**8. How do you write and validate a custom Wazuh rule?**
1. Use an ID in the custom range (this project used 100100–100199) and a parent rule
   (`if_sid` or `if_group`).
2. For bursts, use `frequency`, `timeframe` and `same_field` or `different_field`.
3. `wazuh-logtest` cannot run Windows eventchannel rules, so validate live:
   - an attack test that must fire
   - a benign test that must stay quiet
4. Record the result in the [register](../test-results/wazuh-sigma-register.md).

**9. Tell me about a detection that did not work at first.**
Port-scan rule 100145 never fired.
1. It counted only events whose final rule was its parent, so I changed it to
   `if_matched_group`.
2. Then it fired after only 7 ports, because Wazuh stored about two events per connection.
3. I calibrated `frequency` live: it fired at the 16th port of a 20-port scan, and stayed quiet
   on a 10-port benign test
   ([Scenario 4](../scenarios/network-investigation/README.md)).

**10. How do you reduce false positives without losing detections?**
Add conditions, don't disable rules, and write down what the change gives up.
- **100150** fired on group removals (4733), so I added an event ID check.
- **100102** now needs the same account **and** the same source IP as the brute-force alert.
  It would no longer catch an attacker who guesses from one IP and logs in from another.
- The engine has an allowlist with expiry dates and a baseline
  ([false-positive notes](../detection-engine/README.md#phase-8-false-positive-analyser-soc_enginefalsepositives)).

**11. Why Sigma and a Python engine as well as Wazuh?**
- **Sigma** is vendor-neutral, so the detections are not locked to one SIEM.
- **The Python engine** works from raw EVTX, so it does not depend on Wazuh's decoding.
- **Running all three** on the same evidence exposed real differences, each one explained in
  the comparison.

**12. How do you map to MITRE ATT&CK?**
Only with evidence, recorded per mapping. In the Scenario 1 report:
- T1110.001 (password guessing) rests on the burst of failures.
- T1078.003 (valid local accounts) holds only if the attacker made the successful logon, and
  the report says so.

### The Python engine

**13. Describe the engine's pipeline.**
1. A parser normalises everything to one UTC schema.
2. Detection rules raise alerts.
3. A false-positive review groups the alerts into incidents.
4. Threat intelligence enrichment.
5. Severity and confidence, giving P1–P4.
6. ATT&CK mapping with evidence.
7. An incident report and a dry-run response plan.

The [pipeline diagram](../architecture/README.md#4-engine-pipeline-detection-enginesoc_engine)
shows the same steps.

**14. How did you test it?**
- **Tests:** over 1,100 pytest tests.
- **Data:** public attack datasets pinned to a commit and verified by SHA-256, plus small
  hand-made fixtures.
- **Lab evidence:** comparison tests that fail on any unexplained difference.
- **Docs:** a test that every documentation link resolves.

**15. How did you secure your own tooling?**
- **Live feed:** a read-only indexer account (writes gave HTTP 403), with TLS checked against
  the lab's own CA.
- **Dashboard:** listens on localhost only and shows log values as plain text. Logs are
  untrusted input.
- **Secrets:** no secrets in git. Generated passwords stay in a local folder outside the repo.

### AI assistant

**16. Why add AI, and how do you stop it causing harm?**
It only assists. The deterministic detections stay the source of truth. Guardrails:
- a local model by default, and pseudonymised prompts
- log text treated as untrusted (tested with a prompt-injection log)
- every claim must cite an event, and a checker flags unsupported claims
- no execution rights
- output stored separately, labelled "AI-generated, unverified"

**17. Did it work?**
Partly ([lab run](../ai-investigation/README.md#lab-run-item-6-2026-12-16)): `llama3.2:3b` on
four real incidents.
- Three answers passed the checks. One was flagged for citing 25 events when only 20 were kept.
- All four were shallow. It did not decode the Base64 in the PowerShell incident.
- For the brute force it suggested blocking an "external" address, which was the lab's own SIEM
  server. Trusting that would have caused harm, which is exactly why a human verifies.

### Incident response

**18. What containment would you recommend for the Scenario 1 incident?**
This is a recommendation. Each step needs analyst approval:
1. Reset the account's password, or disable the account.
2. Block the source IP on the host firewall.
3. Review what the session did.
4. Hand it to L2 with the evidence.

The playbooks run as a dry run first, write a hash-chained audit log and include a rollback plan
([response controls](../incident-response/README.md)).

## STAR stories

**Silent rules (detection engineering).**
- **Situation:** 13 custom rules passed offline tests but never fired in the lab.
- **Task:** find out why before trusting any lab result.
- **Action:** traced it to built-in level-0 rules that Wazuh evaluates first, which matched the
  same events and stopped the search. I fixed the rule structure and re-tested live.
- **Result:** the rules fired. A test now checks for the problem.

**Lost SIEM data (resilience).**
- **Situation:** the laptop slept on battery and `soc-server`'s disk went read-only. The VM no
  longer booted.
- **Action:** restored a snapshot and re-ran Scenario 1.
- **Result:** the Wazuh alerts from the first run were gone, but the exported and hashed evidence
  survived.
- **Lesson:** export evidence, and monitor the SIEM's own health.

**Blocked download (judgement).**
- **Situation:** the university network blocked Microsoft's Sysinternals site, which I needed
  for Sysmon.
- **Action:** I did not bypass the block. I got the file on another network and verified its
  Microsoft signature before using it.

**Crash after a tool install (evidence before blame).**
- **Situation:** the endpoint blue-screened soon after Sysmon was installed.
- **Action:** read the bugcheck code and the crash dump.
- **Result:** the stack held only Windows kernel addresses, so there was no evidence against
  Sysmon. I reported it as unproven rather than blaming the tool.

## Limitations (expect these questions)

- **Scenario 6 (multi-stage) was not run in the lab.** The correlation of a full attack chain is
  tested on synthetic data only.
- **The lab is small.** One Windows endpoint, no domain controller. The SIEM server was also the
  attack source during tests.
- **6 custom Wazuh rules are still pending lab validation:** 100115, 100125, 100126, 100131,
  100143 and 100144.
- **The live feed sees only alerted events.** Wazuh's `logall` archive is off.
- **Response is a dry run only.** No real containment was built.
- **The endpoint's clock lagged by up to a minute** (VirtualBox on Hyper-V). Events were
  matched by process and logon IDs, not by time alone.

## Don't claim

- Real enterprise or production experience, or any background you have not confirmed. The
  networking, pen-testing and firewall-vendor items in the old spec are unconfirmed.
- That Scenario 6, or any of the 6 pending rules, was lab-validated.
- That the AI found or decided anything.
- "Automated response". It is a dry run with human approval.

## CV and GitHub text

**CV bullets** (project facts only):

- Built a SOC lab on an isolated VirtualBox network (Wazuh 4.14.11, and Windows 11 with Sysmon
  and PowerShell logging). Ran five attack scenarios with attack and benign tests, and validated
  24 custom Wazuh detections live.
- Wrote an independent Python detection engine with over 1,100 pytest tests. It parses raw
  Windows events, correlates alerts into incidents, scores severity and confidence (P1–P4) and
  maps MITRE ATT&CK techniques with evidence.
- Found and fixed detection faults that offline tests missed:
  - a regex too large for Wazuh's PCRE2 engine
  - built-in rules shadowing 13 custom rules
  - a group-membership rule that fired on removals
- Compared native Wazuh, custom Wazuh, Sigma and Python results on the lab evidence. Native
  Wazuh alone rated the lab brute force, including the attacker's successful logon, at level 6.
- Added a local-only AI investigation assistant with guardrails (pseudonymised prompts, cited
  and checked answers, no execution rights), and documented its weaknesses on four real
  incidents.

**GitHub "About" text** (under 350 characters):

> Mini SOC lab: Wazuh 4.14 and Windows 11 (Sysmon, PowerShell logging) on an isolated VirtualBox
> network, plus an independent Python engine for detection, correlation, severity and
> confidence, MITRE ATT&CK mapping and reports. Five attack scenarios validated live, dry-run
> response playbooks, optional local AI assistant with guardrails.

Topics: `soc`, `siem`, `wazuh`, `sysmon`, `detection-engineering`, `mitre-attack`, `sigma`,
`threat-detection`, `incident-response`, `blue-team`, `python`.

The repository is private. Whether to make it public, and when, is your decision. Read the
[safety and ethics](../README.md#safety-and-ethics) section first.

## Practice

- **Answer each question out loud** in under 90 seconds, then open the linked evidence and check
  the details.
- **A mock interview** with me as the SOC team lead is the last step of Phase 23. It is not done
  yet.
