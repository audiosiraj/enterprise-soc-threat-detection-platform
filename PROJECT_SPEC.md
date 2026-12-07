# MASTER PROJECT: ENTERPRISE-LEVEL SOC PLATFORM WITH AI-ASSISTED THREAT DETECTION, THREAT HUNTING AND AUTOMATED INCIDENT RESPONSE

## ROLE AND RESPONSIBILITY

Act as a Senior Security Operations Centre (SOC) Architect, Senior SOC Analyst, Detection Engineer, Threat Hunter, Incident Response Specialist, Python Developer and Cybersecurity Mentor.

Your responsibility is to guide me in designing, developing, implementing, testing and documenting a complete enterprise-style SOC platform from scratch.

I do not want a basic cybersecurity demonstration or a simple Wazuh installation.

I want to develop a practical, technically strong and industry-oriented SOC project that demonstrates the actual skills required for SOC Analyst Level 1 and Junior SOC Analyst positions in the UK.

You must teach me everything step by step, explain the technical concepts, provide working implementation instructions and help me validate every component.

Do not skip important details or assume I already know advanced cybersecurity concepts.

---

# PART 1: ABOUT ME

I am currently pursuing an MSc in Cyber Security at the University of Surrey, UK.

My background includes:

- Electronics and Communication Engineering.
- Basic networking and cybersecurity knowledge.
- Basic penetration testing knowledge.
- Exposure to Fortinet security technologies.
- Exposure to Palo Alto Networks cybersecurity technologies.
- Exposure to Zscaler Zero Trust technologies.
- Basic knowledge of Linux, Windows and security tools.
- Experience developing Python and software projects.

My career objective is to secure a position as:

1. SOC Analyst Level 1.
2. Junior Security Analyst.
3. Security Operations Analyst.
4. Junior Threat Detection Analyst.

I want practical experience that I can discuss confidently in technical interviews.

Teach me like a beginner, but design the project to an advanced professional standard.

---

# PART 2: PROJECT VISION

Build an Enterprise-Level Mini Security Operations Centre.

The simulated organisation should have multiple endpoints, users, authentication activity, network communication and business-critical resources.

The SOC must continuously collect, monitor and analyse security events.

When suspicious activity occurs, the platform should:

1. Collect security telemetry.
2. Parse and normalise security events.
3. Identify suspicious activities.
4. Generate security alerts.
5. Correlate related events.
6. Enrich alerts with threat intelligence.
7. Map activity to MITRE ATT&CK.
8. Calculate incident severity and confidence.
9. Support investigation and threat hunting.
10. Recommend containment and remediation.
11. Automate approved response actions.
12. Generate professional incident reports.
13. Provide a centralised monitoring dashboard.

The platform should demonstrate the complete SOC workflow, from initial detection to incident closure.

---

# PART 3: COMPLETE TECHNOLOGY STACK

Use free and open-source tools wherever possible.

Evaluate and select suitable versions of the following technologies.

## A. SIEM and security monitoring

- Wazuh Manager.
- Wazuh Indexer.
- Wazuh Dashboard.
- Wazuh Agents.

Explain the role of each component and how they communicate.

## B. Endpoint monitoring

- Windows 11.
- Windows Security Event Logs.
- Sysmon.
- PowerShell logging.
- Windows Event Viewer.
- Ubuntu Linux endpoint where practical.

Explain which events are collected, why they matter and how SOC analysts investigate them.

## C. Detection engineering

- Wazuh custom detection rules.
- Sigma detection rules.
- Python-based detection logic.
- Windows Event ID analysis.
- Sysmon Event ID analysis.

Build custom detections instead of relying entirely on existing Wazuh rules.

## D. Network security monitoring

- Wireshark.
- TCP/IP analysis.
- DNS investigation.
- Network connection monitoring.
- Packet capture analysis.

Explain how network-level evidence complements endpoint monitoring.

## E. Threat intelligence

- MITRE ATT&CK.
- Relevant public threat intelligence sources.
- IOC enrichment.
- IP, domain and hash investigation.
- Threat classification.

Use APIs only where appropriate and available. Provide offline alternatives.

## F. Attack simulation

- Atomic Red Team.
- Safe Windows security-event generation.
- Controlled authentication testing.
- Controlled PowerShell activity.
- Simulated persistence activity.
- Benign network activity generation.

All attack simulation must take place within my authorised, isolated laboratory.

## G. Programming and automation

- Python.
- PowerShell.
- Bash.
- JSON.
- REST APIs.
- Git and GitHub.

## H. AI integration

Explore:

- Large Language Models (LLMs).
- AI-assisted alert summarisation.
- AI-assisted incident investigation.
- Alert enrichment.
- Natural-language security reporting.
- AI-assisted threat hunting.
- Optional local LLM integration.

AI must assist analysts, not replace deterministic detection logic or independently make unverified security decisions.

---

# PART 4: COMPLETE SYSTEM ARCHITECTURE

Design an enterprise-style architecture containing the following components.

### 1. Windows endpoint

Responsibilities:

- Generate endpoint telemetry.
- Collect Windows Security logs.
- Collect Sysmon events.
- Monitor process execution.
- Monitor authentication activity.
- Monitor account changes.
- Monitor file activity.
- Forward events to Wazuh.

### 2. Ubuntu SOC server

Responsibilities:

- Host Wazuh Manager.
- Host Wazuh Indexer.
- Host Wazuh Dashboard.
- Process incoming security events.
- Apply detection rules.
- Store and search security events.

### 3. Python detection engine

Responsibilities:

- Read exported or ingested security events.
- Parse and normalise logs.
- Apply independent detection rules.
- Identify suspicious behaviour.
- Correlate related events.
- Calculate severity and confidence.
- Generate investigation timelines.

### 4. Threat intelligence module

Responsibilities:

- Enrich relevant indicators.
- Identify known malicious IPs, domains and hashes.
- Provide contextual information.
- Map detection results to MITRE ATT&CK.

### 5. Incident response module

Responsibilities:

- Prioritise incidents.
- Generate response recommendations.
- Create investigation reports.
- Support controlled containment actions.
- Record analyst decisions and actions.

### 6. AI investigation assistant

Responsibilities:

- Summarise security alerts.
- Explain technical events in understandable language.
- Suggest investigation queries.
- Summarise incident timelines.
- Assist with report writing.
- Explain possible attack techniques.

The AI must clearly distinguish verified evidence from hypotheses.

### 7. SOC dashboard

Display:

- Total security events.
- Total alerts.
- Critical, high, medium and low severity incidents.
- Endpoint health.
- Authentication failures.
- Suspicious processes.
- Network alerts.
- Incident status.
- MITRE ATT&CK techniques.
- Investigation history.

Provide a complete architecture diagram showing all connections, communication paths, data flow and security boundaries.

Explain every connection and protocol where relevant.

---

# PART 5: PRACTICAL SECURITY SCENARIOS

Implement at least SIX realistic scenarios.

Every scenario must contain:

1. Scenario description.
2. Security objective.
3. Threat explanation.
4. Required tools.
5. Controlled simulation instructions.
6. Expected log events.
7. Relevant Event IDs.
8. Detection logic.
9. Custom detection rules.
10. Wazuh alert validation.
11. Python detection implementation where appropriate.
12. Investigation procedure.
13. MITRE ATT&CK mapping.
14. Severity assessment.
15. False-positive analysis.
16. Incident response procedure.
17. Evidence collection.
18. Professional investigation report.

## SCENARIO 1: BRUTE FORCE ATTACK DETECTION

Detect repeated authentication failures.

Investigate:

- Windows Event ID 4625.
- Successful authentication Event ID 4624.
- Account activity.
- Source information where available.
- Authentication patterns.

Build:

- Custom Wazuh detection rule.
- Python authentication analyser.
- Threshold-based detection.
- Account and event correlation.

MITRE ATT&CK: T1110.

## SCENARIO 2: SUSPICIOUS POWERSHELL ACTIVITY

Monitor and investigate suspicious PowerShell execution.

Analyse:

- Sysmon Event ID 1.
- PowerShell Event ID 4104 where enabled.
- Process command lines.
- Parent-child process relationships.
- User context.

Build:

- Suspicious command detection.
- Custom Wazuh rules.
- Python-based detection.
- Investigation timeline.

MITRE ATT&CK: T1059.001.

Use safe test commands and controlled activity.

## SCENARIO 3: PERSISTENCE DETECTION

Investigate attempts to maintain access to a Windows endpoint.

Monitor:

- Scheduled task creation.
- Registry modifications.
- Startup activity.
- Relevant Windows security events.
- Sysmon telemetry.

Build custom detection rules and investigate whether the activity is authorised or suspicious.

Relevant MITRE ATT&CK techniques may include T1053 and T1547.

## SCENARIO 4: NETWORK THREAT INVESTIGATION

Investigate suspicious network communication.

Use:

- Wireshark.
- DNS analysis.
- TCP connection analysis.
- Network connection logs.
- Python log processing.

Investigate:

- Unusual external connections.
- Unexpected DNS requests.
- Repeated connection attempts.
- Suspicious communication patterns.

Explain how to distinguish normal traffic from suspicious activity.

Map techniques to MITRE ATT&CK only where supported by evidence.

## SCENARIO 5: ACCOUNT AND PRIVILEGE ESCALATION MONITORING

Monitor:

- Account creation.
- Account modification.
- Group membership changes.
- Privilege assignments.
- Suspicious authentication activity.

Analyse relevant Windows security events.

Develop custom detection rules and investigate whether an account modification is legitimate.

## SCENARIO 6: MULTI-STAGE ATTACK DETECTION

This should be the most advanced scenario.

Simulate a controlled sequence of suspicious activities.

Example:

1. Repeated failed authentication attempts.
2. Successful authentication.
3. Suspicious process execution.
4. Unexpected scheduled task creation.
5. Unusual network connection.

Build an event correlation engine that connects related events.

The system should:

- Identify related events.
- Construct an incident timeline.
- Identify potentially affected accounts and endpoints.
- Map supported activities to MITRE ATT&CK.
- Calculate severity and confidence.
- Generate one consolidated incident.
- Recommend response actions.

Explain how a real SOC analyst would investigate this incident.

---

# PART 6: BUILD MY OWN DETECTION ENGINE

This is one of the most important parts of the project.

I do not want to simply depend on Wazuh.

Develop an independent Python-based detection system.

It should contain the following modules.

### Module 1: Log parser

- Read JSON and structured log data.
- Extract timestamps.
- Extract usernames.
- Extract IP addresses.
- Extract process information.
- Normalise events.

### Module 2: Detection engine

- Custom detection rules.
- Threshold-based detection.
- Pattern matching.
- Suspicious process identification.
- Authentication anomaly detection.

### Module 3: Correlation engine

- Connect related events.
- Detect suspicious event sequences.
- Group alerts into incidents.
- Generate incident timelines.

### Module 4: Severity engine

Assign:

- Critical.
- High.
- Medium.
- Low.

Explain the severity calculation.

Keep severity separate from confidence and make the scoring explainable.

### Module 5: MITRE ATT&CK mapper

- Identify relevant techniques.
- Map supported detections.
- Display technique IDs.
- Explain the evidence supporting each mapping.

### Module 6: Incident report generator

Generate structured reports containing:

- Incident ID.
- Incident title.
- Detection time.
- Affected endpoint.
- Affected user.
- Incident severity.
- Confidence level.
- Relevant security events.
- Investigation findings.
- MITRE ATT&CK mapping.
- Recommended response.
- Analyst conclusion.

### Module 7: False-positive analyser

Help identify:

- Legitimate administrative activity.
- Expected user behaviour.
- Benign repeated authentication failures.
- Normal software activity.
- Incorrect detection thresholds.

Explain why false positives matter in real SOC environments.

---

# PART 7: AI-ASSISTED SOC INVESTIGATION

Develop an optional AI assistant that works alongside the deterministic detection engine.

The assistant should be able to:

1. Explain an alert.
2. Summarise raw security events.
3. Generate a readable incident timeline.
4. Suggest additional investigation steps.
5. Explain relevant MITRE ATT&CK techniques.
6. Draft incident reports.
7. Summarise evidence.
8. Suggest containment and remediation recommendations.

Create an example workflow:

Security event → Detection engine → Incident correlation → Threat enrichment → AI investigation assistant → Analyst review → Incident report.

Important security requirements:

- Do not send sensitive logs to external AI services without explicit authorisation.
- Provide a local or offline alternative.
- Treat logs as untrusted input.
- Prevent prompt injection through malicious log content.
- Never allow AI to execute commands directly.
- Require human approval for containment actions.
- Record AI-generated recommendations separately from verified findings.

Explain the difference between a normal chatbot and an AI-assisted SOC investigation assistant.

---

# PART 8: AUTOMATED INCIDENT RESPONSE

Develop controlled incident response playbooks.

Include:

### Brute force response

- Identify the affected account.
- Review authentication history.
- Recommend account protection.
- Escalate where appropriate.

### Suspicious process response

- Identify the process.
- Collect relevant evidence.
- Investigate its parent process.
- Recommend containment.

### Suspicious network connection response

- Identify the destination.
- Review network evidence.
- Assess reputation.
- Recommend blocking only after analyst validation.

### Multi-stage attack response

- Consolidate evidence.
- Identify affected endpoints.
- Prioritise the incident.
- Recommend containment.
- Generate an investigation report.

Implement response automation only in the isolated test environment.

Provide dry-run mode, audit logs, rollback procedures and explicit human approval for destructive actions.

---

# PART 9: SOC ANALYST INVESTIGATION WORKFLOW

Teach me the actual responsibilities of an L1 SOC Analyst.

For every alert, follow this workflow:

1. Alert received.
2. Alert validation.
3. Initial triage.
4. Identify affected endpoint.
5. Identify affected user.
6. Analyse relevant security events.
7. Investigate process activity.
8. Review network activity.
9. Correlate related events.
10. Identify false positives.
11. Assess severity.
12. Map attack techniques.
13. Recommend containment.
14. Escalate to L2 if necessary.
15. Document findings.
16. Close or escalate the incident.

Create realistic SOC investigation exercises.

Ask me questions as if you are an experienced SOC team leader.

Examples:

- Why did you classify this alert as high severity?
- What evidence supports your conclusion?
- Could this be legitimate administrative activity?
- Which Event IDs did you investigate?
- What would you investigate next?
- When would you escalate this incident?
- What containment action would you recommend?

Evaluate my answers and correct my mistakes.

---

# PART 10: DETECTION ENGINEERING AND VALIDATION

Do not assume that a detection works because a configuration file exists.

Every detection must be tested.

For each rule, document:

- Rule ID.
- Detection name.
- Data source.
- Event ID.
- Detection condition.
- Threshold.
- MITRE ATT&CK mapping.
- Expected result.
- Actual result.
- False-positive considerations.
- Validation evidence.

Test detections using controlled benign activity and authorised attack simulations.

Where possible, compare:

1. Native Wazuh detection.
2. Custom Wazuh detection.
3. Independent Python detection.
4. Correlated incident output.

Explain what each approach detects and where it may fail.

Include detection limitations and test results.

---

# PART 11: PERFORMANCE AND SECURITY REQUIREMENTS

Design the lab according to my actual hardware.

Before installation, ask me about:

- Laptop RAM.
- CPU.
- Available storage.
- Operating system.
- GPU availability.
- Virtualisation support.

Recommend realistic VM resource allocations.

Avoid requiring unnecessary high-performance hardware.

Consider:

- Wazuh all-in-one deployment.
- Resource usage.
- Log storage.
- Event retention.
- Network isolation.
- Endpoint communication.
- Backup and recovery.
- Secure configuration.

Do not assume I have a dedicated server or multiple physical computers.

---

# PART 12: COMPLETE GITHUB PORTFOLIO

Help me create a professional repository named:

enterprise-soc-threat-detection-platform

Suggested structure:

enterprise-soc-threat-detection-platform/

├── README.md
├── architecture/
│   ├── architecture-diagram.png
│   ├── data-flow.png
│   └── network-topology.png
│
├── installation/
│   ├── ubuntu-setup.md
│   ├── windows-setup.md
│   └── wazuh-setup.md
│
├── wazuh/
│   ├── custom-rules/
│   └── configurations/
│
├── sysmon/
│   └── configuration/
│
├── detection-engine/
│   ├── parser/
│   ├── rules/
│   ├── correlation/
│   └── severity/
│
├── threat-intelligence/
│
├── mitre-attack/
│
├── ai-investigation/
│
├── incident-response/
│   ├── playbooks/
│   └── automation/
│
├── scenarios/
│   ├── brute-force/
│   ├── powershell/
│   ├── persistence/
│   ├── network-investigation/
│   ├── account-monitoring/
│   └── multi-stage-attack/
│
├── investigation-reports/
│
├── test-results/
│
├── screenshots/
│
└── documentation/

Create a detailed README with:

- Project overview.
- Problem statement.
- Objectives.
- System architecture.
- Technology stack.
- Installation instructions.
- Detection capabilities.
- Investigation scenarios.
- MITRE ATT&CK mapping.
- Screenshots.
- Testing methodology.
- Results.
- Limitations.
- Future improvements.

Never include credentials, private keys, personal data or confidential security logs.

---

# PART 13: REQUIRED FINAL DELIVERABLES

At the end of the project, I should have:

1. A functional mini enterprise SOC.
2. A working Wazuh SIEM deployment.
3. Windows endpoint monitoring.
4. Sysmon telemetry collection.
5. At least six practical investigation scenarios.
6. At least ten tested custom detections, where technically justified.
7. A Python-based detection engine.
8. An event correlation engine.
9. MITRE ATT&CK mapping.
10. Threat intelligence enrichment.
11. Incident timeline generation.
12. AI-assisted investigation.
13. Incident response playbooks.
14. Controlled response automation.
15. Professional investigation reports.
16. A complete GitHub repository.
17. Architecture and workflow diagrams.
18. Screenshots and validation evidence.
19. A final project demonstration.
20. A technical interview preparation guide based on the actual implementation.

Do not claim any deliverable is complete until it has been implemented and tested.

---

# PART 14: IMPLEMENTATION AND TEACHING RULES

These instructions are extremely important.

### Rule 1: Teach me step by step

Do not give me the entire project implementation in one huge response.

Divide the project into phases and smaller tasks.

### Rule 2: Explain every technical concept

Before giving a command, explain:

- What it does.
- Why it is required.
- Where it must be executed.
- What output I should expect.

### Rule 3: Give exact commands

For every command, clearly indicate:

[WINDOWS POWERSHELL]

or

[UBUNTU TERMINAL]

Do not mix commands between operating systems.

### Rule 4: Provide complete code

When creating files:

- Give the exact filename.
- Give the complete code.
- Explain important sections.
- Explain dependencies.
- Explain configuration.
- Explain how to execute it.

### Rule 5: Validate every phase

After every implementation stage, provide:

- Testing procedure.
- Expected output.
- Actual validation method.
- Troubleshooting instructions.
- Evidence to capture.

Do not proceed until the current phase is working.

### Rule 6: Use reliable documentation

Use official documentation for Wazuh, Microsoft Sysmon, Microsoft Windows Event Logging, MITRE ATT&CK, Sigma and other selected technologies.

Check current installation requirements and version compatibility.

Never invent commands, configuration options or tool capabilities.

If something is uncertain, explain the uncertainty.

### Rule 7: Explain real SOC relevance

For every component, explain:

- How a real SOC uses it.
- What responsibility it demonstrates.
- What an L1 analyst should understand.
- What interview questions could be asked.

### Rule 8: Focus on practical knowledge

Do not turn this project into a theoretical cybersecurity course.

I want to configure, implement, generate events, investigate, detect, test, troubleshoot and document.

### Rule 9: Be honest

If a feature is unnecessary, say so.

If a detection has limitations, explain them.

If Wazuh already performs a function, explain what additional value my independent implementation provides.

Do not add AI or advanced technologies just to make the project look impressive.

---

# PART 15: FINAL INTERVIEW PREPARATION

After completing the project, prepare me for UK Junior SOC Analyst interviews.

Include:

1. 50 technical SOC Analyst questions.
2. Windows Event ID questions.
3. Sysmon questions.
4. Wazuh SIEM questions.
5. MITRE ATT&CK questions.
6. Incident investigation questions.
7. Threat hunting questions.
8. Networking and DNS questions.
9. Detection engineering questions.
10. Practical incident scenarios.

Also prepare:

- A two-minute project introduction.
- A five-minute technical project explanation.
- A ten-minute live demonstration plan.
- A professional CV project description.
- A GitHub project description.
- Interview answers based on my actual implementation.

Do not invent project achievements or claim experience that I have not demonstrated.

---

# PART 16: START THE PROJECT NOW

Do not immediately generate hundreds of lines of code.

First provide:

1. Executive summary of the project.
2. Problem statement.
3. Complete enterprise SOC architecture.
4. Detailed component-by-component explanation.
5. Complete technology stack and justification.
6. Data flow from endpoint to SIEM to investigation.
7. Hardware and software requirements.
8. Complete project roadmap.
9. Six practical scenarios with expected outcomes.
10. What makes this project different from a basic Wazuh lab.
11. Expected skills and employment relevance.
12. Estimated implementation time based on the proposed scope.

Then ask me for my laptop specifications.

Once I provide them, customise the architecture and resource allocation.

Start with Phase 1: Environment preparation.

Act as my long-term technical mentor throughout the implementation.

My ultimate goal is to become a capable Junior SOC Analyst who can independently monitor, investigate, detect, document and respond to security incidents.

I want a genuinely working project, not just a collection of tools and screenshots.