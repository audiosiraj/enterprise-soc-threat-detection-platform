"""Evidence-based ATT&CK mapping (spec Module 5): which technique, under which tactic, and why.

A technique is mapped only when a rule's evidence supports it. Each (rule, technique) pair has a
reviewed rationale in RATIONALE: the tactic the evidence shows and why that kind of evidence
means the technique. Each Mapping then adds what the alert really saw (its reasons) and the exact
events that prove it (their raw_refs). soc_engine.mitre.coverage checks every entry against the
pinned ATT&CK data.

A technique can belong to several tactics. T1053.005 (Scheduled Task) is Execution, Persistence
and Privilege Escalation; a task created to run again later is mapped under Persistence only.
"""

from collections.abc import Mapping as MappingType  # renamed: "Mapping" is our class below
from dataclasses import dataclass

from soc_engine.correlation.incidents import Incident
from soc_engine.mitre.attack import AttackCatalogue, Tactic, Technique, load_catalogue
from soc_engine.rules import Alert

# (rule ID, technique) -> (the tactic the evidence shows, why the evidence supports the technique)
RATIONALE = {
    # ---- scenario 1: authentication (Security 4625 / 4624)
    ("PY-AUTH-001", "T1110.001"): (
        "Credential Access",
        "Many failed logons (4625) for one account from one source in a short window: repeated "
        "guesses at that account's password.",
    ),
    ("PY-AUTH-002", "T1110.003"): (
        "Credential Access",
        "Failed logons (4625) for many different accounts from one source in a short window: a "
        "few passwords tried against many accounts.",
    ),
    ("PY-AUTH-003", "T1110.001"): (
        "Credential Access",
        "The burst of failed logons (4625) for the account just before the success is password "
        "guessing.",
    ),
    ("PY-AUTH-003", "T1078"): (
        "Initial Access",
        "A successful logon (4624) right after the guessing: the attacker may now be using a valid "
        "account. Local or domain could not be told. Holds only if the attacker made the logon: "
        "confirm the source.",
    ),
    ("PY-AUTH-003", "T1078.002"): (
        "Initial Access",
        "A successful logon (4624) right after the guessing, by a domain account (its domain is "
        "not the computer's own name). Holds only if the attacker made the logon: confirm the source.",
    ),
    ("PY-AUTH-003", "T1078.003"): (
        "Initial Access",
        "A successful logon (4624) right after the guessing, by a local account (its domain is the "
        "computer's own name). Holds only if the attacker made the logon: confirm the source.",
    ),
    # ---- scenario 2: PowerShell (Sysmon 1 / Security 4688 command lines, PowerShell 4104)
    ("PY-PS-001", "T1059.001"): (
        "Execution",
        "The process is PowerShell (process creation) and its command line carries the suspicious "
        "options or code.",
    ),
    ("PY-PS-001", "T1027.010"): (
        "Stealth",
        "The command line uses -EncodedCommand: the real command is Base64-encoded, hidden from a "
        "quick read and from simple string matching.",
    ),
    ("PY-PS-001", "T1105"): (
        "Command and Control",
        "The command line (or its decoded command) downloads content from the network and runs it "
        "as code (download + Invoke-Expression): a tool brought in from outside.",
    ),
    ("PY-PS-001", "T1564.003"): (
        "Stealth",
        "The command line uses -WindowStyle Hidden, so no window is shown to the user.",
    ),
    ("PY-PS-002", "T1059.001"): (
        "Execution",
        "PowerShell script block logging (4104) recorded the code as PowerShell ran it.",
    ),
    ("PY-PS-002", "T1105"): (
        "Command and Control",
        "The script block downloads content from the network and runs it as code (download + "
        "Invoke-Expression).",
    ),
    ("PY-PS-002", "T1140"): (
        "Stealth",
        "The script block decodes Base64 (FromBase64String) and runs the result as code: the "
        "payload stayed hidden until run time.",
    ),
    ("PY-PS-003", "T1204.002"): (
        "Execution",
        "The parent process is an Office application: a user opened a document whose macro or "
        "exploit started the child process.",
    ),
    ("PY-PS-003", "T1059"): (
        "Execution",
        "The child process is wscript.exe or cscript.exe, and its command line does not show "
        "whether the script is VBScript or JScript.",
    ),
    ("PY-PS-003", "T1059.001"): (
        "Execution",
        "The child process is PowerShell, started by the Office application.",
    ),
    ("PY-PS-003", "T1059.003"): (
        "Execution",
        "The child process is cmd.exe, the Windows command shell, started by the Office application.",
    ),
    ("PY-PS-003", "T1059.005"): (
        "Execution",
        "The child process is wscript.exe or cscript.exe running a .vbs or .vbe file (VBScript).",
    ),
    ("PY-PS-003", "T1059.007"): (
        "Execution",
        "The child process is wscript.exe or cscript.exe running a .js or .jse file (JScript).",
    ),
    ("PY-PS-003", "T1218.005"): (
        "Stealth",
        "The child process is mshta.exe, a signed Windows program that runs HTML Application code, "
        "so the code runs under a trusted program.",
    ),
    ("PY-PS-003", "T1218.010"): (
        "Stealth",
        "The child process is regsvr32.exe, a signed Windows program that can load and run code "
        "from a DLL or a scriptlet.",
    ),
    ("PY-PS-003", "T1218.011"): (
        "Stealth",
        "The child process is rundll32.exe, a signed Windows program that runs code from a DLL.",
    ),
    # ---- scenario 3: persistence (Security 4698 / 4697, System 7045, Sysmon 11 / 13)
    ("PY-PERS-001", "T1053.005"): (
        "Persistence",
        "A scheduled task was created (4698) with a suspicious action: Windows runs it again on "
        "its trigger, so the attacker's code keeps running.",
    ),
    ("PY-PERS-001", "T1036.004"): (
        "Stealth",
        "A user account created the task in the \\Microsoft\\ folder of Task Scheduler, imitating "
        "a built-in Windows task.",
    ),
    ("PY-PERS-002", "T1547.001"): (
        "Persistence",
        "A Run or RunOnce registry value was set (Sysmon 13): Windows starts the program at every "
        "logon.",
    ),
    ("PY-PERS-002", "T1037.001"): (
        "Persistence",
        "The UserInitMprLogonScript value was set (Sysmon 13): Windows runs that logon script at "
        "every logon.",
    ),
    ("PY-PERS-002", "T1547.004"): (
        "Persistence",
        "A Winlogon Userinit or Shell value was changed from its Windows default (Sysmon 13): "
        "Winlogon starts the program at every logon.",
    ),
    ("PY-PERS-003", "T1547.001"): (
        "Persistence",
        "A file was created in a Startup folder (Sysmon 11): Windows runs it at every logon.",
    ),
    ("PY-PERS-004", "T1543.003"): (
        "Persistence",
        "A service was installed (System 7045 / Security 4697) with a suspicious program path: "
        "Windows starts it again, usually as SYSTEM.",
    ),
    # ---- scenario 4: network (Sysmon 3 connections, Sysmon 22 DNS queries)
    ("PY-NET-001", "T1071.001"): (
        "Command and Control",
        "Connections at machine-like regular intervals to one destination on a web port (80, 443, "
        "8080 or 8443). The protocol is inferred from the port, not inspected: confirm with proxy "
        "logs or a packet capture.",
    ),
    ("PY-NET-001", "T1071.004"): (
        "Command and Control",
        "Connections at machine-like regular intervals to one destination on port 53. The "
        "protocol is inferred from the port, not inspected: confirm with DNS logs or a packet capture.",
    ),
    ("PY-NET-002", "T1059"): (
        "Execution",
        "wscript.exe or cscript.exe made the connection or DNS lookup itself. The technique is "
        "running the script host; the traffic alone proves no protocol technique.",
    ),
    ("PY-NET-002", "T1059.001"): (
        "Execution",
        "PowerShell made the connection or DNS lookup itself. The technique is running PowerShell; "
        "the traffic alone proves no protocol technique.",
    ),
    ("PY-NET-002", "T1105"): (
        "Command and Control",
        "certutil.exe made the connection itself: a well-known way to download files "
        "(certutil -urlcache).",
    ),
    ("PY-NET-002", "T1218.005"): (
        "Stealth",
        "mshta.exe made the connection itself: mshta can fetch and run remote HTML Application code.",
    ),
    ("PY-NET-002", "T1218.010"): (
        "Stealth",
        "regsvr32.exe made the connection itself: regsvr32 can fetch and run a remote scriptlet.",
    ),
    ("PY-NET-002", "T1218.011"): (
        "Stealth",
        "rundll32.exe made the connection itself, which a DLL run through rundll32 does when it "
        "talks to the network.",
    ),
    ("PY-NET-003", "T1046"): (
        "Discovery",
        "One source connected to many different ports on one host in a short window: probing "
        "which network services are listening.",
    ),
    # ---- scenario 5: accounts and groups (Security 4720, 4728 / 4732 / 4756)
    ("PY-ACCT-001", "T1098"): (
        "Privilege Escalation",
        "An account was added to a privileged group (4728 / 4732 / 4756) and gains that group's "
        "rights.",
    ),
    ("PY-ACCT-002", "T1136"): (
        "Persistence",
        "A new account was created (4720); whether it is local or domain could not be told.",
    ),
    ("PY-ACCT-002", "T1136.001"): (
        "Persistence",
        "A new local account was created (4720): its domain is the computer's own name.",
    ),
    ("PY-ACCT-002", "T1136.002"): (
        "Persistence",
        "A new domain account was created (4720): its domain is not the computer's own name.",
    ),
    ("PY-ACCT-002", "T1098"): (
        "Persistence",
        "The new account was added to a privileged group soon after it was created: a ready-made "
        "admin account to come back with.",
    ),
}


@dataclass(frozen=True)
class Mapping:
    """One technique an alert maps to, with the reasoning and the evidence behind it."""

    rule_id: str
    technique: Technique
    tactic: Tactic
    rationale: str  # reviewed: why this kind of evidence shows the technique
    reasons: tuple[str, ...]  # what this alert actually saw (written by the rule)
    evidence: tuple[str, ...]  # raw_refs of the events that prove it

    def to_dict(self) -> dict:
        return {
            "technique_id": self.technique.technique_id,
            "technique": self.technique.full_name,
            "tactic": self.tactic.name,
            "tactic_id": self.tactic.tactic_id,
            "url": self.technique.url,
            "rule_id": self.rule_id,
            "rationale": self.rationale,
            "reasons": list(self.reasons),
            "evidence": list(self.evidence),
        }


@dataclass(frozen=True)
class TechniqueFinding:
    """One technique, under one tactic, in an incident: every alert that shows it."""

    technique: Technique
    tactic: Tactic
    alert_refs: tuple[str, ...]  # "A1", "A3": the incident's own alert numbers
    mappings: tuple[Mapping, ...]  # one per alert, in the same order

    @property
    def rule_ids(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(mapping.rule_id for mapping in self.mappings))

    @property
    def rationales(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(mapping.rationale for mapping in self.mappings))

    @property
    def evidence(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(ref for mapping in self.mappings for ref in mapping.evidence))

    def to_dict(self) -> dict:
        return {
            "technique_id": self.technique.technique_id,
            "technique": self.technique.full_name,
            "tactic": self.tactic.name,
            "tactic_id": self.tactic.tactic_id,
            "url": self.technique.url,
            "alerts": list(self.alert_refs),
            "rule_ids": list(self.rule_ids),
            "rationales": list(self.rationales),
            "evidence": list(self.evidence),
        }


def reviewed_mapping(
    rule_id: str,
    technique_id: str,
    catalogue: AttackCatalogue,
    rationale: MappingType[tuple[str, str], tuple[str, str]] = RATIONALE,
) -> tuple[Technique, Tactic, str]:
    """The technique, the tactic and the reasoning for one (rule, technique) pair.

    Raises ValueError if the pair has no reviewed rationale, the technique is not in the pinned
    ATT&CK data, or the stated tactic is not one of the technique's tactics.
    """
    try:
        tactic_name, text = rationale[(rule_id, technique_id)]
    except KeyError:
        raise ValueError(f"{rule_id} maps {technique_id} but RATIONALE has no reviewed entry for it") from None
    technique = catalogue.technique(technique_id)
    tactic = catalogue.tactic(tactic_name)
    if tactic.shortname not in technique.tactics:
        raise ValueError(
            f"{rule_id}: {technique_id} is not a {tactic.name} technique in ATT&CK "
            f"v{catalogue.version} (its tactics: {', '.join(technique.tactics)})"
        )
    return technique, tactic, text


def map_alert(alert: Alert, catalogue: AttackCatalogue | None = None) -> list[Mapping]:
    """One Mapping per technique the alert's evidence supports (alert.mitre)."""
    catalogue = catalogue or load_catalogue()
    evidence = tuple(event.raw_ref for event in alert.evidence)
    mappings = []
    for technique_id in alert.mitre:
        technique, tactic, rationale = reviewed_mapping(alert.rule_id, technique_id, catalogue)
        mappings.append(Mapping(alert.rule_id, technique, tactic, rationale, alert.reasons, evidence))
    return mappings


def map_incident(incident: Incident, catalogue: AttackCatalogue | None = None) -> list[TechniqueFinding]:
    """The incident's techniques in ATT&CK matrix order (tactic, then technique ID)."""
    catalogue = catalogue or load_catalogue()
    groups: dict[tuple[str, str], list[tuple[str, Mapping]]] = {}
    for alert in incident.alerts:
        for mapping in map_alert(alert, catalogue):
            key = (mapping.tactic.shortname, mapping.technique.technique_id)
            groups.setdefault(key, []).append((incident.ref(alert), mapping))

    findings = []
    for pairs in groups.values():
        first = pairs[0][1]
        findings.append(TechniqueFinding(
            technique=first.technique,
            tactic=first.tactic,
            alert_refs=tuple(ref for ref, _ in pairs),
            mappings=tuple(mapping for _, mapping in pairs),
        ))
    findings.sort(key=lambda f: (catalogue.tactic_position(f.tactic.shortname), f.technique.technique_id))
    return findings
