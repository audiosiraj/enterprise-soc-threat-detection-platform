"""Scenario 2, suspicious PowerShell: command lines, script blocks and Office parents.

PowerShell is a normal admin tool, so these rules look for how attackers use it: hidden
encoded commands, code downloaded and run in memory, and Office documents starting shells.
"""

import base64
import re
from collections.abc import Sequence

from soc_engine.parser import NormalisedEvent
from soc_engine.rules.base import Alert, Rule
from soc_engine.rules.helpers import (
    image_name,
    interpreter_technique,
    is_event,
    process_account,
    process_launches,
    process_logon_id,
    shorten,
    split_command_line,
)

POWERSHELL_IMAGES = {"powershell.exe", "pwsh.exe", "powershell_ise.exe"}
# Sysmon's OriginalFileName comes from the program's version information, so it still says
# PowerShell when an attacker renames the file.
POWERSHELL_ORIGINAL_NAMES = {"powershell.exe", "pwsh.dll"}

# PowerShell accepts four dash characters in front of a parameter (hyphen, en dash, em dash,
# horizontal bar) and also "/". Attackers use the unusual ones to dodge simple string matches.
PARAMETER_PREFIXES = "-–—―/"

# powershell.exe parameters that matter here: full name -> (shortest accepted form, aliases).
# PowerShell accepts any abbreviation at least as long as the shortest form: -e, -en, -enc ...
PARAMETERS = {
    "encodedcommand": ("e", ("ec",)),
    "executionpolicy": ("ex", ("ep",)),
    "windowstyle": ("w", ()),
    "noprofile": ("nop", ()),
    "noninteractive": ("noni", ()),
    "command": ("c", ()),
    "file": ("f", ()),
}
TAKES_VALUE = {"encodedcommand", "executionpolicy", "windowstyle"}
TAKES_REST = {"command", "file"}  # everything after -Command or -File belongs to it

# A download cradle fetches content from the network AND runs text as code.
DOWNLOAD = re.compile(
    r"downloadstring|downloadfile|downloaddata|net\.webclient|invoke-webrequest|\biwr\b|"
    r"invoke-restmethod|\birm\b|start-bitstransfer|\bwget\b|\bcurl\b",
    re.IGNORECASE,
)
RUN_AS_CODE = re.compile(r"\biex\b|invoke-expression", re.IGNORECASE)
FROM_BASE64 = re.compile(r"frombase64string", re.IGNORECASE)
URL = re.compile(r"https?://[^\s'\"()<>]+", re.IGNORECASE)


def powershell_parameter(word: str) -> str | None:
    """Full name of a powershell.exe parameter written in any accepted form, or None."""
    if not word or word[0] not in PARAMETER_PREFIXES:
        return None
    typed = word.lstrip(PARAMETER_PREFIXES).lower()
    if not typed:
        return None
    for name, (shortest, aliases) in PARAMETERS.items():
        if typed in aliases or (name.startswith(typed) and len(typed) >= len(shortest)):
            return name
    return None


def powershell_parameters(command_line: str | None) -> dict[str, str]:
    """The parameters above found in a PowerShell command line. Switches get the value ""."""
    words = split_command_line(command_line)[1:]  # word 0 is the program itself
    found = {}
    index = 0
    while index < len(words):
        name = powershell_parameter(words[index])
        if name in TAKES_REST:
            found[name] = " ".join(words[index + 1 :])
            break
        if name in TAKES_VALUE:
            found[name] = words[index + 1] if index + 1 < len(words) else ""
            index += 2
            continue
        if name is not None:
            found[name] = ""
        index += 1
    return found


def decode_encoded_command(value: str) -> str | None:
    """-EncodedCommand text is Base64 of UTF-16LE text. The decoded command, or None."""
    text = value.strip().strip("'\"")
    text += "=" * (-len(text) % 4)  # put back padding that attackers sometimes drop
    try:
        decoded = base64.b64decode(text, validate=True).decode("utf-16-le")
    except ValueError:  # binascii.Error and UnicodeDecodeError are both ValueErrors
        return None
    return decoded or None


def downloads_and_runs(text: str) -> bool:
    return bool(DOWNLOAD.search(text) and RUN_AS_CODE.search(text))


def first_url(texts: Sequence[str]) -> str | None:
    for text in texts:
        match = URL.search(text)
        if match:
            return match.group(0)
    return None


def is_powershell(event: NormalisedEvent) -> bool:
    original = (event.event_data.get("OriginalFileName") or "").lower()
    return image_name(event.process_image) in POWERSHELL_IMAGES or original in POWERSHELL_ORIGINAL_NAMES


def process_entities(event: NormalisedEvent) -> dict[str, object]:
    return {
        "host": event.host,
        "user": process_account(event),
        "process": event.process_image,
        "process_id": event.process_id,
        "process_guid": event.process_guid,
        "parent_process": event.parent_image,
        "logon_id": process_logon_id(event),
    }


class SuspiciousPowerShellCommand(Rule):
    rule_id = "PY-PS-001"
    name = "Suspicious PowerShell command line"
    scenario = "2 Suspicious PowerShell"
    data_source = (
        "Sysmon process creation; Windows Security log: Audit Process Creation with "
        "command-line logging"
    )
    event_ids = "Sysmon 1, Security 4688"
    condition = (
        "A PowerShell process (found by image name or Sysmon OriginalFileName) whose command "
        "line (a) uses -EncodedCommand in any accepted short form or dash character, decoded "
        "for the analyst; or (b) downloads content and runs it with Invoke-Expression, a "
        "download cradle, in plain or decoded text; or (c) combines -WindowStyle Hidden with "
        "-ExecutionPolicy Bypass or Unrestricted. A hidden window, a policy bypass, -NoProfile "
        "and a renamed PowerShell binary are added as context. Severity: high with a download "
        "cradle, otherwise medium. The Sysmon 1 and 4688 records of one process start give one "
        "alert."
    )
    threshold = "None: one matching event is enough"
    tactic = "Execution"
    mitre = ("T1059.001", "T1027.010", "T1105", "T1564.003")
    base_severity = "medium"
    base_confidence = "medium"
    expected_result = (
        "One alert per suspicious PowerShell start, with the decoded command, the user, the "
        "parent process and the logon ID."
    )
    false_positives = (
        "Management tools (SCCM, Intune, monitoring agents, installers) start PowerShell hidden, "
        "with a policy bypass or with an encoded command. Check the parent process, the user and "
        "the decoded text; known management parents can be allow-listed."
    )
    limitations = (
        "String-based: heavy obfuscation (string concatenation, backticks, character codes) "
        "can hide the cradle keywords. Script content is covered better by PY-PS-002 (4104)."
    )
    tests = (
        "test_rules_powershell.py::test_encoded_powershell_fires_and_shows_decoded_text",
        "test_rules_powershell.py::test_encoded_parameter_variants_all_fire",
        "test_rules_powershell.py::test_download_cradle_fires_high",
        "test_rules_powershell.py::test_download_cradle_inside_encoded_command_is_found",
        "test_rules_powershell.py::test_hidden_window_with_policy_bypass_fires",
        "test_rules_powershell.py::test_renamed_powershell_found_by_original_file_name",
        "test_rules_powershell.py::test_ordinary_powershell_is_quiet",
        "test_rules_powershell.py::test_sysmon_and_4688_records_of_one_start_give_one_alert",
        "test_rules_engine.py::test_multi_stage_attack_every_stage_detected",
    )

    def detect(self, events: Sequence[NormalisedEvent]) -> list[Alert]:
        alerts = []
        for launch in process_launches(events):
            event = launch[0]  # the Sysmon record when there is one
            if is_powershell(event):
                alert = self.check(event, launch)
                if alert is not None:
                    alerts.append(alert)
        return alerts

    def check(self, event: NormalisedEvent, launch: tuple[NormalisedEvent, ...]) -> Alert | None:
        command_line = event.command_line or ""
        parameters = powershell_parameters(command_line)
        labels, reasons, techniques = [], [], ["T1059.001"]
        texts = [command_line]  # where to look for a download cradle

        if "encodedcommand" in parameters:
            labels.append("encoded command")
            techniques.append("T1027.010")
            decoded = decode_encoded_command(parameters["encodedcommand"])
            if decoded is None:
                reasons.append("-EncodedCommand used; the value is not valid Base64 UTF-16 text")
            else:
                reasons.append(f"-EncodedCommand used; decoded: {shorten(decoded)}")
                texts.append(decoded)

        cradle = any(downloads_and_runs(text) for text in texts)
        if cradle:
            labels.append("download cradle")
            techniques.append("T1105")
            reasons.append("downloads content and runs it as code (download + Invoke-Expression)")

        hidden = parameters.get("windowstyle", "").lower() == "hidden"
        policy = parameters.get("executionpolicy", "")
        bypass = policy.lower() in ("bypass", "unrestricted")
        if hidden and bypass:
            labels.append("hidden window with execution policy bypass")
        if not labels:
            return None

        # Context: worth knowing, but not enough to fire on its own.
        if hidden:
            techniques.append("T1564.003")
            reasons.append("-WindowStyle Hidden: no window is shown to the user")
        if bypass:
            reasons.append(f"-ExecutionPolicy {policy}: script restrictions switched off")
        if "noprofile" in parameters:
            reasons.append("-NoProfile: the user's profile scripts are skipped")
        name = image_name(event.process_image)
        if name not in POWERSHELL_IMAGES:
            original = event.event_data.get("OriginalFileName")
            reasons.append(f"PowerShell renamed to {name} (OriginalFileName {original})")

        entities = process_entities(event)
        entities["url"] = first_url(texts)
        return self.make_alert(
            launch,
            summary=f"PowerShell on {event.host} ({process_account(event)}): {', '.join(labels)}",
            reasons=reasons,
            entities=entities,
            mitre=techniques,
            severity="high" if cradle else "medium",
        )


class SuspiciousScriptBlock(Rule):
    rule_id = "PY-PS-002"
    name = "PowerShell script block downloads or decodes code and runs it"
    scenario = "2 Suspicious PowerShell"
    data_source = "PowerShell Operational log: Script Block Logging"
    event_ids = "PowerShell 4104"
    condition = (
        "The logged script text (ScriptBlockText) (a) downloads content and runs it with "
        "Invoke-Expression, or (b) decodes Base64 with FromBase64String and runs the result "
        "with Invoke-Expression. Script block logging records the code after PowerShell has "
        "decoded it, so encoding on the command line does not hide it."
    )
    threshold = "None: one matching event is enough"
    tactic = "Execution"
    mitre = ("T1059.001", "T1105", "T1140")
    base_severity = "high"
    base_confidence = "medium"
    expected_result = "One alert per matching script block, with the URL when one is present."
    false_positives = (
        "Installers and admin bootstrap scripts (for example package-manager installers) "
        "download a script and run it with Invoke-Expression. Check the URL's domain, the "
        "script path and who ran it."
    )
    limitations = (
        "Needs Script Block Logging (off by default). Long scripts are split across several "
        "4104 events, and a pattern split between two parts is missed."
    )
    tests = (
        "test_rules_powershell.py::test_script_block_download_cradle_fires",
        "test_rules_powershell.py::test_script_block_decode_and_run_fires",
        "test_rules_powershell.py::test_ordinary_script_blocks_are_quiet",
    )

    def detect(self, events: Sequence[NormalisedEvent]) -> list[Alert]:
        alerts = []
        for event in events:
            if not is_event(event, "powershell", 4104):
                continue
            text = event.event_data.get("ScriptBlockText") or ""
            labels, techniques = [], ["T1059.001"]
            if downloads_and_runs(text):
                labels.append("downloads content and runs it as code (download + Invoke-Expression)")
                techniques.append("T1105")
            if FROM_BASE64.search(text) and RUN_AS_CODE.search(text):
                labels.append("decodes Base64 and runs the result (FromBase64String + Invoke-Expression)")
                techniques.append("T1140")
            if not labels:
                continue
            alerts.append(
                self.make_alert(
                    [event],
                    summary=f"PowerShell script block on {event.host}: {labels[0]}",
                    reasons=[*labels, f"script text: {shorten(text)}"],
                    entities={
                        "host": event.host,
                        "script_block_id": event.event_data.get("ScriptBlockId"),
                        "script_path": event.event_data.get("Path"),
                        "url": first_url([text]),
                    },
                    mitre=techniques,
                )
            )
        return alerts


# Office programs that should almost never start a shell or script interpreter.
OFFICE_APPLICATIONS = {
    "winword.exe": "Word",
    "excel.exe": "Excel",
    "powerpnt.exe": "PowerPoint",
    "outlook.exe": "Outlook",
    "msaccess.exe": "Access",
    "mspub.exe": "Publisher",
    "onenote.exe": "OneNote",
    "visio.exe": "Visio",
}


class OfficeSpawnsInterpreter(Rule):
    rule_id = "PY-PS-003"
    name = "Office application started a shell or script interpreter"
    scenario = "2 Suspicious PowerShell"
    data_source = (
        "Sysmon process creation; Windows Security log: Audit Process Creation (Windows 10+ "
        "records the parent name)"
    )
    event_ids = "Sysmon 1, Security 4688"
    condition = (
        "The parent process is an Office application (Word, Excel, PowerPoint, Outlook, Access, "
        "Publisher, OneNote, Visio) and the child is PowerShell, cmd, wscript, cscript, mshta, "
        "rundll32 or regsvr32: the usual result of a malicious macro or document exploit."
    )
    threshold = "None: one matching event is enough"
    tactic = "Execution"
    mitre = (
        "T1204.002",
        "T1059",
        "T1059.001",
        "T1059.003",
        "T1059.005",
        "T1059.007",
        "T1218.005",
        "T1218.010",
        "T1218.011",
    )
    base_severity = "high"
    base_confidence = "high"
    expected_result = (
        "One alert per child process, naming the Office parent and mapping the child's own "
        "technique as well as T1204.002."
    )
    false_positives = (
        "Some add-ins and line-of-business macros start cmd or PowerShell. Check the document "
        "the user opened, the child's command line and whether other users run the same macro."
    )
    limitations = (
        "Misses macros that start processes through WMI or COM (the parent is then WmiPrvSE.exe "
        "or svchost.exe) and children not in the list."
    )
    tests = (
        "test_rules_powershell.py::test_office_starting_an_interpreter_fires",
        "test_rules_powershell.py::test_office_starting_other_programs_is_quiet",
    )

    def detect(self, events: Sequence[NormalisedEvent]) -> list[Alert]:
        alerts = []
        for launch in process_launches(events):
            event = launch[0]
            parent = image_name(event.parent_image)
            child_technique = interpreter_technique(event.process_image, event.command_line)
            if parent not in OFFICE_APPLICATIONS or child_technique is None:
                continue
            child = image_name(event.process_image)
            alerts.append(
                self.make_alert(
                    launch,
                    summary=f"{OFFICE_APPLICATIONS[parent]} started {child} on {event.host}",
                    reasons=(
                        f"parent is an Office application: {parent}",
                        f"child is a shell or script interpreter: {child}",
                        f"command line: {shorten(event.command_line or '')}",
                    ),
                    entities=process_entities(event),
                    mitre=("T1204.002", child_technique),
                )
            )
        return alerts
