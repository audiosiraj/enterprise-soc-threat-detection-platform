"""Scenario 3, persistence: scheduled tasks, autostart registry values, the Startup folder and
new services. These are the usual ways to make malware start again after a reboot or logon.
"""

import re
from collections.abc import Sequence
from dataclasses import dataclass
from xml.etree import ElementTree

from soc_engine.parser import NormalisedEvent
from soc_engine.rules.base import Alert, Rule
from soc_engine.rules.helpers import (
    SCRIPT_FILE,
    image_name,
    interpreters_in,
    is_event,
    join_account,
    shorten,
    user_writable_location,
)

# SYSTEM, LOCAL SERVICE and NETWORK SERVICE: the computer itself, not a person.
MACHINE_SIDS = {"S-1-5-18", "S-1-5-19", "S-1-5-20"}
SYSTEM_NAMES = {"s-1-5-18", "system", "nt authority\\system", "localsystem"}


def created_by_person(event: NormalisedEvent) -> bool:
    """True when a user account did it, not SYSTEM, a service or a computer account (name$)."""
    sid = (event.subject_sid or "").upper()
    user = event.subject_user or ""
    return bool(sid or user) and sid not in MACHINE_SIDS and not user.endswith("$")


def assess_program(command: str) -> tuple[str, list[str]]:
    """How risky a program that will start automatically looks: (severity, reasons).

    high: it starts a shell, an interpreter or a script, or lives in a user-writable folder.
    low: it lives in Program Files or the Windows folder. medium: anything else.
    """
    reasons = []
    programs = interpreters_in(command)
    if programs:
        reasons.append(f"starts {', '.join(programs)}")
    folder = user_writable_location(command)
    if folder:
        reasons.append(f"uses a user-writable folder ({folder})")
    if SCRIPT_FILE.search(command):
        reasons.append("starts a script file")
    if reasons:
        return "high", reasons
    lowered = command.strip().strip('"').lower()
    if "\\program files" in lowered or lowered.startswith("c:\\windows\\"):
        return "low", ["program is in Program Files or the Windows folder"]
    return "medium", []


# ---------------------------------------------------------------- scheduled tasks (4698)


@dataclass(frozen=True)
class TaskDefinition:
    """The parts of a scheduled task's XML definition that matter for detection."""

    commands: tuple[str, ...]  # the program of each Exec action
    actions: tuple[str, ...]  # each Exec action as "program arguments"
    run_as: str | None  # the Principal's UserId (or GroupId); S-1-5-18 is SYSTEM
    hidden: bool
    triggers: tuple[str, ...]  # e.g. ("BootTrigger",)


XML_DECLARATION = re.compile(r"^\s*<\?xml[^>]*\?>")
UNSAFE_XML = re.compile(r"<!DOCTYPE|<!ENTITY", re.IGNORECASE)


def local_name(tag: str) -> str:
    """'{http://schemas.microsoft.com/windows/2004/02/mit/task}Exec' -> 'Exec'."""
    return tag.rsplit("}", 1)[-1]


def child_text(element: ElementTree.Element, name: str) -> str:
    for child in element:
        if local_name(child.tag) == name:
            return (child.text or "").strip()
    return ""


def parse_task_xml(text: str | None) -> TaskDefinition | None:
    """Read the TaskContent XML of a 4698 event. None if it is missing, broken or unsafe.

    The XML comes from a log, so it is untrusted input. Windows never writes a DOCTYPE in
    task XML, and refusing one blocks entity-expansion and external-entity attacks.
    """
    if not text or UNSAFE_XML.search(text):
        return None
    # The declaration says encoding="UTF-16", but this text is already decoded: drop it.
    text = XML_DECLARATION.sub("", text, count=1)
    try:
        root = ElementTree.fromstring(text)
    except ElementTree.ParseError:
        return None

    commands, actions, triggers = [], [], []
    run_as = None
    hidden = False
    for element in root.iter():  # iter() visits every element in the tree
        name = local_name(element.tag)
        if name == "Exec":
            command = child_text(element, "Command")
            arguments = child_text(element, "Arguments")
            commands.append(command)
            actions.append(f"{command} {arguments}".strip())
        elif name == "Principal" and run_as is None:
            # Only the Principal says who the task runs as; a LogonTrigger has a UserId too.
            run_as = child_text(element, "UserId") or child_text(element, "GroupId") or None
        elif name == "Hidden":
            hidden = (element.text or "").strip().lower() == "true"
        elif name.endswith("Trigger"):
            triggers.append(name)
    return TaskDefinition(tuple(commands), tuple(actions), run_as, hidden, tuple(triggers))


class SuspiciousScheduledTask(Rule):
    rule_id = "PY-PERS-001"
    name = "Suspicious scheduled task created"
    scenario = "3 Persistence"
    data_source = "Windows Security log: Audit Other Object Access Events (Success)"
    event_ids = "Security 4698"
    condition = (
        "A new task whose definition (the TaskContent XML, parsed safely) shows at least one "
        "strong sign: an action that starts a shell or script interpreter; an action that uses "
        "a user-writable folder (AppData, Temp, Users\\Public, ProgramData, Downloads); a "
        "hidden task; a task placed under \\Microsoft\\ by a user account, imitating a "
        "built-in task (adds T1036.004); or XML that cannot be parsed safely. Running as SYSTEM "
        "and the trigger types are added as context. Severity: high when the task runs as "
        "SYSTEM, otherwise medium."
    )
    threshold = "None: one matching event is enough"
    tactic = "Persistence"
    mitre = ("T1053.005", "T1036.004")
    base_severity = "medium"
    base_confidence = "medium"
    expected_result = (
        "One alert per suspicious task, naming the task, its action and every sign found. The "
        "creator's logon ID links it to the logon session that created it."
    )
    false_positives = (
        "Software updaters register tasks that run from AppData (for example per-user cloud "
        "storage updaters), and admins schedule cmd or PowerShell maintenance scripts. Check "
        "the creator, the program's signature and whether a change request exists."
    )
    limitations = (
        "Needs 'Audit Other Object Access Events', which is off by default. Changes to existing "
        "tasks (4702) are not checked yet."
    )
    tests = (
        "test_rules_persistence.py::test_task_running_script_from_user_folder_fires",
        "test_rules_persistence.py::test_hidden_system_task_running_cmd_fires_high",
        "test_rules_persistence.py::test_task_masquerading_under_microsoft_fires",
        "test_rules_persistence.py::test_task_with_unsafe_xml_fires_for_review",
        "test_rules_persistence.py::test_ordinary_tasks_are_quiet",
        "test_rules_public_datasets.py::test_real_scheduled_tasks_detected_with_reasons",
        "test_rules_engine.py::test_multi_stage_attack_every_stage_detected",
    )

    def detect(self, events: Sequence[NormalisedEvent]) -> list[Alert]:
        alerts = []
        for event in events:
            if is_event(event, "security", 4698):
                alert = self.check(event)
                if alert is not None:
                    alerts.append(alert)
        return alerts

    def check(self, event: NormalisedEvent) -> Alert | None:
        task_name = event.event_data.get("TaskName") or "(unnamed task)"
        definition = parse_task_xml(event.event_data.get("TaskContent"))
        signs, context = [], []
        techniques = ["T1053.005"]
        runs_as_system = False

        if definition is None:
            signs.append("task XML is missing or unsafe to parse (DOCTYPE, ENTITY or broken XML)")
        else:
            for action in definition.actions:
                programs = interpreters_in(action)
                if programs:
                    signs.append(f"action runs {', '.join(programs)}: {shorten(action, 120)}")
                    break
            for action in definition.actions:
                folder = user_writable_location(action)
                if folder:
                    signs.append(f"action uses a user-writable folder ({folder})")
                    break
            if definition.hidden:
                signs.append("task is hidden from the Task Scheduler window")
            runs_as_system = (definition.run_as or "").lower() in SYSTEM_NAMES
            if runs_as_system:
                context.append("runs as SYSTEM")
            if definition.triggers:
                context.append(f"triggers: {', '.join(definition.triggers)}")

        if task_name.lower().startswith("\\microsoft\\") and created_by_person(event):
            signs.append("placed under \\Microsoft\\ by a user account, imitating a built-in task")
            techniques.append("T1036.004")
        if not signs:
            return None

        account = join_account(event.subject_domain, event.subject_user)
        first_action = definition.actions[0] if definition and definition.actions else None
        return self.make_alert(
            [event],
            summary=f"Suspicious task {task_name} created on {event.host} by {account}",
            reasons=[*signs, *context],
            entities={
                "host": event.host,
                "user": account,
                "logon_id": event.subject_logon_id,
                "task": task_name,
                "action": shorten(first_action, 200) if first_action else None,
                "run_as": definition.run_as if definition else None,
            },
            mitre=techniques,
            severity="high" if runs_as_system else "medium",
        )


# ---------------------------------------------------------------- registry autostart (Sysmon 13)

# (pattern for the registry path, label, ATT&CK technique). Sysmon writes the hive as
# HKLM\ or HKU\<SID>\, so the patterns only match the part after the hive.
AUTOSTART_LOCATIONS = (
    (
        re.compile(
            r"\\software\\(wow6432node\\)?microsoft\\windows\\currentversion\\"
            r"(run|runonce|runonceex|policies\\explorer\\run)\\",
            re.IGNORECASE,
        ),
        "Run key value",
        "T1547.001",
    ),
    (
        re.compile(r"\\environment\\userinitmprlogonscript$", re.IGNORECASE),
        "logon script value (UserInitMprLogonScript)",
        "T1037.001",
    ),
    (
        re.compile(
            r"\\software\\(wow6432node\\)?microsoft\\windows nt\\currentversion\\winlogon\\"
            r"(userinit|shell)$",
            re.IGNORECASE,
        ),
        "Winlogon Userinit/Shell value",
        "T1547.004",
    ),
)

# Winlogon values set back to their Windows defaults are not persistence.
WINLOGON_DEFAULTS = {
    "c:\\windows\\system32\\userinit.exe,",
    "c:\\windows\\system32\\userinit.exe",
    "explorer.exe",
}


class RegistryAutostart(Rule):
    rule_id = "PY-PERS-002"
    name = "Program added to a registry autostart location"
    scenario = "3 Persistence"
    data_source = "Sysmon registry events (needs a Sysmon config that logs these keys)"
    event_ids = "Sysmon 13"
    condition = (
        "A registry value is set under Run, RunOnce, RunOnceEx or Policies\\Explorer\\Run "
        "(T1547.001), at Environment\\UserInitMprLogonScript (T1037.001), or at Winlogon "
        "Userinit/Shell (T1547.004; resets to the Windows default are ignored). Severity: high "
        "when the value starts a shell, interpreter or script, or a program in a user-writable "
        "folder; low for Program Files or the Windows folder; otherwise medium."
    )
    threshold = "None: one matching event is enough"
    tactic = "Persistence"
    mitre = ("T1547.001", "T1037.001", "T1547.004")
    base_severity = "medium"
    base_confidence = "low"
    expected_result = (
        "One alert per autostart value set, naming the key, the program it starts and the "
        "process that wrote it."
    )
    false_positives = (
        "Installers and updaters add Run values all the time (cloud storage, chat and audio "
        "tools); these usually point into Program Files and get low severity. Check the "
        "program's signature and the process that wrote the value."
    )
    limitations = (
        "Covers the most common autostart locations only; others (services, COM hijacks, "
        "Image File Execution Options and more) are not checked. Sysmon only logs keys its "
        "configuration includes."
    )
    tests = (
        "test_rules_persistence.py::test_autostart_registry_values_fire",
        "test_rules_persistence.py::test_other_registry_changes_are_quiet",
        "test_rules_public_datasets.py::test_real_logon_script_persistence_detected",
    )

    def detect(self, events: Sequence[NormalisedEvent]) -> list[Alert]:
        alerts = []
        for event in events:
            if not is_event(event, "sysmon", 13):
                continue
            key = event.event_data.get("TargetObject") or ""
            value = event.event_data.get("Details") or ""
            for pattern, label, technique in AUTOSTART_LOCATIONS:
                if not pattern.search(key):
                    continue
                if technique == "T1547.004" and value.strip().lower() in WINLOGON_DEFAULTS:
                    break  # set back to the Windows default: not persistence
                severity, reasons = assess_program(value)
                writer = image_name(event.process_image) or "unknown process"
                alerts.append(
                    self.make_alert(
                        [event],
                        summary=f"{label} set on {event.host} by {writer}: {shorten(value, 100)}",
                        reasons=[f"{label}: {shorten(key, 200)}", *reasons],
                        entities={
                            "host": event.host,
                            "user": join_account(event.subject_domain, event.subject_user),
                            "process": event.process_image,
                            "process_guid": event.process_guid,
                            "registry_key": key,
                            "registry_value": value,
                        },
                        mitre=[technique],
                        severity=severity,
                    )
                )
                break
        return alerts


# ---------------------------------------------------------------- Startup folder (Sysmon 11)

STARTUP_FOLDER = "\\start menu\\programs\\startup\\"
RUNNABLE_EXTENSIONS = (
    ".bat", ".cmd", ".com", ".exe", ".hta", ".js", ".jse", ".pif", ".ps1", ".scr", ".vbe",
    ".vbs", ".wsf",
)


class StartupFolderFile(Rule):
    rule_id = "PY-PERS-003"
    name = "File created in a Startup folder"
    scenario = "3 Persistence"
    data_source = "Sysmon file creation"
    event_ids = "Sysmon 11"
    condition = (
        "A file is created in a per-user or all-users Start Menu\\Programs\\Startup folder "
        "(desktop.ini excluded): Windows starts everything there at logon. Severity: high for "
        "scripts and programs, medium for shortcuts and other files."
    )
    threshold = "None: one matching event is enough"
    tactic = "Persistence"
    mitre = ("T1547.001",)
    base_severity = "medium"
    base_confidence = "low"
    expected_result = "One alert per file, naming the file and the process that wrote it."
    false_positives = (
        "Some installers put a shortcut (.lnk) in the Startup folder. A shortcut written by a "
        "signed installer from Program Files is usually benign."
    )
    limitations = (
        "Sysmon 11 logs file creation only; a file copied in place with a preserved name may "
        "need Sysmon's file-overwrite logging. Startup folder redirection via the registry is "
        "not checked."
    )
    tests = (
        "test_rules_persistence.py::test_startup_folder_script_fires_high",
        "test_rules_persistence.py::test_startup_folder_shortcut_fires_medium",
        "test_rules_persistence.py::test_desktop_ini_and_other_folders_are_quiet",
    )

    def detect(self, events: Sequence[NormalisedEvent]) -> list[Alert]:
        alerts = []
        for event in events:
            if not is_event(event, "sysmon", 11):
                continue
            path = event.event_data.get("TargetFilename") or ""
            lowered = path.lower()
            if STARTUP_FOLDER not in lowered or image_name(path) == "desktop.ini":
                continue
            runnable = lowered.endswith(RUNNABLE_EXTENSIONS)  # endswith accepts a tuple
            reasons = ["Windows runs every file in a Startup folder at logon"]
            if runnable:
                reasons.append("the file is a script or program")
            alerts.append(
                self.make_alert(
                    [event],
                    summary=f"{image_name(path)} written to a Startup folder on {event.host}",
                    reasons=reasons,
                    entities={
                        "host": event.host,
                        "user": join_account(event.subject_domain, event.subject_user),
                        "process": event.process_image,
                        "process_guid": event.process_guid,
                        "file": path,
                    },
                    severity="high" if runnable else "medium",
                )
            )
        return alerts


# ---------------------------------------------------------------- services (7045 / 4697)


class SuspiciousService(Rule):
    rule_id = "PY-PERS-004"
    name = "New service that starts a shell, script or user-folder program"
    scenario = "3 Persistence"
    data_source = (
        "Windows System log (Service Control Manager); Windows Security log: Audit Security "
        "System Extension"
    )
    event_ids = "System 7045, Security 4697"
    condition = (
        "A newly installed service whose program (ImagePath or ServiceFileName) starts a shell "
        "or script interpreter, runs a script file, or lives in a user-writable folder."
    )
    threshold = "None: one matching event is enough"
    tactic = "Persistence"
    mitre = ("T1543.003",)
    base_severity = "high"
    base_confidence = "medium"
    expected_result = "One alert per suspicious service, naming the service and its command."
    false_positives = (
        "Some installers and remote-support tools register a temporary service that runs from "
        "a Temp folder. Check the service name, the account that installed it (4697) and "
        "whether a software deployment was running."
    )
    limitations = (
        "Changes to existing services (registry or sc config) are not checked. Services with a "
        "normal-looking program in Program Files or System32 are not flagged."
    )
    tests = (
        "test_rules_persistence.py::test_service_running_a_shell_fires",
        "test_rules_persistence.py::test_service_from_user_writable_folder_fires",
        "test_rules_persistence.py::test_ordinary_services_are_quiet",
    )

    def detect(self, events: Sequence[NormalisedEvent]) -> list[Alert]:
        alerts = []
        for event in events:
            data = event.event_data
            if is_event(event, "system", 7045):
                service, command, account = (
                    data.get("ServiceName"), data.get("ImagePath"), data.get("AccountName")
                )
            elif is_event(event, "security", 4697):
                service, command, account = (
                    data.get("ServiceName"), data.get("ServiceFileName"), data.get("ServiceAccount")
                )
            else:
                continue
            severity, reasons = assess_program(command or "")
            if severity != "high":
                continue
            alerts.append(
                self.make_alert(
                    [event],
                    summary=f"Service {service} installed on {event.host}: {shorten(command or '', 100)}",
                    reasons=[f"new service {service} runs: {shorten(command or '', 200)}", *reasons],
                    entities={
                        "host": event.host,
                        "user": join_account(event.subject_domain, event.subject_user),
                        "service": service,
                        "service_command": command,
                        "service_account": account,
                    },
                )
            )
        return alerts
