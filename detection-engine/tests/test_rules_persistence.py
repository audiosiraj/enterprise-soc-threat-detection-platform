"""Scenario 3 rules: PY-PERS-001 tasks, PY-PERS-002 registry, PY-PERS-003 Startup, PY-PERS-004 services."""

import pytest
from builders import (
    POWERSHELL,
    SYSTEM_SID,
    file_created,
    only,
    registry_set,
    service_4697,
    service_7045,
    task_created,
    task_xml,
)

from soc_engine.rules.persistence import (
    RegistryAutostart,
    StartupFolderFile,
    SuspiciousScheduledTask,
    SuspiciousService,
    parse_task_xml,
)

USER_HIVE = "HKU\\S-1-5-21-1000000001-1000000002-1000000003-1101"
RUN_KEY = USER_HIVE + "\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater"
WINLOGON = "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\"
STARTUP = "C:\\Users\\alice\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\"


def detect_task(name: str, xml: str, **fields) -> list:
    return SuspiciousScheduledTask().detect([task_created(at=0, name=name, xml=xml, **fields)])


# ---------------------------------------------------------------- scheduled tasks


def test_parse_task_xml_reads_actions_principal_and_settings():
    xml = task_xml("C:\\Windows\\System32\\cmd.exe", "/c echo 1 > C:\\Temp\\a.txt & exit",
                   user_id=SYSTEM_SID, hidden=True)

    definition = parse_task_xml(xml)

    assert definition.commands == ("C:\\Windows\\System32\\cmd.exe",)
    assert definition.actions == ("C:\\Windows\\System32\\cmd.exe /c echo 1 > C:\\Temp\\a.txt & exit",)
    assert definition.run_as == SYSTEM_SID  # from the Principal, not the trigger's UserId
    assert definition.hidden is True
    assert definition.triggers == ("LogonTrigger",)


@pytest.mark.parametrize(
    "bad_xml",
    [
        None,
        "",
        "<Task><Actions>",  # broken XML
        '<?xml version="1.0"?><!DOCTYPE t [<!ENTITY x "boom">]><Task>&x;</Task>',
    ],
)
def test_parse_task_xml_refuses_missing_broken_or_doctype_xml(bad_xml):
    assert parse_task_xml(bad_xml) is None


def test_task_running_script_from_user_folder_fires():
    xml = task_xml(POWERSHELL, "-File C:\\Users\\alice\\AppData\\Roaming\\update.ps1")

    alert = only(detect_task("\\Updater", xml))

    assert alert.base_severity == "medium"
    assert alert.mitre == ("T1053.005",)
    reasons = " | ".join(alert.reasons)
    assert "action runs powershell.exe" in reasons
    assert "action uses a user-writable folder (appdata)" in reasons
    assert alert.entities["task"] == "\\Updater"
    assert alert.entities["logon_id"] == "0x4a1b2c"


def test_hidden_system_task_running_cmd_fires_high():
    xml = task_xml("cmd.exe", "/C tasklist > %windir%\\Temp\\x.tmp 2>&1", user_id=SYSTEM_SID, hidden=True)

    alert = only(detect_task("\\AbCdEfGh", xml))

    assert alert.base_severity == "high"
    assert "task is hidden from the Task Scheduler window" in alert.reasons
    assert "runs as SYSTEM" in alert.reasons
    assert alert.entities["run_as"] == SYSTEM_SID


def test_task_masquerading_under_microsoft_fires():
    xml = task_xml("C:\\Tools\\svc.exe")

    alert = only(detect_task("\\Microsoft\\Windows\\Maintenance\\CacheCleanup", xml))

    assert alert.mitre == ("T1053.005", "T1036.004")
    assert alert.reasons[0].startswith("placed under \\Microsoft\\ by a user account")


def test_task_with_unsafe_xml_fires_for_review():
    alert = only(detect_task("\\Odd", '<!DOCTYPE t [<!ENTITY x "boom">]><Task>&x;</Task>'))

    assert alert.reasons[0].startswith("task XML is missing or unsafe to parse")


def test_ordinary_tasks_are_quiet():
    backup = task_created(
        at=0, name="\\Contoso\\NightlyBackup",
        xml=task_xml("C:\\Program Files\\Contoso\\backup.exe", "/nightly"),
    )
    windows_task = task_created(
        at=1, name="\\Microsoft\\Windows\\UpdateOrchestrator\\Schedule Scan",
        xml=task_xml("%systemroot%\\system32\\usoclient.exe", "StartScan", user_id=SYSTEM_SID),
        user="WS01$", user_sid=SYSTEM_SID,
    )

    assert SuspiciousScheduledTask().detect([backup, windows_task]) == []


# ---------------------------------------------------------------- registry autostart


@pytest.mark.parametrize(
    ("key", "value", "technique", "severity"),
    [
        (RUN_KEY, "C:\\Users\\alice\\AppData\\Roaming\\updater.exe", "T1547.001", "high"),
        (
            "HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce\\Setup",
            "cmd.exe /c C:\\ProgramData\\setup.bat",
            "T1547.001",
            "high",
        ),
        (
            USER_HIVE + "\\Environment\\UserInitMprLogonScript",
            "C:\\Users\\alice\\AppData\\Local\\Temp\\logon.bat",
            "T1037.001",
            "high",
        ),
        (
            WINLOGON + "Userinit",
            "C:\\Windows\\system32\\userinit.exe,C:\\Windows\\Temp\\helper.exe",
            "T1547.004",
            "high",
        ),
        (RUN_KEY, "C:\\Tools\\tray.exe", "T1547.001", "medium"),
        (RUN_KEY, '"C:\\Program Files\\Contoso\\tray.exe" /background', "T1547.001", "low"),
    ],
)
def test_autostart_registry_values_fire(key, value, technique, severity):
    alert = only(RegistryAutostart().detect([registry_set(at=0, target_object=key, details=value)]))

    assert alert.mitre == (technique,)
    assert alert.base_severity == severity
    assert alert.entities["registry_key"] == key
    assert alert.entities["registry_value"] == value
    assert alert.entities["process"].endswith("reg.exe")


@pytest.mark.parametrize(
    ("key", "value"),
    [
        (
            USER_HIVE + "\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist"
            "\\{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}\\Count\\abc",
            "Binary Data",
        ),
        (
            USER_HIVE + "\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run\\Updater",
            "Binary Data",
        ),
        (WINLOGON + "Userinit", "C:\\Windows\\system32\\userinit.exe,"),  # the Windows default
        (WINLOGON + "Shell", "explorer.exe"),
    ],
)
def test_other_registry_changes_are_quiet(key, value):
    assert RegistryAutostart().detect([registry_set(at=0, target_object=key, details=value)]) == []


# ---------------------------------------------------------------- Startup folder


def test_startup_folder_script_fires_high():
    alert = only(StartupFolderFile().detect([file_created(at=0, path=STARTUP + "update.vbs")]))

    assert alert.base_severity == "high"
    assert alert.mitre == ("T1547.001",)
    assert alert.entities["file"] == STARTUP + "update.vbs"


def test_startup_folder_shortcut_fires_medium():
    all_users = "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp\\Tool.lnk"

    alert = only(StartupFolderFile().detect([file_created(at=0, path=all_users)]))

    assert alert.base_severity == "medium"


def test_desktop_ini_and_other_folders_are_quiet():
    events = [
        file_created(at=0, path=STARTUP + "desktop.ini"),
        file_created(at=1, path="C:\\Users\\alice\\AppData\\Local\\Temp\\art.bat"),
        file_created(at=2, path="C:\\Users\\alice\\Documents\\startup notes.txt"),
    ]

    assert StartupFolderFile().detect(events) == []


# ---------------------------------------------------------------- services


def test_service_running_a_shell_fires():
    alert = only(SuspiciousService().detect([service_7045(at=0, name="UpdSvc", image_path="%COMSPEC% /c C:\\Windows\\Temp\\run.bat")]))

    assert alert.mitre == ("T1543.003",)
    assert alert.base_severity == "high"
    assert "starts cmd.exe" in alert.reasons
    assert alert.entities["service"] == "UpdSvc"
    assert alert.entities["service_account"] == "LocalSystem"


def test_service_from_user_writable_folder_fires():
    alert = only(SuspiciousService().detect([service_4697(at=0, name="Updater", file_name="C:\\Users\\Public\\updater.exe")]))

    assert "uses a user-writable folder (users\\public)" in alert.reasons
    assert alert.entities["user"] == "LAB\\alice"


def test_ordinary_services_are_quiet():
    events = [
        service_7045(at=0, name="ContosoAgent", image_path='"C:\\Program Files\\Contoso\\agent.exe" -service'),
        service_7045(at=1, name="NetSvcs", image_path="C:\\Windows\\System32\\svchost.exe -k netsvcs"),
    ]

    assert SuspiciousService().detect(events) == []
