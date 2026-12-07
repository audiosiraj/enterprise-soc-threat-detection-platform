"""Builds tests/fixtures/scenario6_multi_stage.jsonl: a synthetic scenario 6 attack in OTRF format.

Run from detection-engine/ to rewrite the file:
    ..\\.venv\\Scripts\\python.exe tests\\scenario6_dataset.py
tests/test_correlation_scenario6.py fails when the file differs from what this script builds.

Everything is invented: documentation IP ranges (RFC 5737), the lab.local domain, made-up SIDs
and GUIDs. The encoded PowerShell only prints a line (no real payload). Times are UTC and Sysmon's
UtcTime equals TimeCreated, so the parser measures a clock offset of 0.

Story, on WS01 (2026-01-12, UTC):
  08:55 alice works normally (console logon, Notepad, Chrome)          -> no alerts
  09:00 6 failed logons for bob from 203.0.113.50 over WinRM           -> PY-AUTH-001
  09:02 bob logs on from the same address (session 0x5c6d7e)           -> PY-AUTH-003
  09:02 hidden PowerShell with an encoded command in that session      -> PY-PS-001
  09:02 schtasks creates a hidden SYSTEM task running a Temp script    -> PY-PERS-001
  09:03 the same PowerShell calls 203.0.113.80:443 every ~60 seconds   -> PY-NET-001, PY-NET-002
On WS02, three hours later, carol adds a Run key: an unrelated alert  -> PY-PERS-002
"""

import base64
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from xml.sax.saxutils import escape

DATASET_PATH = Path(__file__).parent / "fixtures" / "scenario6_multi_stage.jsonl"

T0 = datetime(2026, 1, 12, 9, 0, 0, tzinfo=timezone.utc)
WS01, WS02 = "WS01.lab.local", "WS02.lab.local"
WS01_IP = "10.10.20.21"
ATTACKER_IP, C2_IP, WEB_IP = "203.0.113.50", "203.0.113.80", "198.51.100.10"
DOMAIN, DOMAIN_SID = "LAB", "S-1-5-21-1000000001-1000000002-1000000003"
ALICE_SID, BOB_SID, CAROL_SID = DOMAIN_SID + "-1101", DOMAIN_SID + "-1102", DOMAIN_SID + "-1103"
BOB_SESSION, ALICE_SESSION, CAROL_SESSION = "0x5c6d7e", "0x4a1b2c", "0x6e7f80"

SYSTEM32 = "C:\\Windows\\System32\\"
POWERSHELL = SYSTEM32 + "WindowsPowerShell\\v1.0\\powershell.exe"
CHROME = "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"
TASK_SCRIPT = "C:\\Users\\bob\\AppData\\Local\\Temp\\u.ps1"
RUN_VALUE = "C:\\Users\\carol\\AppData\\Roaming\\SyncHelper\\synchelper.exe"


def guid(number: int) -> str:
    return f"{{5a6b7c8d-0006-0000-0000-{number:012d}}}"


SVCHOST_GUID, WSMPROV_GUID, PS_GUID, SCHTASKS_GUID = guid(1), guid(2), guid(3), guid(4)
EXPLORER_GUID, NOTEPAD_GUID, CHROME_GUID = guid(11), guid(12), guid(13)
CMD_GUID, REG_GUID = guid(21), guid(22)

SECURITY = {
    "SourceName": "Microsoft-Windows-Security-Auditing",
    "ProviderGuid": "{54849625-5478-4994-a5ba-3e3b0328c30d}",
    "Level": "0",
    "Channel": "Security",
}
SYSMON = {
    "SourceName": "Microsoft-Windows-Sysmon",
    "ProviderGuid": "{5770385f-c22a-43e0-bf4c-06f5698ffbd9}",
    "Level": "4",
    "Keywords": "0x8000000000000000",
    "Channel": "Microsoft-Windows-Sysmon/Operational",
}
AUDIT_SUCCESS, AUDIT_FAILURE = "0x8020000000000000", "0x8010000000000000"
# Task: the audit subcategory (Logon 12544, Other Object Access 12804, Security Group Management 13826).
SECURITY_TASKS = {4624: "12544", 4625: "12544", 4698: "12804", 4732: "13826"}


def encode(command: str) -> str:
    """What powershell -EncodedCommand expects: Base64 of the UTF-16LE bytes."""
    return base64.b64encode(command.encode("utf-16-le")).decode("ascii")


class Builder:
    """Collects records; every channel on every host numbers its own records from 1."""

    def __init__(self, t0: datetime = T0):
        self.t0 = t0  # the "seconds" given to add() count from here
        self.records: list[dict] = []
        self.next_record_id: dict[tuple[str, str], int] = {}

    def add(self, envelope: dict, host: str, seconds: float, event_id: int, **fields) -> None:
        moment = self.t0 + timedelta(seconds=seconds)
        key = (host, envelope["Channel"])
        self.next_record_id[key] = self.next_record_id.get(key, 0) + 1
        record = {
            **envelope,  # ** copies the envelope's keys into this new dict
            "Hostname": host,
            "TimeCreated": moment.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "@timestamp": moment.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "EventID": event_id,
            "EventRecordID": self.next_record_id[key],
        }
        if envelope is SECURITY:
            record["Task"] = SECURITY_TASKS[event_id]
            record["Keywords"] = AUDIT_FAILURE if event_id == 4625 else AUDIT_SUCCESS
        else:
            record["Task"] = str(event_id)
            record["RuleName"] = "-"
            record["UtcTime"] = moment.strftime("%Y-%m-%d %H:%M:%S.000")
        record.update(fields)
        self.records.append(record)

    # ------------------------------------------------------------ Security log

    def logon(self, host, seconds, user, user_sid, session, logon_type, ip, workstation, package):
        self.add(
            SECURITY, host, seconds, 4624,
            SubjectUserSid="S-1-5-18" if logon_type == 2 else "S-1-0-0",
            SubjectUserName=host.split(".")[0] + "$" if logon_type == 2 else "-",
            SubjectDomainName=DOMAIN if logon_type == 2 else "-",
            SubjectLogonId="0x3e7" if logon_type == 2 else "0x0",
            TargetUserSid=user_sid, TargetUserName=user, TargetDomainName=DOMAIN,
            TargetLogonId=session, LogonType=str(logon_type),
            LogonProcessName="User32" if logon_type == 2 else "NtLmSsp",
            AuthenticationPackageName=package, WorkstationName=workstation,
            ProcessId="0x0" if logon_type != 2 else "0x2f8",
            ProcessName="-" if logon_type != 2 else SYSTEM32 + "winlogon.exe",
            IpAddress=ip, IpPort="0" if ip == "127.0.0.1" else "49733",
        )

    def failed_logon(self, seconds, port):
        self.add(
            SECURITY, WS01, seconds, 4625,
            SubjectUserSid="S-1-0-0", SubjectUserName="-", SubjectDomainName="-", SubjectLogonId="0x0",
            TargetUserSid="S-1-0-0", TargetUserName="bob", TargetDomainName=DOMAIN,
            Status="0xc000006d", FailureReason="%%2313", SubStatus="0xc000006a", LogonType="3",
            LogonProcessName="NtLmSsp", AuthenticationPackageName="NTLM",
            WorkstationName="DESKTOP-7Q2X", ProcessId="0x0", ProcessName="-",
            IpAddress=ATTACKER_IP, IpPort=str(port),
        )

    # ------------------------------------------------------------ Sysmon

    def process(self, host, seconds, process_guid, pid, image, command_line, user, session,
                parent_guid, parent_pid, parent_image, parent_command_line, integrity="Medium",
                parent_user=None):
        self.add(
            SYSMON, host, seconds, 1,
            ProcessGuid=process_guid, ProcessId=str(pid), Image=image,
            OriginalFileName=image.rsplit("\\", 1)[-1], CommandLine=command_line,
            CurrentDirectory=SYSTEM32, User=f"{DOMAIN}\\{user}", LogonId=session,
            IntegrityLevel=integrity, Hashes="SHA256=" + f"{pid:064X}",
            ParentProcessGuid=parent_guid, ParentProcessId=str(parent_pid), ParentImage=parent_image,
            ParentCommandLine=parent_command_line, ParentUser=parent_user or f"{DOMAIN}\\{user}",
        )

    def connection(self, host, seconds, process_guid, pid, image, user, src_ip, src_port, dst_ip, dst_port):
        self.add(
            SYSMON, host, seconds, 3,
            ProcessGuid=process_guid, ProcessId=str(pid), Image=image, User=f"{DOMAIN}\\{user}",
            Protocol="tcp", Initiated="true", SourceIsIpv6="false", SourceIp=src_ip,
            SourceHostname=host, SourcePort=str(src_port), SourcePortName="-",
            DestinationIsIpv6="false", DestinationIp=dst_ip, DestinationHostname="-",
            DestinationPort=str(dst_port), DestinationPortName="https" if dst_port == 443 else "-",
        )

    def dns_query(self, host, seconds, process_guid, pid, image, user, name, answer):
        self.add(
            SYSMON, host, seconds, 22,
            ProcessGuid=process_guid, ProcessId=str(pid), QueryName=name, QueryStatus="0",
            QueryResults=f"::ffff:{answer};", Image=image, User=f"{DOMAIN}\\{user}",
        )


def task_content() -> str:
    """The TaskContent XML Windows writes into 4698 for the attacker's task."""
    return (
        '<?xml version="1.0" encoding="UTF-16"?>\n'
        '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">\n'
        "  <RegistrationInfo><Author>LAB\\bob</Author><URI>\\Updater</URI></RegistrationInfo>\n"
        "  <Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers>\n"
        '  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId>'
        "<RunLevel>HighestAvailable</RunLevel></Principal></Principals>\n"
        "  <Settings><Hidden>true</Hidden><Enabled>true</Enabled></Settings>\n"
        '  <Actions Context="Author"><Exec>\n'
        f"    <Command>{escape(POWERSHELL)}</Command>\n"
        f"    <Arguments>{escape('-NoProfile -File ' + TASK_SCRIPT)}</Arguments>\n"
        "  </Exec></Actions>\n"
        "</Task>"
    )


def build_records() -> list[dict]:
    b = Builder()
    explorer = "C:\\Windows\\explorer.exe"

    # 08:55 - 08:59, alice's normal morning on WS01: nothing here may raise an alert.
    b.logon(WS01, -300, "alice", ALICE_SID, ALICE_SESSION, 2, "127.0.0.1", "WS01", "Negotiate")
    b.process(WS01, -230, NOTEPAD_GUID, 6100, SYSTEM32 + "notepad.exe",
              f'"{SYSTEM32}notepad.exe" C:\\Users\\alice\\Documents\\notes.txt', "alice", ALICE_SESSION,
              EXPLORER_GUID, 4400, explorer, explorer)
    b.dns_query(WS01, -180, CHROME_GUID, 7200, CHROME, "alice", "www.example.com", WEB_IP)
    b.connection(WS01, -179, CHROME_GUID, 7200, CHROME, "alice", WS01_IP, 50010, WEB_IP, 443)
    b.connection(WS01, -30, CHROME_GUID, 7200, CHROME, "alice", WS01_IP, 50022, WEB_IP, 443)

    # 09:00:00 - 09:01:40, stage 1: password guessing for bob over the network.
    for attempt in range(6):
        b.failed_logon(20 * attempt, 49700 + attempt)

    # 09:02:10, stage 2: the guess works. WinRM starts wsmprovhost.exe in the new session.
    b.logon(WS01, 130, "bob", BOB_SID, BOB_SESSION, 3, ATTACKER_IP, "DESKTOP-7Q2X", "NTLM")
    b.process(WS01, 132, WSMPROV_GUID, 5300, SYSTEM32 + "wsmprovhost.exe",
              SYSTEM32 + "wsmprovhost.exe -Embedding", "bob", BOB_SESSION,
              SVCHOST_GUID, 900, SYSTEM32 + "svchost.exe", SYSTEM32 + "svchost.exe -k DcomLaunch -p",
              integrity="High", parent_user="NT AUTHORITY\\SYSTEM")

    # 09:02:20, stage 3: hidden PowerShell with an encoded (harmless) command.
    command = f"powershell.exe -nop -w hidden -enc {encode('Write-Output scenario-6-stage-3')}"
    b.process(WS01, 140, PS_GUID, 5400, POWERSHELL, command, "bob", BOB_SESSION,
              WSMPROV_GUID, 5300, SYSTEM32 + "wsmprovhost.exe", SYSTEM32 + "wsmprovhost.exe -Embedding",
              integrity="High")

    # 09:02:30, stage 4: schtasks (child of that PowerShell) registers a hidden SYSTEM task.
    b.process(WS01, 150, SCHTASKS_GUID, 5500, SYSTEM32 + "schtasks.exe",
              f'schtasks.exe /create /tn Updater /tr "powershell.exe -NoProfile -File {TASK_SCRIPT}" '
              "/sc onlogon /ru SYSTEM", "bob", BOB_SESSION,
              PS_GUID, 5400, POWERSHELL, command, integrity="High")
    b.add(
        SECURITY, WS01, 151, 4698,
        SubjectUserSid=BOB_SID, SubjectUserName="bob", SubjectDomainName=DOMAIN,
        SubjectLogonId=BOB_SESSION, TaskName="\\Updater", TaskContent=task_content(),
    )

    # 09:02:58 - 09:09:02, stage 5: the same PowerShell calls home every ~60 seconds.
    b.dns_query(WS01, 178, PS_GUID, 5400, POWERSHELL, "bob", "cdn.example.net", C2_IP)
    for number, seconds in enumerate((180, 240, 301, 360, 420, 482, 542)):
        b.connection(WS01, seconds, PS_GUID, 5400, POWERSHELL, "bob", WS01_IP, 50100 + number, C2_IP, 443)

    # 12:15 - 12:20 on WS02, unrelated: carol adds a Run key value (a separate incident).
    b.logon(WS02, 11700, "carol", CAROL_SID, CAROL_SESSION, 2, "127.0.0.1", "WS02", "Negotiate")
    run_key = "HKU\\" + CAROL_SID + "\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\SyncHelper"
    b.process(WS02, 12000, REG_GUID, 8100, SYSTEM32 + "reg.exe",
              f'reg add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v SyncHelper /d "{RUN_VALUE}" /f',
              "carol", CAROL_SESSION, CMD_GUID, 8000, SYSTEM32 + "cmd.exe", SYSTEM32 + "cmd.exe")
    b.add(
        SYSMON, WS02, 12001, 13,
        EventType="SetValue", ProcessGuid=REG_GUID, ProcessId="8100", Image=SYSTEM32 + "reg.exe",
        TargetObject=run_key, Details=RUN_VALUE, User=f"{DOMAIN}\\carol",
    )
    return b.records


def render() -> str:
    # separators without spaces: the compact style of the OTRF files
    return "".join(json.dumps(record, separators=(",", ":")) + "\n" for record in build_records())


if __name__ == "__main__":
    DATASET_PATH.write_text(render(), encoding="utf-8", newline="\n")
    print(f"wrote {DATASET_PATH}")
