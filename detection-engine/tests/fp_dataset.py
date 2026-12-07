"""Builds the Phase 8 false-positive fixtures, in OTRF format like scenario 6:
    tests/fixtures/fp_baseline_week.jsonl  a known-good working week, Mon 2 to Fri 6 November 2026
    tests/fixtures/fp_review_day.jsonl     the Monday after: false positives, and one real oddity

Run from detection-engine/ to rewrite both files:
    ..\\.venv\\Scripts\\python.exe tests\\fp_dataset.py
tests/test_falsepositives.py fails when the files differ from what this script builds.

Everything is invented: the lab.local domain, 10.10.40.x addresses, made-up SIDs and GUIDs, and
198.51.100.77 from a documentation range (RFC 5737). Times are UTC.

Every weekday   dave, erin and frank map a drive on FS01 from WS11, WS12 and WS13. At 10:00 the
                IT inventory agent starts hidden PowerShell with a policy bypass on each
                workstation and uploads to INV01 (10.10.40.30): PY-PS-001 and PY-NET-002 fire
                every time, so they are the rules to tune.
Monday 9 Nov    08:40 WS13 still holds frank's old password: 6 failures, then
                      frank types the new one                                -> PY-AUTH-001, PY-AUTH-003
                10:00 the agent runs again; on WS11 its PowerShell ALSO calls
                      198.51.100.77, never seen before                       -> PY-PS-001, PY-NET-002 (x3)
                11:00 itadmin adds erin to Administrators on WS12 (approved) -> PY-ACCT-001
                13:00 the approved scanner SCAN01 (10.10.40.5) scans FS01   -> PY-NET-003
"""

import json
from datetime import datetime, timedelta, timezone
from itertools import count
from pathlib import Path

from scenario6_dataset import DOMAIN, DOMAIN_SID, POWERSHELL, SECURITY, SYSMON, SYSTEM32, Builder

FIXTURES_DIR = Path(__file__).parent / "fixtures"
BASELINE_PATH = FIXTURES_DIR / "fp_baseline_week.jsonl"
REVIEW_PATH = FIXTURES_DIR / "fp_review_day.jsonl"

T0 = datetime(2026, 11, 2, 0, 0, 0, tzinfo=timezone.utc)  # Monday 2 November 2026, 00:00 UTC
HOUR, DAY = 3600, 86400
BASELINE_DAYS = (0, 1, 2, 3, 4)  # Monday to Friday
REVIEW_DAY = 7  # the next Monday

FS01, FS01_IP = "FS01.lab.local", "10.10.40.20"
WS11, WS12, WS13 = "WS11.lab.local", "WS12.lab.local", "WS13.lab.local"
SCANNER_IP, INVENTORY_IP, JUMP_HOST_IP = "10.10.40.5", "10.10.40.30", "10.10.40.50"
NEW_DESTINATION = "198.51.100.77"
# (workstation, user, SID, IP address)
STAFF = (
    (WS11, "dave", DOMAIN_SID + "-1104", "10.10.40.11"),
    (WS12, "erin", DOMAIN_SID + "-1105", "10.10.40.12"),
    (WS13, "frank", DOMAIN_SID + "-1106", "10.10.40.13"),
)
ERIN_SID, ITADMIN_SID, ITADMIN_SESSION = STAFF[1][2], DOMAIN_SID + "-1107", "0x9a0b1c"
SYSTEM_USER = "NT AUTHORITY\\SYSTEM"
AGENT = "C:\\Program Files\\LabInventory\\agent.exe"
AGENT_COMMAND = (
    "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden "
    '-File "C:\\Program Files\\LabInventory\\collect.ps1"'
)
# The ports FS01 answers on, and the program Sysmon names for each incoming connection.
FS01_PORTS = {
    135: "svchost.exe", 139: "System", 445: "System", 3389: "svchost.exe", 5985: "System",
    5986: "System", 47001: "System", 49664: "lsass.exe", 49665: "wininit.exe", 49666: "svchost.exe",
    49667: "svchost.exe", 49668: "spoolsv.exe", 49669: "services.exe", 49670: "svchost.exe",
    49671: "lsass.exe", 49672: "svchost.exe",
}


def guid(number: int) -> str:
    return f"{{7b8c9d0e-0008-0000-0000-{number:012d}}}"


class Story:
    """The fixture's events, added in time order. Counters give each process and session its own ID."""

    def __init__(self):
        self.b = Builder(T0)
        self.processes = count(1)
        self.sessions = count(0x7A0001)

    def mapped_drive(self, seconds, host, user, sid, ip):
        session = f"0x{next(self.sessions):x}"
        self.b.logon(FS01, seconds, user, sid, session, 3, ip, host.split(".")[0], "Kerberos")

    def old_password_failure(self, seconds):
        self.b.add(
            SECURITY, FS01, seconds, 4625,
            SubjectUserSid="S-1-0-0", SubjectUserName="-", SubjectDomainName="-", SubjectLogonId="0x0",
            TargetUserSid="S-1-0-0", TargetUserName="frank", TargetDomainName=DOMAIN,
            Status="0xc000006d", FailureReason="%%2313", SubStatus="0xc000006a", LogonType="3",
            LogonProcessName="NtLmSsp", AuthenticationPackageName="NTLM", WorkstationName="WS13",
            ProcessId="0x0", ProcessName="-", IpAddress=STAFF[2][3], IpPort=str(50200 + seconds % 100),
        )

    def agent_run(self, seconds, host, ip, extra_destination=None):
        number = next(self.processes)
        process_guid, pid = guid(number), str(6000 + number)
        self.b.add(
            SYSMON, host, seconds, 1,
            ProcessGuid=process_guid, ProcessId=pid, Image=POWERSHELL, OriginalFileName="PowerShell.EXE",
            CommandLine=AGENT_COMMAND, CurrentDirectory=SYSTEM32, User=SYSTEM_USER, LogonId="0x3e7",
            IntegrityLevel="System", ParentProcessGuid=guid(900 + number), ParentProcessId="3100",
            ParentImage=AGENT, ParentCommandLine=f'"{AGENT}" --scheduled', ParentUser=SYSTEM_USER,
        )
        destinations = [INVENTORY_IP] + ([extra_destination] if extra_destination else [])
        for offset, destination in enumerate(destinations):
            self.b.add(
                SYSMON, host, seconds + 5 + 4 * offset, 3,
                ProcessGuid=process_guid, ProcessId=pid, Image=POWERSHELL, User=SYSTEM_USER,
                Protocol="tcp", Initiated="true", SourceIsIpv6="false", SourceIp=ip,
                SourceHostname=host, SourcePort=str(51000 + number * 2 + offset), SourcePortName="-",
                DestinationIsIpv6="false", DestinationIp=destination, DestinationHostname="-",
                DestinationPort="443", DestinationPortName="https",
            )

    def admin_change(self, seconds):
        self.b.logon(WS12, seconds - 120, "itadmin", ITADMIN_SID, ITADMIN_SESSION, 10, JUMP_HOST_IP,
                     "JUMP01", "Negotiate")
        self.b.add(
            SECURITY, WS12, seconds, 4732,
            MemberName="-", MemberSid=ERIN_SID, TargetUserName="Administrators", TargetDomainName="Builtin",
            TargetSid="S-1-5-32-544", SubjectUserSid=ITADMIN_SID, SubjectUserName="itadmin",
            SubjectDomainName=DOMAIN, SubjectLogonId=ITADMIN_SESSION, PrivilegeList="-",
        )

    def scan(self, seconds):
        for number, (port, program) in enumerate(FS01_PORTS.items()):
            image = program if program == "System" else SYSTEM32 + program
            self.b.add(
                SYSMON, FS01, seconds + 2 * number, 3,
                ProcessGuid=guid(800 + number), ProcessId=str(4 if program == "System" else 700 + number),
                Image=image, User=SYSTEM_USER, Protocol="tcp", Initiated="false",
                SourceIsIpv6="false", SourceIp=SCANNER_IP, SourceHostname="SCAN01.lab.local",
                SourcePort=str(40000 + number), SourcePortName="-", DestinationIsIpv6="false",
                DestinationIp=FS01_IP, DestinationHostname=FS01, DestinationPort=str(port),
                DestinationPortName="-",
            )


def build_records() -> list[dict]:
    story = Story()
    for day in BASELINE_DAYS:
        start = day * DAY
        for number, (host, user, sid, ip) in enumerate(STAFF):
            story.mapped_drive(start + 8 * HOUR + 30 * 60 + 90 * number, host, user, sid, ip)
        for number, (host, _, _, ip) in enumerate(STAFF):
            story.agent_run(start + 10 * HOUR + 60 * number, host, ip)

    start = REVIEW_DAY * DAY
    for number, (host, user, sid, ip) in enumerate(STAFF[:2]):  # dave and erin, as every day
        story.mapped_drive(start + 8 * HOUR + 30 * 60 + 90 * number, host, user, sid, ip)
    for attempt in range(6):  # WS13 retries frank's old password for the mapped drive
        story.old_password_failure(start + 8 * HOUR + 40 * 60 + 25 * attempt)
    story.mapped_drive(start + 8 * HOUR + 47 * 60, *STAFF[2])  # frank types the new password
    for number, (host, _, _, ip) in enumerate(STAFF):
        extra = NEW_DESTINATION if host == WS11 else None
        story.agent_run(start + 10 * HOUR + 60 * number, host, ip, extra)
    story.admin_change(start + 11 * HOUR)
    story.scan(start + 13 * HOUR)
    return story.b.records


def render() -> tuple[str, str]:
    """(baseline week, review day) as OTRF JSON lines."""
    cut = (T0 + timedelta(days=REVIEW_DAY)).strftime("%Y-%m-%d")  # records from this day on are the review day
    week, day = [], []
    for record in build_records():
        line = json.dumps(record, separators=(",", ":")) + "\n"
        (day if record["@timestamp"] >= cut else week).append(line)
    return "".join(week), "".join(day)


if __name__ == "__main__":
    week_text, day_text = render()
    BASELINE_PATH.write_text(week_text, encoding="utf-8", newline="\n")
    REVIEW_PATH.write_text(day_text, encoding="utf-8", newline="\n")
    print(f"wrote {BASELINE_PATH} and {REVIEW_PATH}")
