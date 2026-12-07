"""Builders for realistic synthetic events, used by the rule tests.

Each builder fills in the Windows field names a real log uses and passes them through the real
normaliser, so the rules see exactly what the parser would give them. Every name, SID and
address is made up: the lab.local domain, 10.x lab addresses, and documentation ranges
(203.0.113.0/24, 198.51.100.0/24) as stand-ins for internet addresses.
"""

import base64
import ntpath
from datetime import datetime, timedelta, timezone
from itertools import count
from xml.sax.saxutils import escape

from soc_engine.parser import NormalisedEvent, RawEvent, normalise

T0 = datetime(2026, 1, 5, 9, 0, 0, tzinfo=timezone.utc)  # "at" seconds count from here
HOST = "WS01.lab.local"
DOMAIN = "LAB"
DOMAIN_SID = "S-1-5-21-1000000001-1000000002-1000000003"
ALICE_SID = DOMAIN_SID + "-1101"
BOB_SID = DOMAIN_SID + "-1102"
SYSTEM_SID = "S-1-5-18"
ATTACKER_IP = "203.0.113.50"
C2_IP = "203.0.113.80"
WORKSTATION_IP = "10.10.10.20"

POWERSHELL = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
CMD = "C:\\Windows\\System32\\cmd.exe"
EXPLORER = "C:\\Windows\\explorer.exe"
REG = "C:\\Windows\\System32\\reg.exe"
PS_GUID = "{4a1b2c3d-0001-0002-0003-000000000001}"
OTHER_GUID = "{4a1b2c3d-0001-0002-0003-000000000002}"

CHANNELS = {
    "security": ("Security", "Microsoft-Windows-Security-Auditing"),
    "sysmon": ("Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-Sysmon"),
    "powershell": ("Microsoft-Windows-PowerShell/Operational", "Microsoft-Windows-PowerShell"),
    "system": ("System", "Service Control Manager"),
}

_record_ids = count(1)  # itertools.count gives 1, 2, 3, ...: every event gets its own record ID


def event(source: str, event_id: int, at: float = 0, host: str = HOST, **fields) -> NormalisedEvent:
    """One event `at` seconds after T0. **fields collects the Windows field names and values."""
    channel, provider = CHANNELS[source]
    record_id = next(_record_ids)
    raw = RawEvent(
        timestamp_utc=T0 + timedelta(seconds=at),
        channel=channel,
        provider=provider,
        event_id=event_id,
        record_id=record_id,
        host=host,
        event_data={name: str(value) for name, value in fields.items()},
        raw_ref=f"synthetic.evtx#EventRecordID={record_id}",
    )
    return normalise(raw)


def only(items: list):
    """The single item of a list; fails the test if there are none or several."""
    assert len(items) == 1, f"expected exactly one, got {len(items)}: {items}"
    return items[0]


def encode(command: str) -> str:
    """What powershell -EncodedCommand expects: Base64 of the UTF-16LE bytes."""
    return base64.b64encode(command.encode("utf-16-le")).decode("ascii")


# ---------------------------------------------------------------- logons


def failed_logon(at, user="bob", src_ip=ATTACKER_IP, logon_type=3, sub_status="0xc000006a",
                 domain=DOMAIN, workstation="-", host=HOST):
    return event(
        "security", 4625, at, host,
        SubjectUserSid="S-1-0-0", SubjectUserName="-", SubjectDomainName="-", SubjectLogonId="0x0",
        TargetUserSid="S-1-0-0", TargetUserName=user, TargetDomainName=domain,
        Status="0xc000006d", SubStatus=sub_status, LogonType=logon_type,
        LogonProcessName="NtLmSsp", AuthenticationPackageName="NTLM", WorkstationName=workstation,
        ProcessId="0x0", ProcessName="-", IpAddress=src_ip, IpPort="49152",
    )


def logon(at, user="bob", src_ip=ATTACKER_IP, logon_type=3, logon_id="0x5c6d7e", domain=DOMAIN,
          user_sid=BOB_SID, host=HOST):
    return event(
        "security", 4624, at, host,
        SubjectUserSid="S-1-0-0", SubjectUserName="-", SubjectDomainName="-", SubjectLogonId="0x0",
        TargetUserSid=user_sid, TargetUserName=user, TargetDomainName=domain,
        TargetLogonId=logon_id, LogonType=logon_type, LogonProcessName="NtLmSsp",
        AuthenticationPackageName="NTLM", WorkstationName="-", ProcessId="0x0", ProcessName="-",
        IpAddress=src_ip, IpPort="49153",
    )


# ---------------------------------------------------------------- processes and PowerShell


def process(at, image, command_line, parent_image=EXPLORER, user="alice", pid=4242, guid=PS_GUID,
            logon_id="0x4a1b2c", original_file_name=None, host=HOST):
    """Sysmon 1, process creation."""
    return event(
        "sysmon", 1, at, host,
        ProcessGuid=guid, ProcessId=pid, Image=image,
        OriginalFileName=original_file_name or ntpath.basename(image), CommandLine=command_line,
        User=f"{DOMAIN}\\{user}", LogonId=logon_id,
        ParentProcessGuid="{4a1b2c3d-0001-0002-0003-000000000000}", ParentProcessId=1000,
        ParentImage=parent_image, ParentCommandLine=parent_image,
    )


def process_4688(at, image, command_line, parent_image=EXPLORER, user="alice", pid=4242,
                 logon_id="0x4a1b2c", host=HOST):
    """Security 4688, process creation (Windows writes the new process ID in hex)."""
    return event(
        "security", 4688, at, host,
        SubjectUserSid=ALICE_SID, SubjectUserName=user, SubjectDomainName=DOMAIN,
        SubjectLogonId=logon_id, NewProcessId=hex(pid), NewProcessName=image,
        TokenElevationType="%%1938", ProcessId="0x3e8", CommandLine=command_line,
        TargetUserSid="S-1-0-0", TargetUserName="-", TargetDomainName="-", TargetLogonId="0x0",
        ParentProcessName=parent_image, MandatoryLabel="S-1-16-8192",
    )


def script_block(at, text, path="", host=HOST):
    """PowerShell 4104, script block logging."""
    return event(
        "powershell", 4104, at, host,
        MessageNumber=1, MessageTotal=1, ScriptBlockText=text,
        ScriptBlockId="{6f1c3b2a-0000-0000-0000-000000000001}", Path=path,
    )


# ---------------------------------------------------------------- persistence


def task_xml(command, arguments="", user_id=ALICE_SID, hidden=False):
    """A task definition shaped like the TaskContent XML Windows writes into 4698.

    The LogonTrigger carries its own UserId, as real ones do; parsers must not mistake it for
    the account the task runs as.
    """
    return (
        '<?xml version="1.0" encoding="UTF-16"?>\n'
        '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">\n'
        "  <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>LAB\\alice</UserId>"
        "</LogonTrigger></Triggers>\n"
        f'  <Principals><Principal id="Author"><UserId>{user_id}</UserId></Principal></Principals>\n'
        f"  <Settings><Hidden>{'true' if hidden else 'false'}</Hidden></Settings>\n"
        '  <Actions Context="Author"><Exec>\n'
        f"    <Command>{escape(command)}</Command>\n"  # escape turns & < > into &amp; &lt; &gt;
        f"    <Arguments>{escape(arguments)}</Arguments>\n"
        "  </Exec></Actions>\n"
        "</Task>"
    )


def task_created(at, name, xml, user="alice", user_sid=ALICE_SID, logon_id="0x4a1b2c", host=HOST):
    """Security 4698, scheduled task created."""
    return event(
        "security", 4698, at, host,
        SubjectUserSid=user_sid, SubjectUserName=user, SubjectDomainName=DOMAIN,
        SubjectLogonId=logon_id, TaskName=name, TaskContent=xml,
    )


def registry_set(at, target_object, details, image=REG, host=HOST):
    """Sysmon 13, registry value set."""
    return event(
        "sysmon", 13, at, host,
        EventType="SetValue", ProcessGuid=OTHER_GUID, ProcessId=5150, Image=image,
        TargetObject=target_object, Details=details, User=f"{DOMAIN}\\alice",
    )


def file_created(at, path, image=CMD, host=HOST):
    """Sysmon 11, file created."""
    return event(
        "sysmon", 11, at, host,
        ProcessGuid=OTHER_GUID, ProcessId=5151, Image=image, TargetFilename=path,
        User=f"{DOMAIN}\\alice",
    )


def service_7045(at, name, image_path, account="LocalSystem", host=HOST):
    """System 7045, a service was installed."""
    return event(
        "system", 7045, at, host,
        ServiceName=name, ImagePath=image_path, ServiceType="user mode service",
        StartType="demand start", AccountName=account,
    )


def service_4697(at, name, file_name, host=HOST):
    """Security 4697, a service was installed in the system."""
    return event(
        "security", 4697, at, host,
        SubjectUserSid=ALICE_SID, SubjectUserName="alice", SubjectDomainName=DOMAIN,
        SubjectLogonId="0x4a1b2c", ServiceName=name, ServiceFileName=file_name,
        ServiceType="0x10", ServiceStartType="3", ServiceAccount="LocalSystem",
    )


# ---------------------------------------------------------------- network


def connection(at, dst_ip, dst_port, image=POWERSHELL, guid=PS_GUID, pid=4242,
               src_ip=WORKSTATION_IP, src_port=50000, initiated=True, host=HOST):
    """Sysmon 3, network connection."""
    return event(
        "sysmon", 3, at, host,
        ProcessGuid=guid, ProcessId=pid, Image=image, User=f"{DOMAIN}\\alice", Protocol="tcp",
        Initiated="true" if initiated else "false", SourceIp=src_ip, SourceHostname=host,
        SourcePort=src_port, DestinationIp=dst_ip, DestinationHostname="-",
        DestinationPort=dst_port,
    )


def dns_query(at, name, image=POWERSHELL, guid=PS_GUID, pid=4242, host=HOST):
    """Sysmon 22, DNS query."""
    return event(
        "sysmon", 22, at, host,
        ProcessGuid=guid, ProcessId=pid, QueryName=name, QueryStatus="0",
        QueryResults="type:  1 203.0.113.80;", Image=image, User=f"{DOMAIN}\\alice",
    )


# ---------------------------------------------------------------- accounts and groups


def user_created(at, user, sid, domain="WS01", host=HOST):
    """Security 4720; a local account's domain is the computer's short name."""
    return event(
        "security", 4720, at, host,
        TargetUserName=user, TargetDomainName=domain, TargetSid=sid, SubjectUserSid=ALICE_SID,
        SubjectUserName="alice", SubjectDomainName=DOMAIN, SubjectLogonId="0x4a1b2c",
        SamAccountName=user,
    )


def group_change(at, member_sid, group_sid="S-1-5-32-544", group_name="Administrators",
                 event_id=4732, group_domain="Builtin", member_name="-", host=HOST):
    """4728/4732/4756 (member added) or 4729/4733/4757 (removed). Note: TargetUserName is the GROUP."""
    return event(
        "security", event_id, at, host,
        MemberName=member_name, MemberSid=member_sid, TargetUserName=group_name,
        TargetDomainName=group_domain, TargetSid=group_sid, SubjectUserSid=ALICE_SID,
        SubjectUserName="alice", SubjectDomainName=DOMAIN, SubjectLogonId="0x4a1b2c",
        PrivilegeList="-",
    )
