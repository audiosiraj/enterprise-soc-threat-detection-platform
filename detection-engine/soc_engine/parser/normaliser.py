"""Map RawEvents to the common NormalisedEvent schema.

Key idea: a Windows field name does not mean the same thing in every event. TargetUserName is
the account logging on in 4624, but the *group* in 4732. So the field mapping is chosen per log
source and Event ID, from the tables below. Unmapped events still keep all their fields in
event_data.
"""

from collections.abc import Iterator
from pathlib import Path

from soc_engine.parser.readers import read_events
from soc_engine.parser.schema import NormalisedEvent, RawEvent
from soc_engine.parser.values import (
    clean,
    normalise_guid,
    normalise_ip,
    normalise_logon_id,
    normalise_sid,
    parse_hashes,
    split_domain_user,
    to_int,
)

SOURCES_BY_CHANNEL = {
    "Security": "security",
    "Microsoft-Windows-Sysmon/Operational": "sysmon",
    "Microsoft-Windows-PowerShell/Operational": "powershell",
    "Windows PowerShell": "powershell",
    "System": "system",
    "Microsoft-Windows-TaskScheduler/Operational": "taskscheduler",
}

# Short action labels per source and Event ID. Anything not listed gets action=None.
ACTIONS = {
    "security": {
        1102: "audit_log_cleared",
        4624: "logon_success",
        4625: "logon_failed",
        4634: "logoff",
        4648: "logon_explicit_credentials",
        4672: "special_privileges_assigned",
        4688: "process_created",
        4689: "process_exited",
        4697: "service_installed",
        4698: "scheduled_task_created",
        4699: "scheduled_task_deleted",
        4700: "scheduled_task_enabled",
        4701: "scheduled_task_disabled",
        4702: "scheduled_task_updated",
        4720: "user_created",
        4722: "user_enabled",
        4724: "password_reset",
        4725: "user_disabled",
        4726: "user_deleted",
        4728: "group_member_added",
        4729: "group_member_removed",
        4732: "group_member_added",
        4733: "group_member_removed",
        4738: "user_changed",
        4740: "user_locked_out",
        4756: "group_member_added",
        4757: "group_member_removed",
        4776: "credential_validation",
        4798: "group_membership_enumerated",
    },
    "sysmon": {
        1: "process_created",
        3: "network_connection",
        5: "process_terminated",
        7: "image_loaded",
        8: "remote_thread_created",
        10: "process_accessed",
        11: "file_created",
        12: "registry_key_created_or_deleted",
        13: "registry_value_set",
        22: "dns_query",
    },
    "powershell": {
        4103: "powershell_module_logging",
        4104: "powershell_script_block",
    },
    "system": {
        104: "event_log_cleared",
        7045: "service_installed",
    },
}

# ---- Field maps: normalised field name -> Windows field name

# Most Security events say who acted in these four "Subject" fields.
SECURITY_SUBJECT = {
    "subject_user": "SubjectUserName",
    "subject_domain": "SubjectDomainName",
    "subject_sid": "SubjectUserSid",
    "subject_logon_id": "SubjectLogonId",
}

# 4625 (failed logon). In logon events the "Target" is the account logging on.
LOGON = {
    "target_user": "TargetUserName",
    "target_domain": "TargetDomainName",
    "target_sid": "TargetUserSid",
    "logon_type": "LogonType",
    "src_ip": "IpAddress",
    "src_port": "IpPort",
    "src_host": "WorkstationName",
    "process_id": "ProcessId",
    "process_image": "ProcessName",
}

# 4624 (successful logon) also creates a logon session; later events quote its ID.
LOGON_SUCCESS = dict(LOGON)
LOGON_SUCCESS["target_logon_id"] = "TargetLogonId"

# 4688: the new process, and the process that created it.
PROCESS_CREATION = {
    "process_id": "NewProcessId",
    "process_image": "NewProcessName",
    "command_line": "CommandLine",
    "parent_process_id": "ProcessId",
    "parent_image": "ParentProcessName",
    "target_user": "TargetUserName",
    "target_domain": "TargetDomainName",
    "target_sid": "TargetUserSid",
    "target_logon_id": "TargetLogonId",
}

# 4720/4722/4724/4725/4726/4738: the account that was created or changed.
ACCOUNT_CHANGE = {
    "target_user": "TargetUserName",
    "target_domain": "TargetDomainName",
    "target_sid": "TargetSid",
}

# 4728/4729, 4732/4733, 4756/4757: careful, here TargetUserName is the GROUP, not a user.
GROUP_CHANGE = {
    "target_user": "MemberName",
    "target_sid": "MemberSid",
    "group_name": "TargetUserName",
    "group_sid": "TargetSid",
}

SECURITY_FIELDS = {
    4624: LOGON_SUCCESS,
    4625: LOGON,
    4688: PROCESS_CREATION,
    4720: ACCOUNT_CHANGE,
    4722: ACCOUNT_CHANGE,
    4724: ACCOUNT_CHANGE,
    4725: ACCOUNT_CHANGE,
    4726: ACCOUNT_CHANGE,
    4738: ACCOUNT_CHANGE,
    4728: GROUP_CHANGE,
    4729: GROUP_CHANGE,
    4732: GROUP_CHANGE,
    4733: GROUP_CHANGE,
    4756: GROUP_CHANGE,
    4757: GROUP_CHANGE,
}

# Most Sysmon events name the acting process this way.
SYSMON_PROCESS = {
    "process_guid": "ProcessGuid",
    "process_id": "ProcessId",
    "process_image": "Image",
}

SYSMON_FIELDS = {
    1: {  # process creation
        "command_line": "CommandLine",
        "parent_process_guid": "ParentProcessGuid",
        "parent_process_id": "ParentProcessId",
        "parent_image": "ParentImage",
        "parent_command_line": "ParentCommandLine",
        "subject_logon_id": "LogonId",
        "hashes": "Hashes",
    },
    3: {  # network connection
        "protocol": "Protocol",
        "src_ip": "SourceIp",
        "src_port": "SourcePort",
        "src_host": "SourceHostname",
        "dst_ip": "DestinationIp",
        "dst_port": "DestinationPort",
        "dst_host": "DestinationHostname",
    },
}

# How to clean each normalised field. Fields not listed are just cleaned ("-" -> None).
CONVERTERS = {
    "subject_sid": normalise_sid,
    "target_sid": normalise_sid,
    "group_sid": normalise_sid,
    "subject_logon_id": normalise_logon_id,
    "target_logon_id": normalise_logon_id,
    "logon_type": to_int,
    "src_ip": normalise_ip,
    "dst_ip": normalise_ip,
    "src_port": to_int,
    "dst_port": to_int,
    "process_id": to_int,
    "parent_process_id": to_int,
    "process_guid": normalise_guid,
    "parent_process_guid": normalise_guid,
    "hashes": parse_hashes,
}


def field_map(source: str, event_id: int) -> dict[str, str]:
    """Which Windows field feeds which normalised field, for this kind of event."""
    if source == "security":
        mapping = dict(SECURITY_SUBJECT)
        mapping.update(SECURITY_FIELDS.get(event_id, {}))
        return mapping
    if source == "sysmon":
        mapping = dict(SYSMON_PROCESS)
        mapping.update(SYSMON_FIELDS.get(event_id, {}))
        return mapping
    return {}


def normalise(raw: RawEvent) -> NormalisedEvent:
    """Convert one RawEvent into a NormalisedEvent."""
    source = SOURCES_BY_CHANNEL.get(raw.channel or "", "other")
    fields = {}
    for name, windows_name in field_map(source, raw.event_id).items():
        converter = CONVERTERS.get(name, clean)
        fields[name] = converter(raw.event_data.get(windows_name))

    if source == "sysmon":
        # Sysmon writes the account as "DOMAIN\user" in one "User" field.
        domain, user = split_domain_user(raw.event_data.get("User"))
        fields["subject_domain"] = domain
        fields["subject_user"] = user

    return NormalisedEvent(
        timestamp_utc=raw.timestamp_utc,
        host=clean(raw.host),
        source=source,
        channel=raw.channel,
        provider=raw.provider,
        event_id=raw.event_id,
        record_id=raw.record_id,
        action=ACTIONS.get(source, {}).get(raw.event_id),
        event_data=dict(raw.event_data),
        raw_ref=raw.raw_ref,
        **fields,  # "**" passes each dict entry as a keyword argument
    )


def parse_file(path: str | Path) -> Iterator[NormalisedEvent]:
    """Read any supported file and yield normalised events."""
    for raw in read_events(path):
        yield normalise(raw)
