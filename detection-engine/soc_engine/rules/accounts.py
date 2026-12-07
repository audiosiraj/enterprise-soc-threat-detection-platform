"""Scenario 5, account and privilege monitoring: members added to privileged groups, and new
accounts that are made privileged straight away.

Groups are recognised by SID, not by name: names are translated ("Administrateurs" on a
French system) and can be faked; well-known SIDs and RIDs cannot.
"""

import re
from collections.abc import Sequence
from datetime import timedelta

from soc_engine.parser import NormalisedEvent
from soc_engine.rules.base import Alert, Rule
from soc_engine.rules.helpers import account_scope, by_time, format_duration, is_event, join_account

# Built-in groups (same SID on every Windows machine): name and starting severity.
PRIVILEGED_BUILTIN_GROUPS = {
    "S-1-5-32-544": ("Administrators", "high"),
    "S-1-5-32-548": ("Account Operators", "high"),
    "S-1-5-32-549": ("Server Operators", "high"),
    "S-1-5-32-550": ("Print Operators", "medium"),
    "S-1-5-32-551": ("Backup Operators", "high"),
    "S-1-5-32-555": ("Remote Desktop Users", "medium"),
    "S-1-5-32-578": ("Hyper-V Administrators", "high"),
    "S-1-5-32-580": ("Remote Management Users", "medium"),
}
# Domain groups: the SID is the domain's SID plus a fixed RID (the last number).
PRIVILEGED_DOMAIN_RIDS = {
    "512": ("Domain Admins", "high"),
    "518": ("Schema Admins", "high"),
    "519": ("Enterprise Admins", "high"),
    "520": ("Group Policy Creator Owners", "high"),
}
DOMAIN_SID = re.compile(r"^S-1-5-21-\d+-\d+-\d+-(\d+)$", re.IGNORECASE)

# Members that should never be in a privileged group: service identities and broad groups.
NOTABLE_MEMBERS = {
    "S-1-1-0": "Everyone",
    "S-1-5-7": "ANONYMOUS LOGON",
    "S-1-5-11": "Authenticated Users",
    "S-1-5-18": "SYSTEM",
    "S-1-5-19": "LOCAL SERVICE",
    "S-1-5-20": "NETWORK SERVICE",
    "S-1-5-32-545": "Users",
}
GROUP_ADD_EVENTS = (4728, 4732, 4756)  # global, local (domain local), universal group


def privileged_group(sid: str | None) -> tuple[str, str] | None:
    """(group name, severity) for a privileged group SID, else None."""
    sid = (sid or "").upper()
    if sid in PRIVILEGED_BUILTIN_GROUPS:
        return PRIVILEGED_BUILTIN_GROUPS[sid]
    match = DOMAIN_SID.match(sid)
    if match and match.group(1) in PRIVILEGED_DOMAIN_RIDS:
        return PRIVILEGED_DOMAIN_RIDS[match.group(1)]
    return None


def member_note(sid: str | None) -> str | None:
    """Why this member is especially alarming, or None."""
    sid = (sid or "").upper()
    if sid in NOTABLE_MEMBERS:
        return f"member is {NOTABLE_MEMBERS[sid]}, a well-known identity that never needs admin rights"
    if DOMAIN_SID.match(sid) and sid.endswith("-501"):
        return "member is the built-in Guest account (RID 501)"
    return None


def describe_member(event: NormalisedEvent) -> str:
    sid = (event.target_sid or "").upper()
    return event.target_user or NOTABLE_MEMBERS.get(sid) or event.target_sid or "unknown member"


class PrivilegedGroupMemberAdded(Rule):
    rule_id = "PY-ACCT-001"
    name = "Member added to a privileged group"
    scenario = "5 Account and privilege monitoring"
    data_source = "Windows Security log: Audit Security Group Management (Success)"
    event_ids = "Security 4728, 4732, 4756"
    condition = (
        "A member is added to a privileged group, recognised by SID: Administrators, Account/"
        "Server/Backup/Print Operators, Remote Desktop Users, Hyper-V Administrators, Remote "
        "Management Users, or the domain groups Domain Admins (RID 512), Schema Admins (518), "
        "Enterprise Admins (519), Group Policy Creator Owners (520). Severity: high (medium for "
        "Print Operators, Remote Desktop and Remote Management Users); critical when the "
        "member is the Guest account, a service identity or a broad group such as Everyone."
    )
    threshold = "None: one matching event is enough"
    tactic = "Privilege Escalation"
    mitre = ("T1098",)
    base_severity = "high"
    base_confidence = "medium"
    expected_result = (
        "One alert per membership change, naming the group, the member SID and who made the change."
    )
    false_positives = (
        "Helpdesk and IT staff add people to admin and remote-access groups as part of their job. "
        "Check for a change ticket, whether the actor is an IT account and whether the change "
        "was reverted."
    )
    limitations = (
        "Nested membership (a group added inside a privileged group) is reported, but the "
        "nested group's members are not expanded. Privileged groups with variable SIDs "
        "(DnsAdmins, custom admin groups) need an organisation-specific list."
    )
    tests = (
        "test_rules_accounts.py::test_member_added_to_administrators_fires_high",
        "test_rules_accounts.py::test_guest_service_or_broad_identity_added_is_critical",
        "test_rules_accounts.py::test_domain_admins_found_by_rid",
        "test_rules_accounts.py::test_non_privileged_groups_and_removals_are_quiet",
        "test_rules_public_datasets.py::test_real_guest_and_network_service_admin_adds_are_critical",
    )

    def detect(self, events: Sequence[NormalisedEvent]) -> list[Alert]:
        alerts = []
        for event in events:
            if not is_event(event, "security", *GROUP_ADD_EVENTS):
                continue
            group = privileged_group(event.group_sid)
            if group is None:
                continue
            group_name, severity = group
            member = describe_member(event)
            actor = join_account(event.subject_domain, event.subject_user)
            reasons = [f"added to {group_name} ({event.group_sid}), a privileged group"]
            note = member_note(event.target_sid)
            if note:
                reasons.append(note)
                severity = "critical"
            reasons.append(f"changed by {actor}")
            alerts.append(
                self.make_alert(
                    [event],
                    summary=f"{member} added to {group_name} on {event.host} by {actor}",
                    reasons=reasons,
                    entities={
                        "host": event.host,
                        "user": actor,
                        "logon_id": event.subject_logon_id,
                        "group": group_name,
                        "group_sid": event.group_sid,
                        "member": member,
                        "member_sid": event.target_sid,
                    },
                    severity=severity,
                )
            )
        return alerts


class NewAccountMadePrivileged(Rule):
    rule_id = "PY-ACCT-002"
    name = "New account added to a privileged group soon after creation"
    scenario = "5 Account and privilege monitoring"
    data_source = "Windows Security log: Audit User Account Management and Security Group Management"
    event_ids = "Security 4720, then 4728, 4732 or 4756"
    condition = (
        "An account is created (4720) and the same SID is added to a privileged group (as in "
        "PY-ACCT-001) within the window. Maps T1136.001 for a local account, T1136.002 for a "
        "domain account (told apart by the account's domain name), plus T1098."
    )
    tactic = "Persistence"
    mitre = ("T1136", "T1136.001", "T1136.002", "T1098")
    base_severity = "high"
    base_confidence = "medium"
    expected_result = (
        "One alert per privileged group the new account joins, with the creation and the "
        "group change as evidence."
    )
    false_positives = (
        "Onboarding a new administrator or creating a service account follows the same "
        "pattern. Check the change ticket and who created the account."
    )
    limitations = (
        "Matches on SID, so the creation and the group change must both be in the logs "
        "analysed together; an account renamed or re-created in between is not followed."
    )
    tests = (
        "test_rules_accounts.py::test_new_local_account_made_admin_fires",
        "test_rules_accounts.py::test_new_domain_account_made_domain_admin_fires",
        "test_rules_accounts.py::test_new_account_quiet_when_late_or_different",
    )

    def __init__(self, window: timedelta = timedelta(minutes=60)):
        self.window = window

    @property
    def threshold(self) -> str:
        return f"group change within {format_duration(self.window)} of the account's creation"

    def detect(self, events: Sequence[NormalisedEvent]) -> list[Alert]:
        created = {}  # SID -> the 4720 event that created it
        alerts = []
        for event in by_time(events):
            if is_event(event, "security", 4720) and event.target_sid:
                created[event.target_sid.upper()] = event
                continue
            if not is_event(event, "security", *GROUP_ADD_EVENTS):
                continue
            group = privileged_group(event.group_sid)
            creation = created.get((event.target_sid or "").upper())
            if group is None or creation is None:
                continue
            if event.timestamp_utc - creation.timestamp_utc <= self.window:
                alerts.append(self.alert_for(creation, event, group[0]))
        return alerts

    def alert_for(self, creation: NormalisedEvent, change: NormalisedEvent, group_name: str) -> Alert:
        account = join_account(creation.target_domain, creation.target_user)
        scope = account_scope(creation.target_domain, creation.host)
        technique = {"local": "T1136.001", "domain": "T1136.002"}.get(scope, "T1136")
        delay = format_duration(change.timestamp_utc - creation.timestamp_utc)
        creator = join_account(creation.subject_domain, creation.subject_user)
        return self.make_alert(
            [creation, change],
            summary=f"New account {account} added to {group_name} {delay} after it was created",
            reasons=(
                f"account {account} created (4720) by {creator}",
                f"added to {group_name} ({change.group_sid}) {delay} later",
                f"{scope or 'unknown'} account",
            ),
            entities={
                "host": change.host,
                "user": creator,
                "new_account": account,
                "new_account_sid": creation.target_sid,
                "group": group_name,
            },
            mitre=(technique, "T1098"),
        )
