"""Scenario 5 rules: PY-ACCT-001 privileged group member added, PY-ACCT-002 new account made privileged."""

import pytest
from builders import DOMAIN_SID, group_change, only, user_created

from soc_engine.rules.accounts import NewAccountMadePrivileged, PrivilegedGroupMemberAdded

NEW_SID = DOMAIN_SID + "-1105"


def test_member_added_to_administrators_fires_high():
    alert = only(PrivilegedGroupMemberAdded().detect([group_change(at=0, member_sid=NEW_SID)]))

    assert alert.mitre == ("T1098",)
    assert alert.base_severity == "high"
    assert alert.entities["group"] == "Administrators"
    assert alert.entities["member_sid"] == NEW_SID
    assert alert.entities["user"] == "LAB\\alice"  # who made the change
    assert alert.entities["logon_id"] == "0x4a1b2c"


@pytest.mark.parametrize(
    ("member_sid", "note"),
    [
        (DOMAIN_SID + "-501", "built-in Guest account"),
        ("S-1-5-20", "NETWORK SERVICE"),
        ("S-1-1-0", "Everyone"),
    ],
)
def test_guest_service_or_broad_identity_added_is_critical(member_sid, note):
    alert = only(PrivilegedGroupMemberAdded().detect([group_change(at=0, member_sid=member_sid)]))

    assert alert.base_severity == "critical"
    assert note in " | ".join(alert.reasons)


def test_domain_admins_found_by_rid():
    event = group_change(at=0, member_sid=NEW_SID, group_sid=DOMAIN_SID + "-512",
                         group_name="Domain Admins", event_id=4728, group_domain="LAB")

    alert = only(PrivilegedGroupMemberAdded().detect([event]))

    assert alert.entities["group"] == "Domain Admins"
    assert alert.base_severity == "high"


def test_non_privileged_groups_and_removals_are_quiet():
    events = [
        group_change(at=0, member_sid=NEW_SID, group_sid="S-1-5-32-545", group_name="Users"),
        group_change(at=1, member_sid=NEW_SID, group_sid=DOMAIN_SID + "-1120", group_name="Finance",
                     event_id=4728, group_domain="LAB"),
        group_change(at=2, member_sid=NEW_SID, event_id=4733),  # removed from Administrators
    ]

    assert PrivilegedGroupMemberAdded().detect(events) == []


def test_new_local_account_made_admin_fires():
    events = [
        user_created(at=0, user="helpdesk2", sid=NEW_SID, domain="WS01"),
        group_change(at=120, member_sid=NEW_SID),
    ]

    alert = only(NewAccountMadePrivileged().detect(events))

    assert alert.mitre == ("T1136.001", "T1098")
    assert alert.base_severity == "high"
    assert [event.event_id for event in alert.evidence] == [4720, 4732]
    assert alert.entities["new_account"] == "WS01\\helpdesk2"


def test_new_domain_account_made_domain_admin_fires():
    events = [
        user_created(at=0, user="svc-sql2", sid=NEW_SID, domain="LAB", host="DC01.lab.local"),
        group_change(at=30, member_sid=NEW_SID, group_sid=DOMAIN_SID + "-512", group_name="Domain Admins",
                     event_id=4728, group_domain="LAB", host="DC01.lab.local"),
    ]

    alert = only(NewAccountMadePrivileged().detect(events))

    assert alert.mitre == ("T1136.002", "T1098")
    assert alert.entities["group"] == "Domain Admins"


def test_new_account_quiet_when_late_or_different():
    created = user_created(at=0, user="helpdesk2", sid=NEW_SID)
    late = [created, group_change(at=2 * 3600, member_sid=NEW_SID)]
    other_account = [created, group_change(at=60, member_sid=DOMAIN_SID + "-1106")]
    normal_group = [created, group_change(at=60, member_sid=NEW_SID, group_sid="S-1-5-32-545", group_name="Users")]

    for events in (late, other_account, normal_group):
        assert NewAccountMadePrivileged().detect(events) == []
