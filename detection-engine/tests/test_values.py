from datetime import datetime, timezone

import pytest

from soc_engine.parser.values import (
    clean,
    normalise_guid,
    normalise_ip,
    normalise_logon_id,
    normalise_sid,
    parse_hashes,
    parse_utc,
    parse_wall_clock,
    split_domain_user,
    to_int,
)


# parametrize runs the same test once per (value, expected) pair.
@pytest.mark.parametrize(
    ("value", "expected"),
    [(None, None), ("-", None), ("", None), ("   ", None), ("  Advapi  ", "Advapi")],
)
def test_clean(value, expected):
    assert clean(value) == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("4092", 4092),
        ("0x25c", 604),
        ("0x0000000000001358", 4952),
        ("0X1F", 31),
        ("-", None),
        ("not a number", None),
        (None, None),
    ],
)
def test_to_int_reads_decimal_and_hex(value, expected):
    assert to_int(value) == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("0x00000000000003e7", "0x3e7"),
        ("0x3E7", "0x3e7"),
        ("0x00000000004A1B2C", "0x4a1b2c"),
        ("0x0", None),  # "no logon session" must never be used to join events
        ("-", None),
    ],
)
def test_logon_ids_get_one_spelling(value, expected):
    assert normalise_logon_id(value) == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("::ffff:203.0.113.50", "203.0.113.50"),  # IPv4 written in IPv6 form
        ("10.10.10.20", "10.10.10.20"),
        ("::1", "::1"),
        ("FE80:0:0:0:0:0:0:1", "fe80::1"),
        ("-", None),
        ("not-an-ip", None),
    ],
)
def test_normalise_ip(value, expected):
    assert normalise_ip(value) == expected


def test_null_sid_means_no_account():
    assert normalise_sid("S-1-0-0") is None
    assert normalise_sid("S-1-5-18") == "S-1-5-18"


def test_guids_are_lower_case_and_zero_guid_is_unknown():
    assert normalise_guid("{4A1B2C3D-0001-0002-0003-000000000001}") == (
        "{4a1b2c3d-0001-0002-0003-000000000001}"
    )
    assert normalise_guid("{00000000-0000-0000-0000-000000000000}") is None


def test_parse_hashes_splits_and_lower_cases():
    text = "SHA1=AB12,MD5=CD34,SHA256=EF56,IMPHASH=0A0B"
    assert parse_hashes(text) == {"SHA1": "ab12", "MD5": "cd34", "SHA256": "ef56", "IMPHASH": "0a0b"}
    assert parse_hashes("-") == {}
    assert parse_hashes("garbage") == {}


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("IEWIN7\\IEUser", ("IEWIN7", "IEUser")),
        ("NT AUTHORITY\\SYSTEM", ("NT AUTHORITY", "SYSTEM")),
        ("SYSTEM", (None, "SYSTEM")),
        ("-", (None, None)),
    ],
)
def test_split_domain_user(value, expected):
    assert split_domain_user(value) == expected


def test_parse_utc_accepts_python_evtx_and_windows_formats():
    expected = datetime(2020, 9, 9, 13, 18, 25, 377119, tzinfo=timezone.utc)
    assert parse_utc("2020-09-09 13:18:25.377119+00:00") == expected
    # Windows writes 7 fractional digits; Python keeps microseconds (6 digits).
    assert parse_utc("2020-09-09T13:18:25.3771190Z") == expected


def test_parse_utc_converts_other_time_zones_to_utc():
    moment = parse_utc("2026-12-01T10:00:00+01:00")
    assert moment == datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
    assert moment.utcoffset().total_seconds() == 0


def test_parse_utc_refuses_to_guess_a_missing_time_zone():
    with pytest.raises(ValueError, match="no time zone"):
        parse_utc("2026-12-01 09:00:00")


def test_parse_wall_clock_ignores_the_claimed_zone():
    assert parse_wall_clock("2026-12-01T04:00:01.000Z") == datetime(2026, 12, 1, 4, 0, 1)
    assert parse_wall_clock("2026-12-01 04:00:01.000") == datetime(2026, 12, 1, 4, 0, 1)
