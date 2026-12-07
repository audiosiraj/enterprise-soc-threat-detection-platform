"""Helpers that clean single field values.

Windows writes "-" (or an empty string) when a field has no value; these helpers return None.
"""

import ipaddress
from datetime import datetime, timezone

EMPTY_VALUES = {"", "-"}
NULL_SID = "S-1-0-0"  # "Nobody": Windows uses it when no account applies
ZERO_GUID = "{00000000-0000-0000-0000-000000000000}"


def clean(value: str | None) -> str | None:
    """Strip spaces; return None for missing values such as "-"."""
    if value is None:
        return None
    value = value.strip()
    if value in EMPTY_VALUES:
        return None
    return value


def to_int(value: str | None) -> int | None:
    """Parse decimal ("4092") or hexadecimal ("0x25c") numbers; None if it is not a number."""
    value = clean(value)
    if value is None:
        return None
    try:
        if value.lower().startswith("0x"):
            return int(value, 16)
        return int(value)
    except ValueError:
        return None


def normalise_logon_id(value: str | None) -> str | None:
    """Give logon IDs one spelling so events can be joined on them.

    "0x00000000000003e7", "0x3E7" and "0x3e7" all become "0x3e7".
    "0x0" means "no logon session", so it becomes None: joining on it would link unrelated events.
    """
    number = to_int(value)
    if number is None or number == 0:
        return None
    return hex(number)


def normalise_sid(value: str | None) -> str | None:
    """Clean a security identifier (SID); the NULL SID S-1-0-0 means "no account", so None."""
    value = clean(value)
    if value is None or value.upper() == NULL_SID:
        return None
    return value


def normalise_guid(value: str | None) -> str | None:
    """Lower-case a GUID such as a Sysmon ProcessGuid; the all-zero GUID means unknown, so None."""
    value = clean(value)
    if value is None or value == ZERO_GUID:
        return None
    return value.lower()


def normalise_ip(value: str | None) -> str | None:
    """Return a valid IP address in standard form, or None.

    IPv4 addresses written in IPv6 form ("::ffff:10.0.0.5") become plain IPv4 ("10.0.0.5").
    """
    value = clean(value)
    if value is None:
        return None
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    if address.version == 6 and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return str(address)


def parse_hashes(value: str | None) -> dict[str, str]:
    """Split Sysmon's "SHA1=AB..,MD5=CD.." into {"SHA1": "ab..", "MD5": "cd.."}.

    Hash values are lower-cased so later IOC matching can compare them directly.
    """
    hashes = {}
    value = clean(value)
    if value is None:
        return hashes
    for part in value.split(","):
        # partition() splits at the first "=" and returns (before, "=", after).
        name, separator, digest = part.partition("=")
        if separator and name.strip() and digest.strip():
            hashes[name.strip().upper()] = digest.strip().lower()
    return hashes


def split_domain_user(value: str | None) -> tuple[str | None, str | None]:
    """Split "DOMAIN\\user" into ("DOMAIN", "user"). A bare "user" gives (None, "user")."""
    value = clean(value)
    if value is None:
        return None, None
    domain, separator, user = value.partition("\\")
    if not separator:
        return None, value
    return clean(domain), clean(user)


def parse_utc(text: str) -> datetime:
    """Parse a timestamp that states its time zone, and convert it to UTC.

    Accepts python-evtx's "2020-09-09 13:18:25.377119+00:00" and Windows'
    "2020-09-09T13:18:25.3771190Z" (digits beyond microseconds are dropped).
    A timestamp without a time zone raises ValueError: guessing would silently shift timelines.
    """
    moment = datetime.fromisoformat(text.strip())
    if moment.tzinfo is None:
        raise ValueError(f"timestamp has no time zone: {text!r}")
    return moment.astimezone(timezone.utc)


def parse_wall_clock(text: str) -> datetime:
    """Parse a timestamp as a plain clock reading, ignoring any time zone it claims."""
    return datetime.fromisoformat(text.strip()).replace(tzinfo=None)
