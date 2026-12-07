"""Small tools shared by several rules: choosing events, time windows, names, paths, accounts."""

import ipaddress
import ntpath
import re
from collections import defaultdict
from collections.abc import Callable, Hashable, Iterable, Sequence
from datetime import timedelta

from soc_engine.parser import NormalisedEvent

# ---------------------------------------------------------------- choosing and ordering events


def sort_key(event: NormalisedEvent) -> tuple:
    """Oldest first. raw_ref breaks ties, so the order is the same on every run."""
    return (event.timestamp_utc, event.raw_ref)


def by_time(events: Iterable[NormalisedEvent]) -> list[NormalisedEvent]:
    return sorted(events, key=sort_key)


def is_event(event: NormalisedEvent, source: str, *event_ids: int) -> bool:
    """True for that log source and any of the Event IDs: is_event(e, "security", 4728, 4732).

    *event_ids collects any number of extra arguments into one tuple.
    """
    return event.source == source and event.event_id in event_ids


def group_by(
    events: Iterable[NormalisedEvent], key: Callable[[NormalisedEvent], Hashable]
) -> dict:
    """Split events into groups that share key(event). Each group keeps the input order."""
    groups = defaultdict(list)  # a defaultdict creates the empty list the first time a key is used
    for event in events:
        groups[key(event)].append(event)
    return dict(groups)


def host_key(event: NormalisedEvent) -> str:
    """Host names are not case-sensitive, so they are compared in lower case."""
    return (event.host or "").lower()


# ---------------------------------------------------------------- time windows


def threshold_bursts(
    events: Sequence[NormalisedEvent],
    threshold: int,
    window: timedelta,
    measure: Callable[[Sequence[NormalisedEvent]], int] = len,
) -> list[list[NormalisedEvent]]:
    """Find bursts of activity where measure(events inside `window`) reaches `threshold`.

    `events` must be sorted oldest first. A window slides over them. Once it holds enough, the
    burst keeps growing while the activity goes on (no gap longer than `window`), so a long
    attack gives ONE burst, not one per event. `measure` decides what is counted: len counts
    events; another function can count distinct accounts or ports instead.
    """
    bursts = []
    start = 0
    end = 0
    while end < len(events):
        # Drop events from the left until the window fits.
        while events[end].timestamp_utc - events[start].timestamp_utc > window:
            start += 1
        if measure(events[start : end + 1]) >= threshold:
            while (
                end + 1 < len(events)
                and events[end + 1].timestamp_utc - events[end].timestamp_utc <= window
            ):
                end += 1
            bursts.append(list(events[start : end + 1]))
            start = end + 1
        end += 1
    return bursts


def format_duration(delta: timedelta) -> str:
    """timedelta -> "45 s" or "5 min", for summaries and the register."""
    seconds = round(delta.total_seconds())
    if seconds < 120:
        return f"{seconds} s"
    return f"{round(seconds / 60)} min"


# ---------------------------------------------------------------- programs, paths and text

# Programs that run commands or scripts handed to them, with the ATT&CK technique for using
# each one. wscript/cscript run VBScript or JScript; interpreter_technique() tells which.
INTERPRETERS = {
    "powershell.exe": "T1059.001",
    "pwsh.exe": "T1059.001",
    "powershell_ise.exe": "T1059.001",
    "cmd.exe": "T1059.003",
    "wscript.exe": "T1059",
    "cscript.exe": "T1059",
    "mshta.exe": "T1218.005",
    "rundll32.exe": "T1218.011",
    "regsvr32.exe": "T1218.010",
}

# Folders any user can write to. A task, service or autostart entry that starts a program
# from one of them is a classic persistence sign: no admin rights are needed to plant it.
USER_WRITABLE_MARKERS = (
    "\\appdata\\",
    "\\temp\\",
    "\\tmp\\",
    "\\users\\public\\",
    "\\programdata\\",
    "\\downloads\\",
    "%temp%",
    "%tmp%",
    "%appdata%",
    "%localappdata%",
    "%public%",
    "%programdata%",
)

# Script files that Windows runs through an interpreter when they are started.
SCRIPT_FILE = re.compile(r"\.(bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta)\b", re.IGNORECASE)

# One command-line word: either "a quoted part" or a run of non-space characters.
WORD = re.compile(r'"[^"]*"|\S+')


def image_name(path: str | None) -> str:
    """'C:\\Windows\\System32\\cmd.exe' -> 'cmd.exe', in lower case; '' when unknown.

    ntpath splits Windows paths correctly even when this code runs on Linux (soc-server).
    """
    if not path:
        return ""
    name = ntpath.basename(path.strip().strip('"')).lower()
    if name == "%comspec%":  # the environment variable that points to cmd.exe
        return "cmd.exe"
    return name


def split_command_line(command_line: str | None) -> list[str]:
    """Split a Windows command line into words; double quotes keep spaces inside one word.

    Simplified on purpose: Windows' full rules also handle escaped quotes, which these rules
    do not need.
    """
    return [word.strip('"') for word in WORD.findall(command_line or "")]


def interpreters_in(command: str | None) -> list[str]:
    """Interpreter programs named anywhere in a command, e.g. ['cmd.exe', 'powershell.exe']."""
    found = []
    for word in split_command_line(command):
        name = image_name(word)
        if name and "." not in name:
            name += ".exe"  # "powershell" and "powershell.exe" start the same program
        if name in INTERPRETERS and name not in found:
            found.append(name)
    return found


def interpreter_technique(image: str | None, command_line: str | None = None) -> str | None:
    """The ATT&CK technique for running this program, or None if it is not an interpreter."""
    name = image_name(image)
    if name in ("wscript.exe", "cscript.exe") and command_line:
        if re.search(r"\.(vbs|vbe)\b", command_line, re.IGNORECASE):
            return "T1059.005"  # VBScript
        if re.search(r"\.(js|jse)\b", command_line, re.IGNORECASE):
            return "T1059.007"  # JScript
    return INTERPRETERS.get(name)


def user_writable_location(text: str | None) -> str | None:
    """The user-writable folder a path or command points into (e.g. 'appdata'), or None."""
    lowered = (text or "").lower()
    for marker in USER_WRITABLE_MARKERS:
        if marker in lowered:
            return marker.strip("\\")
    return None


def shorten(text: str, limit: int = 160) -> str:
    """One line of at most `limit` characters, for summaries and reasons."""
    text = " ".join(text.split())
    if len(text) <= limit:
        return text
    return text[: limit - 3] + "..."


# ---------------------------------------------------------------- accounts

# Domain names that mean "built into Windows", not a real local or domain account.
BUILTIN_DOMAINS = {"NT AUTHORITY", "BUILTIN", "NT SERVICE", "WINDOW MANAGER", "FONT DRIVER HOST"}


def join_account(domain: str | None, user: str | None) -> str | None:
    """'LAB' + 'bob' -> 'LAB\\bob'; None when there is no user."""
    if not user:
        return None
    return f"{domain}\\{user}" if domain else user


def account_scope(domain: str | None, host: str | None) -> str | None:
    """'local' for an account of the computer itself, 'domain' for a domain account.

    Windows writes a local account's domain as the computer's short name (WS01 for
    WS01.lab.local). None for built-in identities, or when it cannot be told.
    """
    if not domain or domain.upper() in BUILTIN_DOMAINS:
        return None
    short_host = (host or "").split(".")[0].upper()
    if not short_host:
        return None
    return "local" if domain.upper() == short_host else "domain"


# ---------------------------------------------------------------- network

# RFC 1918 private ranges, loopback and link-local: addresses that stay inside the site.
INTERNAL_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    )
)


def is_internal(ip: str | None) -> bool:
    """True for private, loopback and link-local addresses; anything else counts as external.

    An explicit list on purpose: Python's is_private also covers documentation ranges such as
    203.0.113.0/24, which the tests use as stand-ins for internet addresses.
    """
    try:
        address = ipaddress.ip_address(ip or "")
    except ValueError:
        return False
    return any(address in network for network in INTERNAL_NETWORKS)


def is_loopback(ip: str | None) -> bool:
    try:
        return ipaddress.ip_address(ip or "").is_loopback
    except ValueError:
        return False


# ---------------------------------------------------------------- processes

PAIR_WINDOW = timedelta(seconds=5)


def is_process_start(event: NormalisedEvent) -> bool:
    return is_event(event, "sysmon", 1) or is_event(event, "security", 4688)


def process_key(event: NormalisedEvent) -> tuple:
    return (host_key(event), event.process_id, (event.process_image or "").lower())


def process_launches(events: Iterable[NormalisedEvent]) -> list[tuple[NormalisedEvent, ...]]:
    """One entry per process start, pairing the Sysmon 1 and Security 4688 records of it.

    Many hosts log every process start twice. Pairing them gives one alert with both records
    as evidence. A pair has the same host, process ID and image, at most 5 seconds apart.
    The Sysmon record comes first in each entry: it has more fields (hashes, parent command).
    """
    starts = [event for event in by_time(events) if is_process_start(event)]
    launches = []
    waiting = defaultdict(list)  # process_key -> Sysmon launches not yet paired with a 4688
    for event in starts:
        if event.source == "sysmon":
            launch = [event]
            launches.append(launch)
            if event.process_id is not None:
                waiting[process_key(event)].append(launch)

    for event in starts:
        if event.source != "security":
            continue
        twin = None
        for launch in waiting.get(process_key(event), []):
            if abs(launch[0].timestamp_utc - event.timestamp_utc) <= PAIR_WINDOW:
                twin = launch
                break
        if twin is None:
            launches.append([event])
        else:
            twin.append(event)
            waiting[process_key(event)].remove(twin)

    launches.sort(key=lambda launch: sort_key(launch[0]))
    return [tuple(launch) for launch in launches]


def process_account(event: NormalisedEvent) -> str | None:
    """The account a process runs as.

    Sysmon: its User field. Security 4688: TargetUserName (Windows 10 and later), otherwise
    the account that started the process.
    """
    if event.source == "security" and event.target_user:
        return join_account(event.target_domain, event.target_user)
    return join_account(event.subject_domain, event.subject_user)


def process_logon_id(event: NormalisedEvent) -> str | None:
    """The process's logon session: 4688 TargetLogonId, else SubjectLogonId or Sysmon LogonId."""
    return event.target_logon_id or event.subject_logon_id
