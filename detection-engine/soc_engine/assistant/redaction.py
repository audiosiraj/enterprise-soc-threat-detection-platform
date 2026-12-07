"""Pseudonymisation before anything is shown to a language model.

Account names, host names, Windows and DNS domains, internal IP addresses, account SIDs and
e-mail addresses are replaced by stable pseudonyms (USER-1, HOST-1, DOMAIN-1, DNSDOMAIN-1,
IP-1, SID-1, EMAIL-1). The same value always gets the same pseudonym, so the model can still
follow who did what. Kept as they are: public IP addresses and internet domains (the indicators
the analysis is about; they describe the attacker, not the organisation), built-in accounts such
as SYSTEM, program names, event IDs, rule IDs and ATT&CK IDs.

The mapping never leaves this computer: restore() puts the real values back into the model's
answer for the analyst. Redaction reduces what a model, or its provider, learns. It is not
anonymisation: times, command lines and file paths can still reveal a lot.
"""

import ipaddress
import re

# Internal address ranges: RFC 1918, carrier-grade NAT, link-local, IPv6 unique-local and link-local.
# Documentation ranges (RFC 5737) are NOT here: in this project's data they stand in for
# internet addresses. Loopback is kept: 127.0.0.1 identifies no one.
INTERNAL_NETWORKS = tuple(ipaddress.ip_network(network) for network in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "fc00::/7", "fe80::/10",
))
BUILT_IN_NAMES = {
    "system", "local service", "network service", "anonymous logon", "nt authority", "builtin",
    "nt service", "window manager", "font driver host", "-", "",
}
PROFILE_NAMES = {"public", "default", "default user", "all users"}  # C:\Users\<these> are not people
SID = re.compile(r"\bS-1-5-21(?:-\d+){3,4}\b", re.IGNORECASE)  # domain and local account SIDs
EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")
IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.]*\d)")
# Candidates only (also matches times such as 09:02:10): ipaddress decides what is an address.
IPV6 = re.compile(r"(?<![\w:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![\w:])", re.IGNORECASE)
PROFILE_PATH = re.compile(r"(\\users\\)([^\\/\s\"']+)", re.IGNORECASE)
INTERNAL_NAME = re.compile(r"\b[\w-]+(?:\.[\w-]+)*\.(?:local|lan|internal|corp|intranet|home\.arpa)\b", re.IGNORECASE)
PSEUDONYM = re.compile(r"\b(?:USER|HOST|DOMAIN|DNSDOMAIN|IP|SID|EMAIL)-\d+\b")


class Redactor:
    """Replaces identifying values with pseudonyms, and can put them back."""

    def __init__(self):
        self.pseudonyms: dict[str, str] = {}  # lower-case real value -> pseudonym
        self.originals: dict[str, str] = {}  # pseudonym -> real value, as first seen
        self.counts: dict[str, int] = {}  # pseudonyms handed out per kind

    @property
    def replaced(self) -> int:
        return len(self.originals)

    def pseudonym(self, kind: str, value: str) -> str:
        key = value.lower()
        if key not in self.pseudonyms:
            self.counts[kind] = self.counts.get(kind, 0) + 1
            name = f"{kind}-{self.counts[kind]}"
            self.pseudonyms[key] = name
            self.originals[name] = value
        return self.pseudonyms[key]

    # ------------------------------------------------------------ known values

    def add_account(self, account: str | None) -> None:
        """'LAB\\bob' registers domain LAB and user bob; built-in accounts are kept."""
        if not account:
            return
        domain, _, user = account.rpartition("\\")  # rpartition: split at the last backslash
        if domain.strip() and domain.strip().lower() not in BUILT_IN_NAMES:
            self.pseudonym("DOMAIN", domain.strip())
        if user.strip().lower() in BUILT_IN_NAMES or user.endswith("$"):
            return  # SYSTEM, LOCAL SERVICE ... and machine accounts (WS01$ is handled as a host)
        self.pseudonym("USER", user.strip())

    def add_host(self, host: str | None) -> None:
        """'WS01.lab.local' registers the host (also as WS01 and WS01$) and its DNS domain."""
        if not host or host.strip() in ("-", ""):
            return
        host = host.strip()
        name = self.pseudonym("HOST", host)
        short, _, suffix = host.partition(".")
        self.pseudonyms.setdefault(short.lower(), name)
        self.pseudonyms.setdefault(short.lower() + "$", name)
        if suffix:
            self.pseudonym("DNSDOMAIN", suffix)

    # ------------------------------------------------------------ redacting text

    def redact(self, text: str | None) -> str:
        if text is None:
            return ""
        text = SID.sub(lambda match: self.pseudonym("SID", match.group(0)), text)
        text = EMAIL.sub(lambda match: self.pseudonym("EMAIL", match.group(0)), text)
        text = PROFILE_PATH.sub(self._profile, text)
        text = INTERNAL_NAME.sub(lambda match: self._known_or("HOST", match.group(0)), text)
        text = IPV4.sub(self._address, text)
        text = IPV6.sub(self._address, text)
        # Known names, longest first, so WS01.lab.local is replaced before WS01. The lookarounds
        # stop "bob" from matching inside "bobcat" and 10.1.1.2 inside 10.1.1.20.
        for value in sorted(self.pseudonyms, key=len, reverse=True):
            if value and not PSEUDONYM.fullmatch(value):
                pattern = rf"(?<![\w.-]){re.escape(value)}(?![\w-]|\.\w)"
                text = re.sub(pattern, self.pseudonyms[value], text, flags=re.IGNORECASE)
        return text

    def _known_or(self, kind: str, value: str) -> str:
        return self.pseudonyms.get(value.lower()) or self.pseudonym(kind, value)

    def _profile(self, match: re.Match) -> str:
        if match.group(2).lower() in PROFILE_NAMES or PSEUDONYM.fullmatch(match.group(2)):
            return match.group(0)
        return match.group(1) + self._known_or("USER", match.group(2))

    def _address(self, match: re.Match) -> str:
        try:
            address = ipaddress.ip_address(match.group(0))
        except ValueError:
            return match.group(0)  # looked like an address but is not one (a version number ...)
        if any(address.version == network.version and address in network for network in INTERNAL_NETWORKS):
            return self.pseudonym("IP", str(address))
        return match.group(0)

    # ------------------------------------------------------------ restoring

    def restore(self, text: str) -> str:
        """Put the real values back into text that uses this redactor's pseudonyms."""
        return PSEUDONYM.sub(lambda match: self.originals.get(match.group(0), match.group(0)), text)

    def restore_all(self, value: object) -> object:
        """restore() applied to every string inside lists and dicts."""
        if isinstance(value, str):
            return self.restore(value)
        if isinstance(value, list):
            return [self.restore_all(item) for item in value]
        if isinstance(value, dict):
            return {key: self.restore_all(item) for key, item in value.items()}
        return value
