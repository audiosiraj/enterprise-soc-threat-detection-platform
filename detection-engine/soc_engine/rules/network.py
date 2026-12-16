"""Scenario 4, network investigation: beaconing, script interpreters on the network, and port
scans, all from Sysmon network (3) and DNS (22) events.

Sysmon writes the side that opened a connection as Source and the other side as Destination,
for outgoing (Initiated=true) and incoming connections alike.
"""

from collections.abc import Sequence
from datetime import timedelta
from itertools import pairwise

from soc_engine.parser import NormalisedEvent
from soc_engine.rules.base import Alert, Rule
from soc_engine.rules.helpers import (
    INTERPRETERS,
    by_time,
    format_duration,
    group_by,
    host_key,
    image_name,
    is_event,
    is_internal,
    is_loopback,
    join_account,
    threshold_bursts,
)

WEB_PORTS = {80, 443, 8080, 8443}

# Programs with no everyday reason to talk to the network themselves, and the ATT&CK
# technique for using each one. cmd.exe is left out: it never opens connections itself.
NETWORK_SUSPECTS = {name: technique for name, technique in INTERPRETERS.items() if name != "cmd.exe"}
NETWORK_SUSPECTS["certutil.exe"] = "T1105"  # certutil -urlcache is a well-known download trick


def initiated(event: NormalisedEvent) -> bool:
    """Sysmon's Initiated field: true when this host opened the connection."""
    return (event.event_data.get("Initiated") or "true").lower() == "true"


def is_connection(event: NormalisedEvent) -> bool:
    return is_event(event, "sysmon", 3) and bool(event.dst_ip) and not is_loopback(event.dst_ip)


def is_outbound_connection(event: NormalisedEvent) -> bool:
    return is_connection(event) and initiated(event)


def internal_name(name: str, host: str | None) -> bool:
    """True for a DNS name inside the host's own domain, or a single-label name."""
    name = name.lower().rstrip(".")
    if "." not in name:
        return True
    host = (host or "").lower()
    if "." not in host:
        return False
    domain = host.split(".", 1)[1]
    return name == domain or name.endswith("." + domain)


class Beaconing(Rule):
    rule_id = "PY-NET-001"
    name = "Regular repeated connections (possible C2 beaconing)"
    scenario = "4 Network investigation"
    data_source = "Sysmon network connections"
    event_ids = "Sysmon 3"
    condition = (
        "Group outgoing connections by host, program and destination IP and port. Fire when "
        "there are enough connections, the average gap between them lies in the allowed range "
        "and the gaps hardly vary (jitter = standard deviation / mean of the gaps): malware "
        "that 'calls home' on a timer looks like this, people browsing do not. Maps T1071.001 "
        "on web ports and T1071.004 on port 53; on other ports the protocol is unknown, so no "
        "technique is mapped."
    )
    tactic = "Command and Control"
    mitre = ("T1071.001", "T1071.004")
    base_severity = "medium"
    base_confidence = "low"
    expected_result = (
        "One alert per program and destination that beacons, with the average interval and "
        "the jitter."
    )
    false_positives = (
        "Update checks, telemetry, monitoring agents and keep-alive traffic are regular too. "
        "Check the program (signed? expected?), the destination's reputation (Phase 7) and "
        "whether the same pattern appears on many hosts."
    )
    limitations = (
        "Statistics over the whole period: a beacon that changes its interval, sleeps for long "
        "stretches or uses heavy jitter is missed. Sysmon 3 only records connections the "
        "Sysmon configuration includes."
    )
    tests = (
        "test_rules_network.py::test_regular_connections_fire_beaconing",
        "test_rules_network.py::test_beacon_on_unknown_port_maps_no_technique",
        "test_rules_network.py::test_irregular_too_few_or_too_fast_connections_are_quiet",
        "test_rules_engine.py::test_multi_stage_attack_every_stage_detected",
    )

    def __init__(
        self,
        min_connections: int = 6,
        min_interval: timedelta = timedelta(seconds=10),
        max_interval: timedelta = timedelta(hours=1),
        max_jitter: float = 0.2,
    ):
        self.min_connections = min_connections
        self.min_interval = min_interval
        self.max_interval = max_interval
        self.max_jitter = max_jitter

    @property
    def threshold(self) -> str:
        return (
            f"{self.min_connections} or more connections, average gap between "
            f"{format_duration(self.min_interval)} and {format_duration(self.max_interval)}, "
            f"jitter at most {self.max_jitter:.0%}"
        )

    def detect(self, events: Sequence[NormalisedEvent]) -> list[Alert]:
        connections = by_time(event for event in events if is_outbound_connection(event))
        groups = group_by(
            connections,
            lambda e: (host_key(e), (e.process_image or "").lower(), e.dst_ip, e.dst_port),
        )
        alerts = []
        for group in groups.values():
            found = self.regular_stretch(group)
            if found:
                alerts.append(self.alert_for(*found))
        return alerts

    def regular_stretch(self, group: list[NormalisedEvent]):
        """The longest run of consecutive connections whose timing is machine-like.

        Checking only the whole group missed a lab beacon (2026-12-16): earlier, irregular
        connections from the same program to the same server made the overall jitter huge.
        Returns (connections, mean gap, jitter), or None when no run of min_connections fits.
        """
        # pairwise([a, b, c]) gives (a, b), (b, c): each connection with the next one.
        gaps = [(later.timestamp_utc - earlier.timestamp_utc).total_seconds()
                for earlier, later in pairwise(group)]
        need = self.min_connections - 1  # gaps in the shortest run that counts
        low, high = self.min_interval.total_seconds(), self.max_interval.total_seconds()
        best = None
        for start in range(len(gaps)):
            total = squares = 0.0  # running sums, so each longer run costs O(1) to check
            for end in range(start, len(gaps)):
                total += gaps[end]
                squares += gaps[end] ** 2
                count = end - start + 1
                if count < need or (best and count <= best[1] - best[0]):
                    continue
                mean = total / count
                if not low <= mean <= high:
                    continue
                variance = max(squares / count - mean ** 2, 0.0)  # population variance
                jitter = variance ** 0.5 / mean
                if jitter <= self.max_jitter:
                    best = (start, end + 1, mean, jitter)
        if not best:
            return None
        start, stop, mean, jitter = best
        return group[start:stop + 1], mean, jitter

    def alert_for(self, group: list[NormalisedEvent], mean: float, jitter: float) -> Alert:
        first = group[0]
        reasons = [
            f"{len(group)} connections to {first.dst_ip}:{first.dst_port}, "
            f"on average every {mean:.0f} s",
            f"jitter {jitter:.0%} (threshold {self.max_jitter:.0%}): the timing is machine-like",
        ]
        if first.dst_port in WEB_PORTS:
            techniques = ["T1071.001"]
        elif first.dst_port == 53:
            techniques = ["T1071.004"]
        else:
            techniques = []
            reasons.append(f"no ATT&CK technique mapped: the protocol on port {first.dst_port} is unknown")
        guids = {event.process_guid for event in group}
        return self.make_alert(
            group,
            summary=(
                f"{image_name(first.process_image)} on {first.host} connected to "
                f"{first.dst_ip}:{first.dst_port} {len(group)} times, about every {mean:.0f} s"
            ),
            reasons=reasons,
            entities={
                "host": first.host,
                "user": join_account(first.subject_domain, first.subject_user),
                "process": first.process_image,
                "process_guid": first.process_guid if len(guids) == 1 else None,
                "src_ip": first.src_ip,
                "dst_ip": first.dst_ip,
                "dst_port": first.dst_port,
            },
            mitre=techniques,
        )


class InterpreterNetworkActivity(Rule):
    rule_id = "PY-NET-002"
    name = "Script interpreter or system tool reaching out to the network"
    scenario = "4 Network investigation"
    data_source = "Sysmon network connections and DNS queries"
    event_ids = "Sysmon 3, Sysmon 22"
    condition = (
        "PowerShell, wscript, cscript, mshta, rundll32, regsvr32 or certutil opens an outgoing "
        "connection (loopback ignored) or looks up a DNS name. One alert per process, with all "
        "its connections and lookups as evidence. Severity: medium when any destination IP or "
        "DNS name is outside the organisation, low when all of them are internal."
    )
    threshold = "None: one matching event is enough"
    tactic = "Command and Control"
    mitre = ("T1059", "T1059.001", "T1105", "T1218.005", "T1218.010", "T1218.011")
    base_severity = "medium"
    base_confidence = "low"
    expected_result = (
        "One alert per process, listing the destinations and DNS names it reached; the process "
        "GUID links it to the process-creation alert."
    )
    false_positives = (
        "Admin scripts query domain controllers (LDAP 389, SMB 445) and download updates; "
        "certutil also fetches certificate revocation lists. Internal-only traffic gets low "
        "severity; check the script's parent process and user."
    )
    limitations = (
        "Programs not on the list (custom tools, renamed interpreters) are not covered, and "
        "the technique is the one for running the program, not for the network traffic itself."
    )
    tests = (
        "test_rules_network.py::test_interpreter_network_activity_fires_once_per_process",
        "test_rules_network.py::test_interpreter_internal_only_traffic_is_low",
        "test_rules_network.py::test_other_processes_inbound_and_loopback_are_quiet",
        "test_rules_public_datasets.py::test_real_powershell_ldap_connections_flagged_once_as_low",
        "test_rules_engine.py::test_multi_stage_attack_every_stage_detected",
    )

    def detect(self, events: Sequence[NormalisedEvent]) -> list[Alert]:
        activity = by_time(
            event
            for event in events
            if (is_outbound_connection(event) or is_event(event, "sysmon", 22))
            and image_name(event.process_image) in NETWORK_SUSPECTS
        )
        groups = group_by(
            activity,
            lambda e: (host_key(e), e.process_guid or f"{e.process_id}:{(e.process_image or '').lower()}"),
        )
        return [self.alert_for(group) for group in groups.values()]

    def alert_for(self, group: list[NormalisedEvent]) -> Alert:
        first = group[0]
        program = image_name(first.process_image)
        destinations = sorted({f"{e.dst_ip}:{e.dst_port}" for e in group if e.event_id == 3})
        names = sorted({e.event_data.get("QueryName") for e in group if e.event_id == 22} - {None, ""})
        external_ips = [d for d in destinations if not is_internal(d.rsplit(":", 1)[0])]
        external_names = [name for name in names if not internal_name(name, first.host)]

        reasons = []
        if destinations:
            reasons.append(f"{program} connected to {', '.join(destinations[:10])}")
        if names:
            reasons.append(f"{program} looked up {', '.join(names[:10])}")
        if external_ips or external_names:
            reasons.append(f"outside the organisation: {', '.join([*external_ips, *external_names][:10])}")
        else:
            reasons.append("all destinations are internal")
        return self.make_alert(
            group,
            summary=f"{program} on {first.host} reached out to the network ({len(group)} events)",
            reasons=reasons,
            entities={
                "host": first.host,
                "user": join_account(first.subject_domain, first.subject_user),
                "process": first.process_image,
                "process_guid": first.process_guid,
                "destinations": ", ".join(destinations[:10]),
                "dns_names": ", ".join(names[:10]),
            },
            mitre=[NETWORK_SUSPECTS[program]],
            severity="medium" if external_ips or external_names else "low",
        )


class PortScan(Rule):
    rule_id = "PY-NET-003"
    name = "Connections to many ports on one host (port scan)"
    scenario = "4 Network investigation"
    data_source = "Sysmon network connections"
    event_ids = "Sysmon 3"
    condition = (
        "Group connections by host, source IP and destination IP, incoming or outgoing. Fire "
        "when the number of different destination ports reaches the threshold inside the "
        "window: this host scanned another one, or was scanned by it."
    )
    tactic = "Discovery"
    mitre = ("T1046",)
    base_severity = "medium"
    base_confidence = "medium"
    expected_result = "One alert per scanning burst, with the number of ports and the processes."
    false_positives = (
        "Vulnerability scanners and inventory tools scan on purpose; a client talking to a "
        "domain controller uses several ports, including dynamic RPC ports. Check the source "
        "against the list of approved scanners."
    )
    limitations = (
        "Sysmon logs connections that were made, so a scan against closed ports leaves few "
        "events; firewall logs or packet capture see refused attempts. Horizontal sweeps (one "
        "port on many hosts) are not covered."
    )
    tests = (
        "test_rules_network.py::test_port_scan_fires_on_fifteen_ports_in_a_minute",
        "test_rules_network.py::test_port_scan_quiet_below_threshold_or_slow",
    )

    def __init__(self, ports: int = 15, window: timedelta = timedelta(seconds=60)):
        self.ports = ports
        self.window = window

    @property
    def threshold(self) -> str:
        return f"{self.ports} or more different destination ports within {format_duration(self.window)}"

    def detect(self, events: Sequence[NormalisedEvent]) -> list[Alert]:
        connections = by_time(event for event in events if is_connection(event))
        groups = group_by(connections, lambda e: (host_key(e), e.src_ip, e.dst_ip))

        def count_ports(burst: Sequence[NormalisedEvent]) -> int:
            return len({event.dst_port for event in burst})

        alerts = []
        for group in groups.values():
            for burst in threshold_bursts(group, self.ports, self.window, count_ports):
                alerts.append(self.alert_for(burst))
        return alerts

    def alert_for(self, burst: list[NormalisedEvent]) -> Alert:
        first = burst[0]
        ports = sorted({event.dst_port for event in burst if event.dst_port is not None})
        programs = sorted({image_name(event.process_image) for event in burst} - {""})
        duration = format_duration(burst[-1].timestamp_utc - first.timestamp_utc)
        direction = "outgoing" if initiated(first) else "incoming"
        return self.make_alert(
            burst,
            summary=(
                f"{first.src_ip} connected to {len(ports)} ports on {first.dst_ip} "
                f"within {duration} ({direction}, seen on {first.host})"
            ),
            reasons=(
                f"{len(ports)} different ports; threshold: {self.threshold}",
                f"ports: {', '.join(str(port) for port in ports[:20])}" + (" ..." if len(ports) > 20 else ""),
                f"processes: {', '.join(programs) or 'unknown'}",
            ),
            entities={
                "host": first.host,
                "src_ip": first.src_ip,
                "dst_ip": first.dst_ip,
                "port_count": len(ports),
                "processes": ", ".join(programs),
            },
        )
