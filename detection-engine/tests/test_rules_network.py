"""Scenario 4 rules: PY-NET-001 beaconing, PY-NET-002 interpreters on the network, PY-NET-003 port scan."""

from builders import C2_IP, PS_GUID, connection, dns_query, only

from soc_engine.rules.helpers import is_internal
from soc_engine.rules.network import Beaconing, InterpreterNetworkActivity, PortScan

UPDATER = "C:\\Users\\alice\\AppData\\Local\\Temp\\update.exe"
CHROME = "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"
UPDATER_GUID = "{4a1b2c3d-0001-0002-0003-0000000000aa}"


def updater_connection(at, dst_port=443, dst_ip=C2_IP):
    return connection(at=at, dst_ip=dst_ip, dst_port=dst_port, image=UPDATER, guid=UPDATER_GUID, pid=5555)


def test_is_internal():
    assert is_internal("10.1.2.3") and is_internal("192.168.0.1") and is_internal("fe80::1")
    assert not is_internal(C2_IP)  # documentation range: treated as external on purpose
    assert not is_internal("8.8.8.8")
    assert not is_internal("not an ip")


def test_regular_connections_fire_beaconing():
    times = [0, 60, 121, 179, 240, 302, 360, 419]  # about every 60 s, with a little jitter
    events = [updater_connection(at=t) for t in times]

    alert = only(Beaconing().detect(events))

    assert alert.mitre == ("T1071.001",)
    assert alert.entities["dst_ip"] == C2_IP
    assert alert.entities["process_guid"] == UPDATER_GUID
    assert len(alert.evidence) == 8
    assert "about every 60 s" in alert.summary
    assert InterpreterNetworkActivity().detect(events) == []  # update.exe is not an interpreter


def test_beacon_on_unknown_port_maps_no_technique():
    events = [updater_connection(at=30 * n, dst_port=4444) for n in range(6)]

    alert = only(Beaconing().detect(events))

    assert alert.mitre == ()
    assert "no ATT&CK technique mapped: the protocol on port 4444 is unknown" in alert.reasons


def test_beacon_inside_irregular_traffic_to_the_same_server_fires():
    # Lab finding (2026-12-16): one-off connections minutes earlier to the same server and
    # port hid a 12-second beacon, because jitter was measured over every connection.
    irregular = [0, 95, 400, 1300]
    beacon = [2000 + 12 * n + wobble for n, wobble in enumerate([0, 1, -1, 0, 2, -2, 1])]
    events = [updater_connection(at=t, dst_port=8080) for t in irregular + beacon]

    alert = only(Beaconing().detect(events))

    assert len(alert.evidence) == 7  # just the regular stretch, not the one-off connections
    assert "about every 12 s" in alert.summary


def test_long_gaps_between_bursts_are_not_a_beacon():
    # Three short bursts far apart: no 6 consecutive connections have machine-like timing.
    times = [0, 3, 6, 600, 603, 606, 1500, 1503, 1506]
    assert Beaconing().detect([updater_connection(at=t) for t in times]) == []


def test_irregular_too_few_or_too_fast_connections_are_quiet():
    irregular = [
        connection(at=t, dst_ip=C2_IP, dst_port=443, image=CHROME, guid=UPDATER_GUID)
        for t in (0, 5, 70, 83, 290, 321, 500, 508)
    ]
    too_few = [updater_connection(at=60 * n) for n in range(5)]
    too_fast = [updater_connection(at=2 * n) for n in range(10)]
    rule = Beaconing()

    assert rule.detect(irregular) == []
    assert rule.detect(too_few) == []
    assert rule.detect(too_fast) == []


def test_interpreter_network_activity_fires_once_per_process():
    events = [
        dns_query(at=0, name="updates.example.net"),
        connection(at=1, dst_ip=C2_IP, dst_port=443),
        connection(at=5, dst_ip=C2_IP, dst_port=443),
        connection(at=9, dst_ip="10.10.10.5", dst_port=445),
    ]

    alert = only(InterpreterNetworkActivity().detect(events))

    assert alert.mitre == ("T1059.001",)
    assert alert.base_severity == "medium"
    assert len(alert.evidence) == 4
    assert alert.entities["process_guid"] == PS_GUID
    assert alert.entities["destinations"] == "10.10.10.5:445, 203.0.113.80:443"
    assert "outside the organisation: 203.0.113.80:443, updates.example.net" in alert.reasons


def test_interpreter_internal_only_traffic_is_low():
    events = [
        dns_query(at=0, name="dc1.lab.local"),
        connection(at=1, dst_ip="10.10.10.11", dst_port=389),
        connection(at=2, dst_ip="10.10.10.11", dst_port=389),
    ]

    alert = only(InterpreterNetworkActivity().detect(events))

    assert alert.base_severity == "low"
    assert "all destinations are internal" in alert.reasons


def test_other_processes_inbound_and_loopback_are_quiet():
    events = [
        connection(at=0, dst_ip=C2_IP, dst_port=443, image=CHROME, guid=UPDATER_GUID),
        dns_query(at=1, name="example.com", image=CHROME, guid=UPDATER_GUID),
        connection(at=2, dst_ip="10.10.10.20", dst_port=5985, src_ip="10.10.10.9", initiated=False),
        connection(at=3, dst_ip="127.0.0.1", dst_port=8080),
    ]

    assert InterpreterNetworkActivity().detect(events) == []


def test_port_scan_fires_on_fifteen_ports_in_a_minute():
    events = [updater_connection(at=2 * n, dst_ip="10.10.10.30", dst_port=port)
              for n, port in enumerate(range(20, 35))]

    alert = only(PortScan().detect(events))

    assert alert.mitre == ("T1046",)
    assert alert.entities["port_count"] == "15"
    assert alert.entities["dst_ip"] == "10.10.10.30"
    assert alert.entities["processes"] == "update.exe"


def test_port_scan_quiet_below_threshold_or_slow():
    fourteen = [updater_connection(at=n, dst_ip="10.10.10.30", dst_port=port)
                for n, port in enumerate(range(20, 34))]
    slow = [updater_connection(at=60 * n, dst_ip="10.10.10.30", dst_port=port)
            for n, port in enumerate(range(20, 35))]  # 15 ports over 14 minutes
    one_port = [updater_connection(at=n, dst_ip="10.10.10.30", dst_port=443) for n in range(30)]
    rule = PortScan()

    assert rule.detect(fourteen) == []
    assert rule.detect(slow) == []
    assert rule.detect(one_port) == []
