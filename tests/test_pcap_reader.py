import pytest

# These tests build small PCAP files with Scapy and run them through the reader.
scapy_all = pytest.importorskip("scapy.all")

from firewall.logger import FirewallLogger
from firewall.topology import IED_IPS, SCADA_IP, create_firewall
from simulator.pcap_reader import PcapReaderService

IED = IED_IPS[0]
EXTERNAL_ATTACKER_IP = "185.175.0.7"

def modbus_frame(transaction_id, function_code, data=b"", protocol_id=0):
    # MBAP header (transaction id, protocol id, length, unit id) + function code + data.
    pdu = bytes([function_code]) + data
    return (
        transaction_id.to_bytes(2, "big")
        + protocol_id.to_bytes(2, "big")
        + (len(pdu) + 1).to_bytes(2, "big")
        + b"\x01"
        + pdu
    )

def tcp_segment(src, dst, sport, dport, payload):
    return (
        scapy_all.Ether()
        / scapy_all.IP(src=src, dst=dst)
        / scapy_all.TCP(sport=sport, dport=dport)
        / scapy_all.Raw(load=payload)
    )

def inspect(tmp_path, segments):
    pcap_file = tmp_path / "capture.pcap"
    scapy_all.wrpcap(str(pcap_file), segments)

    reader = PcapReaderService(str(pcap_file))
    firewall = create_firewall(logger=FirewallLogger(enabled=False))
    decisions = reader.inspect_capture(
        firewall, max_packets=100, max_messages=100, verbose=False
    )

    return reader, decisions

def actions(decisions):
    return [item["decision"]["action"] for item in decisions]

def test_legitimate_read_and_its_response_are_allowed(tmp_path):
    request = modbus_frame(1, 3, b"\x00\x00\x00\x02")
    response = modbus_frame(1, 3, b"\x04\x00\x01\x00\x02")

    _, decisions = inspect(tmp_path, [
        tcp_segment(SCADA_IP, IED, 40000, 502, request),
        tcp_segment(IED, SCADA_IP, 502, 40000, response),
    ])

    assert actions(decisions) == ["ALLOW", "ALLOW"]

def test_write_from_external_attacker_is_blocked(tmp_path):
    write = modbus_frame(5, 5, b"\x00\x01\xff\x00")

    _, decisions = inspect(tmp_path, [
        tcp_segment(EXTERNAL_ATTACKER_IP, IED, 41000, 502, write),
    ])

    assert actions(decisions) == ["BLOCK"]
    assert decisions[0]["decision"]["reason"] == "SOURCE_IP_NOT_ALLOWED"

def test_two_messages_in_one_segment_are_both_inspected(tmp_path):
    payload = modbus_frame(1, 3, b"\x00\x00\x00\x01") + modbus_frame(2, 3, b"\x00\x00\x00\x01")

    _, decisions = inspect(tmp_path, [
        tcp_segment(SCADA_IP, IED, 40000, 502, payload),
    ])

    assert actions(decisions) == ["ALLOW", "ALLOW"]

def test_malformed_port_502_payload_is_counted_as_not_decoded(tmp_path):
    # Protocol ID 7 is invalid for Modbus TCP. At the moment such payloads are
    # only counted, not blocked (known limitation, to be fixed).
    malformed = modbus_frame(1, 3, b"\x00\x00\x00\x01", protocol_id=7)

    reader, decisions = inspect(tmp_path, [
        tcp_segment(SCADA_IP, IED, 40000, 502, malformed),
    ])

    assert decisions == []
    assert reader.stats["port502_undecoded"] == 1

def test_traffic_on_other_ports_is_not_inspected(tmp_path):
    reader, decisions = inspect(tmp_path, [
        tcp_segment(SCADA_IP, IED, 40000, 1099, b"not modbus"),
    ])

    assert decisions == []
    assert reader.stats["tcp_other_port"] == 1
