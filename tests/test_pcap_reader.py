import pytest

# These tests build small PCAP files with Scapy and run them through the reader.
scapy_all = pytest.importorskip("scapy.all")

from firewall.logger import FirewallLogger
from firewall.topology import IED_IPS, SCADA_IP, create_firewall
from simulator.pcap_reader import PcapReaderService

IED = IED_IPS[0]
EXTERNAL_ATTACKER_IP = "185.175.0.7"

READ_DATA = bytes([0, 0, 0, 1])           # start address 0, quantity 1
READ_RESPONSE_DATA = bytes([2, 0, 1])     # byte count 2, one register
WRITE_COIL_DATA = bytes([0, 1, 255, 0])   # coil 1 = ON

def modbus_frame(transaction_id, function_code, data=b"", protocol_id=0):
    # MBAP header (transaction id, protocol id, length, unit id) + function code + data.
    pdu = bytes([function_code]) + data
    return (
        transaction_id.to_bytes(2, "big")
        + protocol_id.to_bytes(2, "big")
        + (len(pdu) + 1).to_bytes(2, "big")
        + bytes([1])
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

def reasons(decisions):
    return [item["decision"]["reason"] for item in decisions]

def test_legitimate_read_and_its_response_are_allowed(tmp_path):
    request = modbus_frame(1, 3, READ_DATA)
    response = modbus_frame(1, 3, READ_RESPONSE_DATA)

    _, decisions = inspect(tmp_path, [
        tcp_segment(SCADA_IP, IED, 40000, 502, request),
        tcp_segment(IED, SCADA_IP, 502, 40000, response),
    ])

    assert actions(decisions) == ["ALLOW", "ALLOW"]

def test_write_from_external_attacker_is_blocked(tmp_path):
    write = modbus_frame(5, 5, WRITE_COIL_DATA)

    _, decisions = inspect(tmp_path, [
        tcp_segment(EXTERNAL_ATTACKER_IP, IED, 41000, 502, write),
    ])

    assert actions(decisions) == ["BLOCK"]
    assert reasons(decisions) == ["SOURCE_IP_NOT_ALLOWED"]

def test_two_messages_in_one_segment_are_both_inspected(tmp_path):
    payload = modbus_frame(1, 3, READ_DATA) + modbus_frame(2, 3, READ_DATA)

    reader, decisions = inspect(tmp_path, [
        tcp_segment(SCADA_IP, IED, 40000, 502, payload),
    ])

    assert actions(decisions) == ["ALLOW", "ALLOW"]
    assert reader.stats["stacked_segments"] == 1

def test_invalid_protocol_id_is_blocked_as_malformed(tmp_path):
    malformed = modbus_frame(1, 3, READ_DATA, protocol_id=7)

    reader, decisions = inspect(tmp_path, [
        tcp_segment(SCADA_IP, IED, 40000, 502, malformed),
    ])

    assert actions(decisions) == ["BLOCK"]
    assert reasons(decisions) == ["MALFORMED_MODBUS_FRAME"]
    assert reader.stats["port502_malformed"] == 1

def test_length_field_larger_than_the_data_is_blocked(tmp_path):
    # Length manipulation: the header announces more bytes than the segment has.
    frame = bytearray(modbus_frame(1, 3, READ_DATA))
    frame[4:6] = (200).to_bytes(2, "big")

    _, decisions = inspect(tmp_path, [
        tcp_segment(SCADA_IP, IED, 40000, 502, bytes(frame)),
    ])

    assert actions(decisions) == ["BLOCK"]
    assert reasons(decisions) == ["MALFORMED_MODBUS_FRAME"]

def test_valid_frame_followed_by_garbage_blocks_the_whole_segment(tmp_path):
    # The valid frame must not be forwarded when the rest of the segment is bad.
    payload = modbus_frame(1, 3, READ_DATA) + bytes([9, 9, 9])

    _, decisions = inspect(tmp_path, [
        tcp_segment(SCADA_IP, IED, 40000, 502, payload),
    ])

    assert actions(decisions) == ["BLOCK"]
    assert reasons(decisions) == ["MALFORMED_MODBUS_FRAME"]

def test_traffic_on_other_ports_is_not_inspected(tmp_path):
    reader, decisions = inspect(tmp_path, [
        tcp_segment(SCADA_IP, IED, 40000, 1099, b"not modbus"),
    ])

    assert decisions == []
    assert reader.stats["tcp_other_port"] == 1


def inspect_with_limit(tmp_path, segments, max_messages_per_segment):
    pcap_file = tmp_path / "capture.pcap"
    scapy_all.wrpcap(str(pcap_file), segments)

    reader = PcapReaderService(
        str(pcap_file), max_messages_per_segment=max_messages_per_segment
    )
    firewall = create_firewall(logger=FirewallLogger(enabled=False))
    decisions = reader.inspect_capture(
        firewall, max_packets=100, max_messages=100, verbose=False
    )

    return reader, decisions

def test_stacked_segment_is_blocked_when_a_limit_is_set(tmp_path):
    payload = modbus_frame(1, 3, READ_DATA) + modbus_frame(2, 3, READ_DATA)

    reader, decisions = inspect_with_limit(tmp_path, [
        tcp_segment(SCADA_IP, IED, 40000, 502, payload),
    ], max_messages_per_segment=1)

    assert actions(decisions) == ["BLOCK"]
    assert reasons(decisions) == ["STACKED_MODBUS_FRAMES"]
    assert reader.stats["stacked_segments"] == 1

def test_single_message_segment_is_allowed_when_a_limit_is_set(tmp_path):
    _, decisions = inspect_with_limit(tmp_path, [
        tcp_segment(SCADA_IP, IED, 40000, 502, modbus_frame(1, 3, READ_DATA)),
    ], max_messages_per_segment=1)

    assert actions(decisions) == ["ALLOW"]

