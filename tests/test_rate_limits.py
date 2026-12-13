from datetime import datetime, timedelta

import pytest

from firewall.firewall import STACKED_OPERATION, Firewall
from firewall.logger import FirewallLogger
from firewall.packet import Packet
from firewall.topology import IED_IPS, SCADA_IP, build_rules, create_firewall

IED = IED_IPS[0]
START = datetime(2023, 3, 15, 12, 0, 0)

def make_firewall(**options):
    return create_firewall(logger=FirewallLogger(enabled=False), **options)

def make_request(seconds, operation="READ", function_code=3, destination_ip=IED, transaction_id=1):
    return Packet(
        source_ip=SCADA_IP,
        destination_ip=destination_ip,
        protocol="MODBUS",
        source_port=40000,
        destination_port=502,
        operation=operation,
        direction="SCADA_TO_PLC",
        timestamp=START + timedelta(seconds=seconds),
        function_code=function_code,
        transaction_id=transaction_id,
    )

def decisions(firewall, packets):
    return [firewall.inspect_packet(packet) for packet in packets]

# --- request rate ---

def test_requests_over_the_limit_inside_one_second_are_blocked():
    firewall = make_firewall(max_requests_per_window=5)
    packets = [make_request(0.1 * i, transaction_id=i) for i in range(8)]

    results = decisions(firewall, packets)

    assert [r["action"] for r in results] == ["ALLOW"] * 5 + ["BLOCK"] * 3
    assert results[5]["reason"] == "RATE_LIMIT_EXCEEDED"

def test_requests_are_allowed_again_after_the_window_passes():
    firewall = make_firewall(max_requests_per_window=2)
    packets = [make_request(0, transaction_id=1), make_request(0.1, transaction_id=2),
               make_request(0.2, transaction_id=3), make_request(2.0, transaction_id=4)]

    results = decisions(firewall, packets)

    assert [r["action"] for r in results] == ["ALLOW", "ALLOW", "BLOCK", "ALLOW"]

def test_a_flood_stays_blocked_until_it_stops():
    # Blocked requests are counted too: a message 0.9 s after the flood is still blocked.
    firewall = make_firewall(max_requests_per_window=3)
    flood = [make_request(0.05 * i, transaction_id=i) for i in range(10)]
    decisions(firewall, flood)

    still_flooding = firewall.inspect_packet(make_request(1.3, transaction_id=50))
    after_pause = firewall.inspect_packet(make_request(3.0, transaction_id=51))

    assert still_flooding["action"] == "BLOCK"
    assert after_pause["action"] == "ALLOW"

def test_limits_are_counted_for_each_destination_separately():
    firewall = make_firewall(max_requests_per_window=3)
    decisions(firewall, [make_request(0.1 * i, transaction_id=i) for i in range(6)])

    other_ied = firewall.inspect_packet(make_request(0.7, destination_ip=IED_IPS[1], transaction_id=90))

    assert other_ied["action"] == "ALLOW"

# --- write rate ---

def test_writes_over_the_limit_are_blocked_but_reads_still_pass():
    firewall = make_firewall(max_writes_per_window=2)
    writes = [make_request(0.1 * i, operation="WRITE", function_code=5, transaction_id=i)
              for i in range(4)]

    results = decisions(firewall, writes)
    read = firewall.inspect_packet(make_request(0.5, transaction_id=70))

    assert [r["action"] for r in results] == ["ALLOW", "ALLOW", "BLOCK", "BLOCK"]
    assert results[2]["reason"] == "RATE_LIMIT_EXCEEDED"
    assert read["action"] == "ALLOW"

def test_one_write_per_second_is_always_allowed():
    # The BENIGN captures never have more than one WRITE per second.
    firewall = make_firewall()
    writes = [make_request(i, operation="WRITE", function_code=6, transaction_id=i)
              for i in range(20)]

    assert all(r["action"] == "ALLOW" for r in decisions(firewall, writes))

# --- defaults ---

def test_firewall_has_no_rate_limit_unless_it_is_configured():
    firewall = Firewall(build_rules(), logger=FirewallLogger(enabled=False))
    packets = [make_request(0.001 * i, operation="WRITE", function_code=5, transaction_id=i)
               for i in range(300)]

    assert all(r["action"] == "ALLOW" for r in decisions(firewall, packets))

def test_dataset_firewall_blocks_the_third_write_in_a_second():
    firewall = make_firewall()
    writes = [make_request(0.1 * i, operation="WRITE", function_code=5, transaction_id=i)
              for i in range(3)]

    results = decisions(firewall, writes)

    assert [r["action"] for r in results] == ["ALLOW", "ALLOW", "BLOCK"]

def test_dataset_firewall_allows_a_burst_like_the_benign_traffic():
    # The BENIGN captures reach 44 requests in one second.
    firewall = make_firewall()
    burst = [make_request(0.02 * i, transaction_id=i) for i in range(44)]

    assert all(r["action"] == "ALLOW" for r in decisions(firewall, burst))

def test_dataset_firewall_blocks_a_flood_of_requests():
    firewall = make_firewall()
    flood = [make_request(0.001 * i, transaction_id=i) for i in range(300)]

    results = decisions(firewall, flood)

    assert results[99]["action"] == "ALLOW"
    assert results[100]["action"] == "BLOCK"

def test_invalid_rate_window_is_rejected():
    with pytest.raises(ValueError):
        Firewall(build_rules(), logger=FirewallLogger(enabled=False), rate_window=0)

# --- stacked frames ---

def test_stacked_segment_is_blocked():
    packet = make_request(0, operation=STACKED_OPERATION, function_code=None, transaction_id=None)

    decision = make_firewall().inspect_packet(packet)

    assert decision["action"] == "BLOCK"
    assert decision["reason"] == "STACKED_MODBUS_FRAMES"
