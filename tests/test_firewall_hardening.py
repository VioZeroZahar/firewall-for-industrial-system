from datetime import datetime, timedelta

import pytest

from firewall.firewall import Firewall, MALFORMED_OPERATION
from firewall.logger import FirewallLogger
from firewall.packet import Packet
from firewall.rules import FirewallRule
from firewall.topology import IED_IPS, SCADA_IP, create_firewall

IED = IED_IPS[0]
START = datetime(2023, 3, 12, 12, 0, 0)

def make_firewall(**options):
    return create_firewall(logger=FirewallLogger(enabled=False), **options)

def make_request(
    operation="READ",
    function_code=3,
    transaction_id=1,
    timestamp=START,
):
    return Packet(
        source_ip=SCADA_IP,
        destination_ip=IED,
        protocol="MODBUS",
        source_port=40000,
        destination_port=502,
        operation=operation,
        direction="SCADA_TO_PLC",
        timestamp=timestamp,
        function_code=function_code,
        transaction_id=transaction_id,
    )

def make_response(timestamp, function_code=3, transaction_id=1):
    return Packet(
        source_ip=IED,
        destination_ip=SCADA_IP,
        protocol="MODBUS",
        source_port=502,
        destination_port=40000,
        operation="READ",
        direction="PLC_TO_SCADA",
        timestamp=timestamp,
        function_code=function_code,
        transaction_id=transaction_id,
    )

# --- malformed frames (fail closed) ---

def test_malformed_frame_is_blocked_even_if_a_rule_would_allow_it():
    # A rule that explicitly lists MALFORMED must still not let it through.
    permissive_rule = FirewallRule(
        name="Permissive",
        allowed_source_ips=[SCADA_IP],
        allowed_destination_ips=[IED],
        allowed_protocols=["MODBUS"],
        allowed_destination_ports=[502],
        allowed_operations=["READ", "WRITE", MALFORMED_OPERATION],
        allowed_directions=["SCADA_TO_PLC"],
    )
    firewall = Firewall([permissive_rule], logger=FirewallLogger(enabled=False))
    packet = make_request(
        operation=MALFORMED_OPERATION, function_code=None, transaction_id=None
    )

    decision = firewall.inspect_packet(packet)

    assert decision["action"] == "BLOCK"
    assert decision["reason"] == "MALFORMED_MODBUS_FRAME"

# --- function code whitelist ---

@pytest.mark.parametrize("function_code", [1, 2, 3, 4])
def test_whitelisted_read_function_codes_are_allowed(function_code):
    request = make_request(function_code=function_code)

    assert make_firewall().inspect_packet(request)["action"] == "ALLOW"

@pytest.mark.parametrize("function_code", [5, 6])
def test_whitelisted_write_function_codes_are_allowed(function_code):
    request = make_request(operation="WRITE", function_code=function_code)

    assert make_firewall().inspect_packet(request)["action"] == "ALLOW"

@pytest.mark.parametrize("function_code", [15, 16, 22])
def test_other_write_function_codes_are_blocked(function_code):
    request = make_request(operation="WRITE", function_code=function_code)

    decision = make_firewall().inspect_packet(request)

    assert decision["action"] == "BLOCK"
    assert decision["reason"] == "FUNCTION_CODE_NOT_ALLOWED"

def test_request_without_function_code_is_blocked_when_whitelist_is_set():
    request = make_request(function_code=None, transaction_id=None)

    decision = make_firewall().inspect_packet(request)

    assert decision["action"] == "BLOCK"
    assert decision["reason"] == "FUNCTION_CODE_NOT_ALLOWED"

def test_rule_without_whitelist_accepts_any_function_code():
    rule = FirewallRule(
        name="No whitelist",
        allowed_source_ips=[SCADA_IP],
        allowed_destination_ips=[IED],
        allowed_protocols=["MODBUS"],
        allowed_destination_ports=[502],
        allowed_operations=["WRITE"],
        allowed_directions=["SCADA_TO_PLC"],
    )
    firewall = Firewall([rule], logger=FirewallLogger(enabled=False))
    request = make_request(operation="WRITE", function_code=16)

    assert firewall.inspect_packet(request)["action"] == "ALLOW"

# --- request timeout uses packet (capture) time ---

def test_response_inside_the_timeout_is_allowed():
    firewall = make_firewall(request_timeout=5.0)
    firewall.inspect_packet(make_request())

    response = make_response(START + timedelta(seconds=2))

    assert firewall.inspect_packet(response)["action"] == "ALLOW"

def test_late_response_is_blocked_without_waiting_in_real_time():
    # The response is processed immediately, but its capture timestamp is
    # 6 seconds after the request, so the 5 second timeout has passed.
    firewall = make_firewall(request_timeout=5.0)
    firewall.inspect_packet(make_request())

    response = make_response(START + timedelta(seconds=6))
    decision = firewall.inspect_packet(response)

    assert decision["action"] == "BLOCK"
    assert decision["reason"] == "UNSOLICITED_PLC_RESPONSE"
