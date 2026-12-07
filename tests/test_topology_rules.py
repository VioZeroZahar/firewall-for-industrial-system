from datetime import datetime

import pytest

from firewall.logger import FirewallLogger
from firewall.packet import Packet
from firewall.topology import IED_IPS, SCADA_IP, SCADA_IPS, SECURE_SCADA_IP, create_firewall

IED = IED_IPS[0]
EXTERNAL_ATTACKER_IP = "185.175.0.7"  # attacker in the external attack captures
CENTRAL_AGENT_IP = "185.175.0.6"      # central agent, has no Modbus role

def make_firewall():
    return create_firewall(logger=FirewallLogger(enabled=False))

def make_request(
    source_ip=SCADA_IP,
    destination_ip=IED,
    operation="READ",
    function_code=3,
    transaction_id=1,
):
    return Packet(
        source_ip=source_ip,
        destination_ip=destination_ip,
        protocol="MODBUS",
        source_port=40000,
        destination_port=502,
        operation=operation,
        direction="SCADA_TO_PLC",
        timestamp=datetime.now(),
        function_code=function_code,
        transaction_id=transaction_id,
    )

def make_response(
    source_ip=IED,
    destination_ip=SCADA_IP,
    function_code=3,
    transaction_id=1,
):
    return Packet(
        source_ip=source_ip,
        destination_ip=destination_ip,
        protocol="MODBUS",
        source_port=502,
        destination_port=40000,
        operation="READ",
        direction="PLC_TO_SCADA",
        timestamp=datetime.now(),
        function_code=function_code,
        transaction_id=transaction_id,
    )

@pytest.mark.parametrize("ied_ip", IED_IPS)
def test_scada_read_to_every_ied_is_allowed(ied_ip):
    decision = make_firewall().inspect_packet(make_request(destination_ip=ied_ip))

    assert decision["action"] == "ALLOW"

@pytest.mark.parametrize("scada_ip", SCADA_IPS)
def test_both_scada_hmis_can_read_from_an_ied(scada_ip):
    decision = make_firewall().inspect_packet(make_request(source_ip=scada_ip))

    assert decision["action"] == "ALLOW"

def test_response_to_the_secure_scada_hmi_is_allowed():
    firewall = make_firewall()
    firewall.inspect_packet(make_request(source_ip=SECURE_SCADA_IP))

    decision = firewall.inspect_packet(make_response(destination_ip=SECURE_SCADA_IP))

    assert decision["action"] == "ALLOW"
    assert decision["rule"] == "Authorized PLC Response"

def test_scada_single_register_write_is_allowed():
    # Legitimate writes (function code 6) exist in the BENIGN captures.
    request = make_request(operation="WRITE", function_code=6)

    assert make_firewall().inspect_packet(request)["action"] == "ALLOW"

def test_response_to_authorized_request_is_allowed():
    firewall = make_firewall()
    firewall.inspect_packet(make_request())

    decision = firewall.inspect_packet(make_response())

    assert decision["action"] == "ALLOW"
    assert decision["rule"] == "Authorized PLC Response"

def test_exception_response_to_authorized_request_is_allowed():
    firewall = make_firewall()
    firewall.inspect_packet(make_request(function_code=5, operation="WRITE"))

    decision = firewall.inspect_packet(make_response(function_code=0x85))

    assert decision["action"] == "ALLOW"

def test_write_from_external_attacker_is_blocked():
    request = make_request(
        source_ip=EXTERNAL_ATTACKER_IP, operation="WRITE", function_code=5
    )

    decision = make_firewall().inspect_packet(request)

    assert decision["action"] == "BLOCK"
    assert decision["reason"] == "SOURCE_IP_NOT_ALLOWED"

def test_modbus_request_from_the_central_agent_is_blocked():
    request = make_request(source_ip=CENTRAL_AGENT_IP)

    decision = make_firewall().inspect_packet(request)

    assert decision["action"] == "BLOCK"
    assert decision["reason"] == "SOURCE_IP_NOT_ALLOWED"

def test_scada_request_to_unknown_destination_is_blocked():
    request = make_request(destination_ip="185.175.0.99")

    decision = make_firewall().inspect_packet(request)

    assert decision["action"] == "BLOCK"
    assert decision["reason"] == "DESTINATION_IP_NOT_ALLOWED"

def test_request_started_by_an_ied_is_blocked():
    request = make_request(source_ip=IED, destination_ip=SCADA_IP)

    assert make_firewall().inspect_packet(request)["action"] == "BLOCK"

def test_diagnostics_function_code_is_blocked():
    # Function code 8 is classified as OTHER and has no allow rule.
    request = make_request(operation="OTHER", function_code=8)

    decision = make_firewall().inspect_packet(request)

    assert decision["action"] == "BLOCK"
    assert decision["reason"] == "OPERATION_NOT_ALLOWED"

def test_read_write_multiple_registers_is_blocked():
    request = make_request(operation="READ_WRITE", function_code=23)

    assert make_firewall().inspect_packet(request)["action"] == "BLOCK"

def test_unsolicited_response_is_blocked():
    decision = make_firewall().inspect_packet(make_response(transaction_id=77))

    assert decision["action"] == "BLOCK"
    assert decision["reason"] == "UNSOLICITED_PLC_RESPONSE"

def test_response_from_a_different_ied_is_blocked():
    # Request went to IED_IPS[0]; a response with the same transaction ID but
    # from another IED must not be accepted.
    firewall = make_firewall()
    firewall.inspect_packet(make_request(destination_ip=IED_IPS[0]))

    decision = firewall.inspect_packet(make_response(source_ip=IED_IPS[1]))

    assert decision["action"] == "BLOCK"
    assert decision["reason"] == "UNSOLICITED_PLC_RESPONSE"
