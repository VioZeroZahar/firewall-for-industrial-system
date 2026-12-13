"""Simulated attacks that try to get past the dataset firewall rules.

Each scenario sends a few synthetic Modbus messages through a new firewall (the
dataset rules and thresholds) and records what the firewall decides:

- control: a normal message. It must be allowed.
- attack: a message the firewall should stop, fully or partly (floods).
- limitation: an attack that looks like normal traffic. This kind of firewall
  cannot stop it, and the demo says so.
"""

from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta

from firewall.firewall import MALFORMED_OPERATION, STACKED_OPERATION
from firewall.logger import FirewallLogger
from firewall.packet import Packet
from firewall.topology import IED_IPS, SCADA_IP, create_firewall

CONTROL = "control"
ATTACK = "attack"
LIMITATION = "limitation"

START = datetime(2023, 3, 15, 12, 0, 0)
IED = IED_IPS[0]
OTHER_IED = IED_IPS[1]
ATTACKER_IP = "185.175.0.7"
CLIENT_PORT = 40000

@dataclass
class Scenario:
    name: str
    kind: str
    packets: list
    expected: list          # expected action (ALLOW or BLOCK) for every packet
    attack_indexes: list    # which packets are the attack (for a control: all of them)
    reason: str = ""        # block reason that must appear for this scenario
    note: str = ""

def request(seconds, transaction_id, source_ip=SCADA_IP, operation="READ", function_code=3):
    return Packet(
        source_ip=source_ip,
        destination_ip=IED,
        protocol="MODBUS",
        source_port=CLIENT_PORT,
        destination_port=502,
        operation=operation,
        direction="SCADA_TO_PLC",
        timestamp=START + timedelta(seconds=seconds),
        function_code=function_code,
        transaction_id=transaction_id,
    )

def response(seconds, transaction_id, source_ip=IED, function_code=3):
    return Packet(
        source_ip=source_ip,
        destination_ip=SCADA_IP,
        protocol="MODBUS",
        source_port=502,
        destination_port=CLIENT_PORT,
        operation="READ",
        direction="PLC_TO_SCADA",
        timestamp=START + timedelta(seconds=seconds),
        function_code=function_code,
        transaction_id=transaction_id,
    )

def special_segment(operation):
    # Segment the PCAP reader reports as malformed or stacked (no function code).
    return request(0, None, operation=operation, function_code=None)

def build_scenarios():
    write_flood = [
        request(0.05 * i, 100 + i, operation="WRITE", function_code=5) for i in range(10)
    ]
    read_flood = [request(0.005 * i, 200 + i) for i in range(150)]

    return [
        Scenario("Normal read by the SCADA", CONTROL,
                 [request(0, 1)], ["ALLOW"], [0]),
        Scenario("Normal write of one coil by the SCADA", CONTROL,
                 [request(0, 2, operation="WRITE", function_code=5)], ["ALLOW"], [0]),
        Scenario("Normal read and its response", CONTROL,
                 [request(0, 3), response(0.01, 3)], ["ALLOW", "ALLOW"], [0, 1]),

        Scenario("Write from an unknown host (185.175.0.7)", ATTACK,
                 [request(0, 10, source_ip=ATTACKER_IP, operation="WRITE", function_code=5)],
                 ["BLOCK"], [0], reason="SOURCE_IP_NOT_ALLOWED"),
        Scenario("Write of multiple registers (function code 16)", ATTACK,
                 [request(0, 11, operation="WRITE", function_code=16)],
                 ["BLOCK"], [0], reason="FUNCTION_CODE_NOT_ALLOWED"),
        Scenario("Read/write of multiple registers (function code 23)", ATTACK,
                 [request(0, 12, operation="READ_WRITE", function_code=23)],
                 ["BLOCK"], [0], reason="OPERATION_NOT_ALLOWED"),
        Scenario("Diagnostics request (function code 8)", ATTACK,
                 [request(0, 13, operation="OTHER", function_code=8)],
                 ["BLOCK"], [0], reason="OPERATION_NOT_ALLOWED"),
        Scenario("Malformed frame (wrong length or protocol ID)", ATTACK,
                 [special_segment(MALFORMED_OPERATION)],
                 ["BLOCK"], [0], reason="MALFORMED_MODBUS_FRAME"),
        Scenario("Several requests stacked in one segment", ATTACK,
                 [special_segment(STACKED_OPERATION)],
                 ["BLOCK"], [0], reason="STACKED_MODBUS_FRAMES"),
        Scenario("Flood of 10 writes from the SCADA address", ATTACK,
                 write_flood, ["ALLOW"] * 2 + ["BLOCK"] * 8, list(range(10)),
                 reason="RATE_LIMIT_EXCEEDED"),
        Scenario("Flood of 150 reads from the SCADA address", ATTACK,
                 read_flood, ["ALLOW"] * 100 + ["BLOCK"] * 50, list(range(150)),
                 reason="RATE_LIMIT_EXCEEDED"),
        Scenario("Replay of a response that was already delivered", ATTACK,
                 [request(0, 300), response(0.01, 300), response(0.5, 300)],
                 ["ALLOW", "ALLOW", "BLOCK"], [2], reason="UNSOLICITED_PLC_RESPONSE"),
        Scenario("Response with a guessed transaction ID", ATTACK,
                 [response(0, 999)], ["BLOCK"], [0], reason="UNSOLICITED_PLC_RESPONSE"),
        Scenario("Response from a different IED", ATTACK,
                 [request(0, 400), response(0.01, 400, source_ip=OTHER_IED)],
                 ["ALLOW", "BLOCK"], [1], reason="UNSOLICITED_PLC_RESPONSE"),
        Scenario("Response delayed by 90 seconds", ATTACK,
                 [request(0, 500), response(90, 500)],
                 ["ALLOW", "BLOCK"], [1], reason="UNSOLICITED_PLC_RESPONSE"),

        Scenario("Spoofed SCADA address, normal read at a normal rate", LIMITATION,
                 [request(0, 600)], ["ALLOW"], [0],
                 note="looks exactly like a normal read"),
        Scenario("Falsified values inside a matching response", LIMITATION,
                 [request(0, 700), response(0.01, 700)], ["ALLOW", "ALLOW"], [1],
                 note="register values are not inspected"),
    ]

def verdict(kind, blocked, total):
    if kind == CONTROL:
        return "ALLOWED" if blocked == 0 else "WRONGLY BLOCKED"

    if blocked == total:
        return "BLOCKED"

    if blocked == 0:
        return "NOT BLOCKED"

    return f"PARTLY BLOCKED ({blocked} of {total})"

def run_scenario(scenario):
    """Send the scenario through a new firewall and describe what happened."""
    firewall = create_firewall(logger=FirewallLogger(enabled=False))
    decisions = [firewall.inspect_packet(packet) for packet in scenario.packets]
    actions = [decision["action"] for decision in decisions]
    reasons = Counter(
        decision["reason"] for decision in decisions if decision["action"] == "BLOCK"
    )
    total = len(scenario.attack_indexes)
    blocked = sum(1 for index in scenario.attack_indexes if actions[index] == "BLOCK")

    return {
        "scenario": scenario,
        "actions": actions,
        "reasons": reasons,
        "as_expected": actions == scenario.expected,
        "verdict": verdict(scenario.kind, blocked, total),
    }

def run_all():
    return [run_scenario(scenario) for scenario in build_scenarios()]
