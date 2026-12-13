"""Network topology of the CIC Modbus 2023 dataset and the firewall rules built from it.

Device roles, as documented in the dataset README:
- 185.175.0.2  Secure SCADA HMI  (legitimate Modbus client)
- 185.175.0.3  Normal SCADA HMI  (legitimate Modbus client)
- 185.175.0.4  IED1A (secure IED)
- 185.175.0.5  IED1B (normal IED)
- 185.175.0.8  IED4C (secure IED)
- 185.175.0.6  Central Agent (no Modbus traffic in the captures)
- 185.175.0.7  Attacker

In the BENIGN captures only the normal SCADA HMI (.3) sends requests. The secure
SCADA HMI (.2) appears in the compromised-ied captures. The IEDs only answer
requests on port 502.

Any other address is not part of the allowed conversation and is blocked by the
default-deny policy.
"""

from firewall.firewall import Firewall
from firewall.rules import FirewallRule

SECURE_SCADA_IP = "185.175.0.2"
SCADA_IP = "185.175.0.3"
SCADA_IPS = [SECURE_SCADA_IP, SCADA_IP]
IED_IPS = ["185.175.0.4", "185.175.0.5", "185.175.0.8"]
MODBUS_PORT = 502

# Function codes seen in the BENIGN captures: 1-4 read coils / discrete inputs /
# holding registers / input registers, 5 write single coil, 6 write single register.
ALLOWED_FUNCTION_CODES = [1, 2, 3, 4, 5, 6]

# Thresholds chosen from the measurements in the BENIGN captures (calibrate_rates.py):
# - one source and one destination sent at most 44 requests and 1 WRITE in a
#   fixed second, so a sliding second cannot exceed 88 requests and 2 WRITEs;
# - the slowest benign response took 47.2 seconds.
MAX_REQUESTS_PER_SECOND = 100
MAX_WRITES_PER_SECOND = 2
REQUEST_TIMEOUT_SECONDS = 60.0

# BENIGN captures have no segment with more than one Modbus message.
MAX_MESSAGES_PER_SEGMENT = 1

def build_rules():
    """Return the allow rules. Everything that matches no rule is blocked.

    WRITE is allowed here because the BENIGN captures contain legitimate
    single-coil / single-register writes (function codes 5 and 6) sent by the
    SCADA. They are only accepted from a SCADA HMI towards an IED, and only for
    the function codes in ALLOWED_FUNCTION_CODES. PLC responses need no rule:
    the firewall allows them only if they match an earlier, authorized request.
    """
    return [
        FirewallRule(
            name="SCADA to IED",
            allowed_source_ips=list(SCADA_IPS),
            allowed_destination_ips=list(IED_IPS),
            allowed_protocols=["MODBUS"],
            allowed_destination_ports=[MODBUS_PORT],
            allowed_operations=["READ", "WRITE"],
            allowed_directions=["SCADA_TO_PLC"],
            allowed_function_codes=list(ALLOWED_FUNCTION_CODES),
        )
    ]

def create_firewall(**firewall_options):
    """Create a Firewall with the dataset rules and thresholds.

    Extra options go to Firewall and replace the defaults. Pass None to
    max_requests_per_window or max_writes_per_window to switch a rate limit off.
    """
    firewall_options.setdefault("request_timeout", REQUEST_TIMEOUT_SECONDS)
    firewall_options.setdefault("max_requests_per_window", MAX_REQUESTS_PER_SECOND)
    firewall_options.setdefault("max_writes_per_window", MAX_WRITES_PER_SECOND)

    return Firewall(rules=build_rules(), **firewall_options)
