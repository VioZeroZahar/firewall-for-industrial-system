"""Network topology of the CIC Modbus 2023 dataset and the firewall rules built from it.

The roles below were identified by scanning the dataset captures:
- 185.175.0.3 is the SCADA/HMI. It is the only host that sends Modbus requests
  in the BENIGN captures.
- 185.175.0.4, 185.175.0.5 and 185.175.0.8 are the IEDs (ied1a, ied1b, ied4c,
  matching the capture folder names). They only answer requests on port 502.

Any other address (for example 185.175.0.7 in the external attack captures, or
185.175.0.2 in the compromised-ied captures) is not part of the allowed
conversation and is blocked by the default-deny policy.
"""

from firewall.firewall import Firewall
from firewall.rules import FirewallRule

SCADA_IP = "185.175.0.3"
IED_IPS = ["185.175.0.4", "185.175.0.5", "185.175.0.8"]
MODBUS_PORT = 502

def build_rules():
    """Return the allow rules. Everything that matches no rule is blocked.

    WRITE is allowed here because the BENIGN captures contain legitimate
    single-coil / single-register writes (function codes 5 and 6) sent by the
    SCADA. They are only accepted from the SCADA towards an IED. PLC responses
    need no rule: the firewall allows them only if they match an earlier,
    authorized request.
    """
    return [
        FirewallRule(
            name="SCADA to IED",
            allowed_source_ips=[SCADA_IP],
            allowed_destination_ips=list(IED_IPS),
            allowed_protocols=["MODBUS"],
            allowed_destination_ports=[MODBUS_PORT],
            allowed_operations=["READ", "WRITE"],
            allowed_directions=["SCADA_TO_PLC"],
        )
    ]

def create_firewall(**firewall_options):
    """Create a Firewall with the dataset rules (extra options go to Firewall)."""
    return Firewall(rules=build_rules(), **firewall_options)
