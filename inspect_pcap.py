"""Run the firewall on ONE capture and print every Modbus message and decision.

Usage:
    python inspect_pcap.py "dataset/Modbus Dataset/benign/scada-hmi/<folder>/<file>.pcap"
"""

import sys

from firewall.topology import create_firewall
from simulator.pcap_reader import PcapReaderService

def main():
    if len(sys.argv) != 2:
        print(__doc__)
        return

    firewall = create_firewall()
    reader = PcapReaderService(sys.argv[1])

    reader.inspect_capture(firewall=firewall, max_packets=5000, max_messages=30)

if __name__ == "__main__":
    main()
