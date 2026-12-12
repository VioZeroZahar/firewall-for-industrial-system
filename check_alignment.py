"""Estimate the time offset between the attack logs and the PCAP captures.

The attack logs may be written in local time, while the PCAP times are UTC. Labels
are only correct if the two clocks are aligned. This script takes messages between
the compromised SCADA HMI and the IEDs from some compromised-scada captures and
counts how many fall inside the logged attack intervals, for offsets from -12 to
+12 hours. The offset with the clearest peak is the one to pass to
evaluate_dataset.py as --log-utc-offset-hours.

Usage:
    python check_alignment.py
    python check_alignment.py --max-captures 20 --max-packets 5000
"""

import argparse
from datetime import timedelta
from pathlib import Path

from evaluation.ground_truth import COMPROMISED_SCADA_IP, AttackWindows
from simulator.pcap_reader import PcapReaderService

DEFAULT_DATASET_DIR = Path("dataset") / "Modbus Dataset"
SCENARIO = "compromised-scada"
OFFSETS = range(-12, 13)

class Recorder:
    """Stands in for the firewall: only remembers the messages the reader finds."""

    def __init__(self):
        self.messages = []

    def inspect_packet(self, packet):
        self.messages.append(packet)
        return {"action": "ALLOW", "rule": None, "reason": "recorded"}

def spread(items, count):
    """Pick up to count items spread evenly over the list."""
    if len(items) <= count:
        return items

    step = len(items) / count
    return [items[int(index * step)] for index in range(count)]

def parse_args():
    parser = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    parser.add_argument("--dataset", default=str(DEFAULT_DATASET_DIR))
    parser.add_argument("--max-captures", type=int, default=12)
    parser.add_argument("--max-packets", type=int, default=5000)
    return parser.parse_args()

def main():
    args = parse_args()
    scenario_dir = Path(args.dataset) / "attack" / SCENARIO
    log_files = sorted(scenario_dir.rglob("*.csv"))
    pcap_files = spread(sorted(scenario_dir.rglob("*.pcap")), args.max_captures)

    if not log_files or not pcap_files:
        print(f"No logs or captures found in {scenario_dir}")
        return

    windows = AttackWindows.from_logs(log_files)
    print(f"Attack intervals read: {windows.interval_count} (from {windows.event_count} log rows)")

    messages = []

    for pcap_path in pcap_files:
        recorder = Recorder()
        PcapReaderService(str(pcap_path)).inspect_capture(
            recorder, max_packets=args.max_packets, max_messages=10**9, verbose=False
        )

        for packet in recorder.messages:
            if COMPROMISED_SCADA_IP == packet.source_ip:
                messages.append((packet.destination_ip, packet.timestamp))
            elif COMPROMISED_SCADA_IP == packet.destination_ip:
                messages.append((packet.source_ip, packet.timestamp))

    print(f"Messages checked: {len(messages)} (from {len(pcap_files)} captures)")

    if not messages:
        print("No messages between the compromised SCADA HMI and an IED were found.")
        return

    print()
    print("Offset (log time = UTC + offset) -> messages inside an attack interval")

    best_offset = 0
    best_inside = -1

    for offset in OFFSETS:
        shift = timedelta(hours=offset)
        inside = sum(1 for target, moment in messages if windows.contains(target, moment + shift))
        print(f"  {offset:+3d} h: {inside:6d} ({100 * inside / len(messages):5.1f}%)")

        if inside > best_inside:
            best_offset, best_inside = offset, inside

    print()
    print(f"Best offset: {best_offset:+d} hours ({best_inside} of {len(messages)} messages)")
    print("Use it with: python evaluate_dataset.py --log-utc-offset-hours " + str(best_offset))
    print("If several offsets give similar numbers, the alignment is NOT clear: tell me.")

if __name__ == "__main__":
    main()
