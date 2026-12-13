"""Measure message rates, response delays and orphan responses (read-only analysis).

The numbers help to choose firewall thresholds (rate limit, response timeout):
- requests per second for each source and destination, in BENIGN captures and in
  the attack-labeled traffic (external attacker, compromised SCADA);
- delay between a request and its response in the BENIGN captures;
- responses whose request is not in the same capture file, and where in the file
  they appear.

Usage:
    python calibrate_rates.py
    python calibrate_rates.py --max-packets 20000 --log-utc-offset-hours 0
The result is written to calibration.txt in the project folder.
"""

import argparse
from collections import Counter
from pathlib import Path

from evaluate_dataset import load_attack_windows
from evaluation.ground_truth import label_message
from simulator.pcap_reader import PcapReaderService

DEFAULT_DATASET_DIR = Path("dataset") / "Modbus Dataset"
GROUPS = ("benign", "attack external", "attack compromised-scada")
RATE_LIMITS_TO_TRY = (2, 5, 10, 20, 50, 100)
NL = chr(10)

class Recorder:
    """Stands in for the firewall: only remembers the messages the reader finds."""

    def __init__(self):
        self.messages = []

    def inspect_packet(self, packet):
        self.messages.append(packet)
        return {"action": "ALLOW", "rule": None, "reason": "recorded"}

def percentile(sorted_values, fraction):
    index = min(len(sorted_values) - 1, int(fraction * len(sorted_values)))
    return sorted_values[index]

def describe(values, digits=0):
    """Return 'n=... p50=... p99=... max=...' for a list of numbers."""
    if not values:
        return "no data"

    values = sorted(values)

    def show(number):
        return f"{number:.{digits}f}"

    return (
        f"n={len(values)} p50={show(percentile(values, 0.5))} "
        f"p99={show(percentile(values, 0.99))} max={show(values[-1])}"
    )

def group_of(category, scenario, label):
    if category == "benign":
        return "benign"

    if label != "attack":
        return None

    if scenario == "external":
        return "attack external"

    if scenario == "compromised-scada":
        return "attack compromised-scada"

    return None

def parse_args():
    parser = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    parser.add_argument("--dataset", default=str(DEFAULT_DATASET_DIR))
    parser.add_argument("--max-packets", type=int, default=5000)
    parser.add_argument("--log-utc-offset-hours", type=float, default=0.0)
    return parser.parse_args()

def main():
    args = parse_args()
    dataset_dir = Path(args.dataset)
    max_packets = args.max_packets if args.max_packets > 0 else None
    windows = load_attack_windows(dataset_dir, args.log_utc_offset_hours)

    # (source, destination, second) -> number of requests in that second
    all_requests = {name: Counter() for name in GROUPS}
    write_requests = {name: Counter() for name in GROUPS}
    delays = []
    orphan_positions = []
    captures_done = 0

    for category in ("benign", "attack"):
        for pcap_path in sorted((dataset_dir / category).rglob("*.pcap")):
            relative_path = pcap_path.relative_to(dataset_dir)
            scenario = relative_path.parts[1] if category == "attack" else None
            recorder = Recorder()
            PcapReaderService(str(pcap_path)).inspect_capture(
                recorder, max_packets=max_packets, max_messages=10**9, verbose=False
            )
            pending = {}

            for index, packet in enumerate(recorder.messages):
                if packet.transaction_id is None:
                    continue

                if packet.direction == "SCADA_TO_PLC":
                    key = (packet.source_ip, packet.destination_ip, packet.source_port,
                           packet.destination_port, packet.transaction_id)
                    pending[key] = packet.timestamp

                    label = label_message(packet, scenario, windows.get(scenario))
                    group = group_of(category, scenario, label)

                    if group:
                        bucket = (packet.source_ip, packet.destination_ip,
                                  packet.timestamp.replace(microsecond=0))
                        all_requests[group][bucket] += 1

                        if packet.operation == "WRITE":
                            write_requests[group][bucket] += 1

                elif packet.direction == "PLC_TO_SCADA" and category == "benign":
                    key = (packet.destination_ip, packet.source_ip, packet.destination_port,
                           packet.source_port, packet.transaction_id)
                    sent_at = pending.pop(key, None)

                    if sent_at is None:
                        orphan_positions.append(index)
                    else:
                        delays.append((packet.timestamp - sent_at).total_seconds())

            captures_done += 1
            print(f"[{captures_done}] {relative_path.as_posix()}")

    lines = [
        "CALIBRATION (read-only analysis)",
        f"Packets read per capture: {max_packets if max_packets else 'all'}",
        f"Attack log time offset: UTC{args.log_utc_offset_hours:+g} hours",
        "",
        "Requests per second for one source and destination (all requests):"
    ]

    for name in GROUPS:
        lines.append(f"  {name}: {describe(list(all_requests[name].values()))}")

    lines.append("")
    lines.append("WRITE requests per second for one source and destination:")

    for name in GROUPS:
        lines.append(f"  {name}: {describe(list(write_requests[name].values()))}")

    lines.append("")
    lines.append("Seconds with MORE than N requests (all requests), by group:")

    for limit in RATE_LIMITS_TO_TRY:
        counts = ", ".join(
            f"{name}={sum(1 for v in all_requests[name].values() if v > limit)}"
            for name in GROUPS
        )
        lines.append(f"  N={limit}: {counts}")

    lines.append("")
    lines.append("Seconds with MORE than N WRITE requests, by group:")

    for limit in (1, 2, 5, 10):
        counts = ", ".join(
            f"{name}={sum(1 for v in write_requests[name].values() if v > limit)}"
            for name in GROUPS
        )
        lines.append(f"  N={limit}: {counts}")

    lines.append("")
    lines.append("Delay between request and response in BENIGN captures (seconds):")
    lines.append(f"  {describe(delays, digits=4)}")

    for threshold in (1, 5, 30):
        lines.append(f"  responses slower than {threshold} s: {sum(1 for d in delays if d > threshold)}")

    lines.append("")
    lines.append("BENIGN responses whose request is not in the same capture:")
    lines.append(f"  total: {len(orphan_positions)}")
    lines.append(f"  among the first 10 messages of a capture: {sum(1 for p in orphan_positions if p < 10)}")
    lines.append(f"  among the first 100 messages of a capture: {sum(1 for p in orphan_positions if p < 100)}")
    lines.append(f"  positions: {sorted(orphan_positions)[:30]}")

    text = NL.join(lines)
    Path("calibration.txt").write_text(text + NL, encoding="utf-8")

    print()
    print(text)
    print()
    print("Done: calibration.txt")

if __name__ == "__main__":
    main()
