"""Run the firewall on every capture of the CIC Modbus dataset.

Usage:
    python evaluate_dataset.py                    # first 5000 packets of each capture
    python evaluate_dataset.py --max-packets 0    # whole captures (slow)
    python evaluate_dataset.py --dataset "path/to/Modbus Dataset"

Important: the folder (benign / attack) is NOT a per-message label. The attack
captures also contain normal traffic, so the numbers below describe what the
firewall does with the traffic. They are not detection metrics (TP/FP/...).
"""

import argparse
import csv
from collections import Counter
from pathlib import Path

from firewall.logger import FirewallLogger
from firewall.topology import create_firewall
from simulator.pcap_reader import PcapReaderService

DEFAULT_DATASET_DIR = Path("dataset") / "Modbus Dataset"
REPORT_PATH = Path("reports") / "dataset_evaluation.csv"
DEFAULT_MAX_PACKETS = 5000
CATEGORIES = ("benign", "attack")

CSV_FIELDS = [
    "category",
    "group",
    "file",
    "packets_scanned",
    "messages",
    "allowed",
    "blocked",
    "unknown",
    "port502_malformed",
    "stacked_segments",
    "tcp_other_port",
    "not_ipv4_tcp",
    "errors",
    "block_reasons",
    "blocked_sources",
    "error_details"
]

def format_counter(counter):
    return "; ".join(f"{key}: {count}" for key, count in counter.most_common())

def percent(part, whole):
    return f"{100 * part / whole:.2f}%" if whole else "n/a"

def evaluate_capture(pcap_path, category, dataset_dir, max_packets):
    # A new firewall for every capture, so tracked requests never leak between files.
    firewall = create_firewall(logger=FirewallLogger(enabled=False))
    reader = PcapReaderService(str(pcap_path))
    counts = Counter()
    reasons = Counter()
    blocked_sources = Counter()
    error_message = ""
    relative_path = pcap_path.relative_to(dataset_dir)

    try:
        decisions = reader.inspect_capture(
            firewall=firewall,
            max_packets=max_packets,
            max_messages=10**9,
            verbose=False
        )

        counts["messages"] = len(decisions)

        for item in decisions:
            decision = item["decision"]
            action = str(decision.get("action", "UNKNOWN")).upper()

            if action == "ALLOW":
                counts["allowed"] += 1
            elif action == "BLOCK":
                counts["blocked"] += 1
                reasons[str(decision.get("reason", "UNKNOWN"))] += 1
                blocked_sources[item["packet"].source_ip] += 1
            else:
                counts["unknown"] += 1

    except Exception as exc:
        error_message = f"{type(exc).__name__}: {exc}"
        counts["errors"] += 1

    return {
        "category": category,
        "group": "/".join(relative_path.parts[:2]),
        "file": relative_path.as_posix(),
        "packets_scanned": reader.stats["packets_scanned"],
        "messages": counts["messages"],
        "allowed": counts["allowed"],
        "blocked": counts["blocked"],
        "unknown": counts["unknown"],
        "port502_malformed": reader.stats["port502_malformed"],
        "stacked_segments": reader.stats["stacked_segments"],
        "tcp_other_port": reader.stats["tcp_other_port"],
        "not_ipv4_tcp": reader.stats["not_ipv4_tcp"],
        "errors": counts["errors"],
        "block_reasons": format_counter(reasons),
        "blocked_sources": format_counter(blocked_sources),
        "error_details": error_message,
        # Kept for the console summary only (not written to the CSV).
        "_reasons": reasons,
        "_sources": blocked_sources
    }

def print_summary(results, max_packets):
    print("=== Summary ===")

    if max_packets is None:
        print("Whole captures were read.")
    else:
        print(f"NOTE: only the first {max_packets} packets of each capture were read.")

    for category in CATEGORIES:
        rows = [r for r in results if r["category"] == category]

        if not rows:
            continue

        def total(key):
            return sum(r[key] for r in rows)

        messages = total("messages")
        reasons = Counter()
        sources = Counter()

        for row in rows:
            reasons.update(row["_reasons"])
            sources.update(row["_sources"])

        print(f"{category.upper()} ({len(rows)} captures)")
        print(f"  Modbus messages: {messages}")
        print(f"  ALLOW: {total('allowed')} ({percent(total('allowed'), messages)})")
        print(f"  BLOCK: {total('blocked')} ({percent(total('blocked'), messages)})")
        print(f"  Malformed port 502 segments (blocked): {total('port502_malformed')}")
        print(f"  Segments with several Modbus messages (stacked): {total('stacked_segments')}")
        print("  Non-Modbus traffic ignored: "
            f"TCP other ports={total('tcp_other_port')}, "
            f"non IPv4/TCP={total('not_ipv4_tcp')}"
        )
        print(f"  Captures with 0 Modbus messages: {sum(1 for r in rows if r['messages'] == 0)}")
        print(f"  Captures with errors: {total('errors')}")
        print(f"  Block reasons: {format_counter(reasons) or '-'}")
        print(f"  Blocked source IPs: {format_counter(sources) or '-'}")

        print("  Per group (messages / ALLOW / BLOCK):")
        groups = sorted({r["group"] for r in rows})

        for group in groups:
            group_rows = [r for r in rows if r["group"] == group]
            print(
                f"    {group}: "
                f"{sum(r['messages'] for r in group_rows)} / "
                f"{sum(r['allowed'] for r in group_rows)} / "
                f"{sum(r['blocked'] for r in group_rows)}"
            )

    print("Reading guide: BENIGN should be (almost) all ALLOW. ATTACK captures "
        "also contain normal traffic, so their BLOCK share is not a detection rate."
    )

def parse_args():
    parser = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    parser.add_argument(
        "--dataset",
        default=str(DEFAULT_DATASET_DIR),
        help="folder that contains the benign/ and attack/ directories"
    )
    parser.add_argument(
        "--max-packets",
        type=int,
        default=DEFAULT_MAX_PACKETS,
        help="packets read per capture (0 = whole capture)"
    )
    return parser.parse_args()

def main():
    args = parse_args()
    dataset_dir = Path(args.dataset)
    max_packets = args.max_packets if args.max_packets > 0 else None

    if not dataset_dir.exists():
        print(f"Dataset directory does not exist: {dataset_dir}")
        return

    results = []

    for category in CATEGORIES:
        category_dir = dataset_dir / category

        if not category_dir.exists():
            print(f"Directory does not exist: {category_dir}")
            continue

        pcap_files = sorted(category_dir.rglob("*.pcap"))
        print(f"Category {category}: {len(pcap_files)} captures")

        for index, pcap_path in enumerate(pcap_files, start=1):
            result = evaluate_capture(pcap_path, category, dataset_dir, max_packets)
            results.append(result)

            print(
                f"[{index}/{len(pcap_files)}] "
                f"{pcap_path.name} | "
                f"messages={result['messages']} | "
                f"ALLOW={result['allowed']} | "
                f"BLOCK={result['blocked']} | "
                f"errors={result['errors']}"
            )

    REPORT_PATH.parent.mkdir(exist_ok=True)

    with REPORT_PATH.open("w", newline="", encoding="utf-8-sig") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=CSV_FIELDS, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(results)

    print_summary(results, max_packets)
    print(f"Report saved in {REPORT_PATH.resolve()}")

if __name__ == "__main__":
    main()
