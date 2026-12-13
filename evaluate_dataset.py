"""Run the firewall on every capture of the CIC Modbus dataset.

Usage:
    python evaluate_dataset.py                    # first 5000 packets of each capture
    python evaluate_dataset.py --max-packets 0    # whole captures (slow)
    python evaluate_dataset.py --dataset "path/to/Modbus Dataset"
    python evaluate_dataset.py --log-utc-offset-hours 3   # attack logs are UTC+3
    python evaluate_dataset.py --max-writes-per-second 0  # switch the WRITE limit off

The firewall settings (timeout, rate limits, stacked frames) default to the values
in firewall/topology.py. A value of 0 switches a limit off, which is useful to
compare results with and without a rule.

Every run is saved in its own folder, reports/runs/<date_time>/, so earlier
results are never overwritten:
    dataset_evaluation.csv   one row per capture
    summary.txt              the summary printed at the end

Metrics (TP, FP, FN, TN, precision, recall, F1, accuracy) use approximate
per-message labels built from the attack logs (see evaluation/ground_truth.py).
The capture folder alone is not a label: attack captures also contain normal traffic.
"""

import argparse
import csv
from collections import Counter
from datetime import datetime
from pathlib import Path

from evaluation.ground_truth import AttackWindows, label_message
from evaluation.metrics import compute_metrics, format_rate
from firewall.logger import FirewallLogger
from firewall.topology import (
    MAX_MESSAGES_PER_SEGMENT,
    MAX_REQUESTS_PER_SECOND,
    MAX_WRITES_PER_SECOND,
    REQUEST_TIMEOUT_SECONDS,
    create_firewall,
)
from simulator.pcap_reader import PcapReaderService

DEFAULT_DATASET_DIR = Path("dataset") / "Modbus Dataset"
DEFAULT_OUTPUT_DIR = Path("reports") / "runs"
DEFAULT_MAX_PACKETS = 5000
CATEGORIES = ("benign", "attack")
LOG_SCENARIOS = ("compromised-scada", "compromised-ied")
SCENARIOS = ("external", "compromised-scada", "compromised-ied")
CONFUSION_KEYS = ("tp", "fp", "fn", "tn")

CSV_FIELDS = [
    "category",
    "group",
    "file",
    "packets_scanned",
    "messages",
    "allowed",
    "blocked",
    "unknown",
    "tp",
    "fp",
    "fn",
    "tn",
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

def load_attack_windows(dataset_dir, utc_offset_hours):
    """Read the attack logs of the scenarios that need them."""
    windows = {}

    for scenario in LOG_SCENARIOS:
        log_files = sorted((dataset_dir / "attack" / scenario).rglob("*.csv"))

        if log_files:
            windows[scenario] = AttackWindows.from_logs(log_files, utc_offset_hours)

    return windows

def evaluate_capture(pcap_path, category, dataset_dir, max_packets, windows, settings):
    # A new firewall for every capture, so tracked requests never leak between files.
    firewall = create_firewall(logger=FirewallLogger(enabled=False), **settings["firewall"])
    reader = PcapReaderService(
        str(pcap_path), max_messages_per_segment=settings["max_messages_per_segment"]
    )
    counts = Counter()
    reasons = Counter()
    blocked_sources = Counter()
    error_message = ""
    relative_path = pcap_path.relative_to(dataset_dir)
    scenario = relative_path.parts[1] if category == "attack" else None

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

            label = label_message(item["packet"], scenario, windows.get(scenario))

            if label is not None and action in ("ALLOW", "BLOCK"):
                if label == "attack":
                    counts["tp" if action == "BLOCK" else "fn"] += 1
                else:
                    counts["fp" if action == "BLOCK" else "tn"] += 1

    except Exception as exc:
        error_message = f"{type(exc).__name__}: {exc}"
        counts["errors"] += 1

    return {
        "category": category,
        "scenario": scenario,
        "group": "/".join(relative_path.parts[:2]),
        "file": relative_path.as_posix(),
        "packets_scanned": reader.stats["packets_scanned"],
        "messages": counts["messages"],
        "allowed": counts["allowed"],
        "blocked": counts["blocked"],
        "unknown": counts["unknown"],
        "tp": counts["tp"],
        "fp": counts["fp"],
        "fn": counts["fn"],
        "tn": counts["tn"],
        "port502_malformed": reader.stats["port502_malformed"],
        "stacked_segments": reader.stats["stacked_segments"],
        "tcp_other_port": reader.stats["tcp_other_port"],
        "not_ipv4_tcp": reader.stats["not_ipv4_tcp"],
        "errors": counts["errors"],
        "block_reasons": format_counter(reasons),
        "blocked_sources": format_counter(blocked_sources),
        "error_details": error_message,
        # Kept for the summary only (not written to the CSV).
        "_reasons": reasons,
        "_sources": blocked_sources
    }

def confusion_totals(rows):
    return {key: sum(row[key] for row in rows) for key in CONFUSION_KEYS}

def metrics_line(name, totals):
    metrics = compute_metrics(**totals)

    return (
        f"  {name}: TP={totals['tp']} FN={totals['fn']} FP={totals['fp']} TN={totals['tn']}"
        f" | precision={format_rate(metrics['precision'])}"
        f" recall={format_rate(metrics['recall'])}"
        f" F1={format_rate(metrics['f1'])}"
        f" accuracy={format_rate(metrics['accuracy'])}"
    )

def benign_line(totals):
    # The benign captures contain no attacks, so only the false positives matter.
    metrics = compute_metrics(**totals)

    return (
        f"  benign captures: FP={totals['fp']} TN={totals['tn']}"
        f" | false positive rate={format_rate(metrics['false_positive_rate'])}"
    )

def build_metrics_summary(results):
    """Return the metrics section of the summary as text lines."""
    benign_rows = [r for r in results if r["category"] == "benign"]
    attack_rows = [r for r in results if r["category"] == "attack"]

    if not attack_rows:
        return []

    lines = [
        "",
        "METRICS (approximate labels, positive = attack, BLOCK = predicted attack)",
        benign_line(confusion_totals(benign_rows)),
    ]
    reliable_rows = list(benign_rows)

    for scenario in SCENARIOS:
        rows = [r for r in attack_rows if r["scenario"] == scenario]

        if not rows:
            continue

        note = " (labels less reliable)" if scenario == "compromised-ied" else ""
        lines.append(metrics_line(scenario + note, confusion_totals(rows)))

        if scenario != "compromised-ied":
            reliable_rows.extend(rows)

    lines.append(
        metrics_line("OVERALL (benign + external + compromised-scada)", confusion_totals(reliable_rows))
    )
    lines.append(
        "  Labels come from the attack logs (time interval + target IP). Normal traffic "
        "inside an attack interval counts as attack."
    )

    return lines

def build_summary(results, max_packets):
    """Return the summary as a list of text lines."""
    lines = []

    if max_packets is None:
        lines.append("Whole captures were read.")
    else:
        lines.append(f"NOTE: only the first {max_packets} packets of each capture were read.")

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

        lines.append("")
        lines.append(f"{category.upper()} ({len(rows)} captures)")
        lines.append(f"  Modbus messages: {messages}")
        lines.append(f"  ALLOW: {total('allowed')} ({percent(total('allowed'), messages)})")
        lines.append(f"  BLOCK: {total('blocked')} ({percent(total('blocked'), messages)})")
        lines.append(f"  Malformed port 502 segments (blocked): {total('port502_malformed')}")
        lines.append(f"  Segments with several Modbus messages (stacked): {total('stacked_segments')}")
        lines.append(
            "  Non-Modbus traffic ignored: "
            f"TCP other ports={total('tcp_other_port')}, "
            f"non IPv4/TCP={total('not_ipv4_tcp')}"
        )
        lines.append(f"  Captures with 0 Modbus messages: {sum(1 for r in rows if r['messages'] == 0)}")
        lines.append(f"  Captures with errors: {total('errors')}")
        lines.append(f"  Block reasons: {format_counter(reasons) or '-'}")
        lines.append(f"  Blocked source IPs: {format_counter(sources) or '-'}")
        lines.append("  Per group (messages / ALLOW / BLOCK):")

        for group in sorted({r["group"] for r in rows}):
            group_rows = [r for r in rows if r["group"] == group]
            lines.append(
                f"    {group}: "
                f"{sum(r['messages'] for r in group_rows)} / "
                f"{sum(r['allowed'] for r in group_rows)} / "
                f"{sum(r['blocked'] for r in group_rows)}"
            )

    lines.extend(build_metrics_summary(results))

    return lines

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
    parser.add_argument(
        "--output-dir",
        default=str(DEFAULT_OUTPUT_DIR),
        help="folder where one sub-folder per run is created"
    )
    parser.add_argument(
        "--request-timeout",
        type=float,
        default=REQUEST_TIMEOUT_SECONDS,
        help="seconds a response may take after its request"
    )
    parser.add_argument(
        "--max-requests-per-second",
        type=int,
        default=MAX_REQUESTS_PER_SECOND,
        help="requests allowed per second for one source and destination (0 = no limit)"
    )
    parser.add_argument(
        "--max-writes-per-second",
        type=int,
        default=MAX_WRITES_PER_SECOND,
        help="WRITE requests allowed per second for one source and destination (0 = no limit)"
    )
    parser.add_argument(
        "--max-messages-per-segment",
        type=int,
        default=MAX_MESSAGES_PER_SEGMENT,
        help="Modbus messages allowed in one TCP segment (0 = no limit)"
    )
    parser.add_argument(
        "--log-utc-offset-hours",
        type=float,
        default=0.0,
        help="attack log timestamps are UTC plus this many hours (see check_alignment.py)"
    )
    return parser.parse_args()

def main():
    args = parse_args()
    dataset_dir = Path(args.dataset)
    max_packets = args.max_packets if args.max_packets > 0 else None

    if not dataset_dir.exists():
        print(f"Dataset directory does not exist: {dataset_dir}")
        return

    settings = {
        "firewall": {
            "request_timeout": args.request_timeout,
            "max_requests_per_window": args.max_requests_per_second or None,
            "max_writes_per_window": args.max_writes_per_second or None,
        },
        "max_messages_per_segment": args.max_messages_per_segment or None,
    }
    settings_line = (
        f"Firewall settings: response timeout {args.request_timeout:g} s, "
        f"max requests/s {args.max_requests_per_second or 'off'}, "
        f"max writes/s {args.max_writes_per_second or 'off'}, "
        f"max messages per segment {args.max_messages_per_segment or 'off'}"
    )

    run_name = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    run_dir = Path(args.output_dir) / run_name

    print("Reading attack logs...")
    windows = load_attack_windows(dataset_dir, args.log_utc_offset_hours)
    log_lines = []

    for scenario, scenario_windows in windows.items():
        log_lines.append(
            f"Attack logs {scenario}: {scenario_windows.event_count} events, "
            f"{scenario_windows.interval_count} intervals, "
            f"{scenario_windows.skipped_rows} rows skipped"
        )

    for line in log_lines:
        print(line)

    results = []

    for category in CATEGORIES:
        category_dir = dataset_dir / category

        if not category_dir.exists():
            print(f"Directory does not exist: {category_dir}")
            continue

        pcap_files = sorted(category_dir.rglob("*.pcap"))
        print()
        print(f"Category {category}: {len(pcap_files)} captures")

        for index, pcap_path in enumerate(pcap_files, start=1):
            result = evaluate_capture(pcap_path, category, dataset_dir, max_packets, windows, settings)
            results.append(result)

            print(
                f"[{index}/{len(pcap_files)}] "
                f"{pcap_path.name} | "
                f"messages={result['messages']} | "
                f"ALLOW={result['allowed']} | "
                f"BLOCK={result['blocked']} | "
                f"errors={result['errors']}"
            )

    run_dir.mkdir(parents=True, exist_ok=True)

    with (run_dir / "dataset_evaluation.csv").open(
        "w", newline="", encoding="utf-8-sig"
    ) as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=CSV_FIELDS, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(results)

    header = [
        f"Run: {run_name}",
        f"Dataset: {dataset_dir}",
        f"Packets read per capture: {max_packets if max_packets else 'all'}",
        f"Attack log time offset: UTC{args.log_utc_offset_hours:+g} hours",
        settings_line
    ] + log_lines + [""]
    summary_text = chr(10).join(header + build_summary(results, max_packets))

    (run_dir / "summary.txt").write_text(summary_text + chr(10), encoding="utf-8")

    print()
    print("=== Summary ===")
    print(summary_text)
    print()
    print(f"Results saved in {run_dir.resolve()}")

if __name__ == "__main__":
    main()
