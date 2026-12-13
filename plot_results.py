"""Draw charts that compare evaluation runs.

Every run of evaluate_dataset.py is saved in reports/runs/<date_time>/. This script
reads dataset_evaluation.csv from one or more of those folders and draws:

    reports/charts/compare_metrics.png   precision, recall and F1 of each run
    reports/charts/block_reasons.png     why ATTACK messages were blocked (last run)

Usage:
    python plot_results.py reports/runs/<before> reports/runs/<after>
    python plot_results.py reports/runs/<before> reports/runs/<after> --labels Before After

Compare runs made with the same --max-packets, so only the firewall changes.
The charts need the matplotlib package.
"""

import argparse
import csv
from collections import Counter
from pathlib import Path

from evaluation.metrics import compute_metrics

SCENARIOS = ("external", "compromised-scada")
CONFUSION_KEYS = ("tp", "fp", "fn", "tn")
METRIC_TITLES = (("precision", "Precision"), ("recall", "Recall"), ("f1", "F1"))

def read_rows(run_dir):
    """Read the per-capture rows of one run."""
    csv_path = Path(run_dir) / "dataset_evaluation.csv"

    with csv_path.open(newline="", encoding="utf-8-sig") as csv_file:
        return list(csv.DictReader(csv_file))

def scenario_of(row):
    """Attack folder name of a row (external, compromised-scada, ...), None for benign."""
    if row["category"] != "attack":
        return None

    return row["group"].split("/")[1]

def confusion(rows):
    return {key: sum(int(row[key]) for row in rows) for key in CONFUSION_KEYS}

def metrics_by_scenario(rows):
    """Return metrics for external, compromised-scada and OVERALL (benign + both)."""
    benign_rows = [row for row in rows if row["category"] == "benign"]
    reliable_rows = list(benign_rows)
    result = {}

    for scenario in SCENARIOS:
        scenario_rows = [row for row in rows if scenario_of(row) == scenario]
        result[scenario] = compute_metrics(**confusion(scenario_rows))
        reliable_rows.extend(scenario_rows)

    result["OVERALL"] = compute_metrics(**confusion(reliable_rows))

    return result

def block_reason_counts(rows):
    """Count the block reasons of the ATTACK captures."""
    counts = Counter()

    for row in rows:
        if row["category"] != "attack":
            continue

        for part in filter(None, row["block_reasons"].split("; ")):
            reason, number = part.rsplit(": ", 1)
            counts[reason] += int(number)

    return counts

def draw_metrics(metrics_per_run, labels, output_path):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    names = list(SCENARIOS) + ["OVERALL"]
    width = 0.8 / len(metrics_per_run)
    figure, axes = plt.subplots(1, 3, figsize=(13, 4.5), sharey=True)

    for axis, (metric, title) in zip(axes, METRIC_TITLES):
        for run_index, metrics in enumerate(metrics_per_run):
            values = [100 * (metrics[name][metric] or 0) for name in names]
            positions = [i + run_index * width for i in range(len(names))]
            bars = axis.bar(positions, values, width, label=labels[run_index])

            for bar, value in zip(bars, values):
                axis.text(
                    bar.get_x() + bar.get_width() / 2, value + 1,
                    f"{value:.1f}", ha="center", fontsize=8
                )

        axis.set_xticks([i + width * (len(metrics_per_run) - 1) / 2 for i in range(len(names))])
        axis.set_xticklabels(names, fontsize=9)
        axis.set_title(title)
        axis.set_ylim(0, 115)

    axes[0].set_ylabel("percent")
    axes[0].legend(loc="upper left", fontsize=8)
    figure.suptitle("Firewall metrics per scenario (approximate labels from the attack logs)")
    figure.tight_layout()
    figure.savefig(output_path, dpi=150)
    plt.close(figure)

def draw_block_reasons(counts, label, output_path):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    items = sorted(counts.items(), key=lambda item: item[1])
    figure, axis = plt.subplots(figsize=(9, 4.5))
    bars = axis.barh([reason for reason, _ in items], [count for _, count in items])

    for bar, (_, count) in zip(bars, items):
        axis.text(bar.get_width(), bar.get_y() + bar.get_height() / 2, f" {count}", va="center")

    axis.set_xlabel("blocked messages in the ATTACK captures")
    axis.set_title(f"Why messages were blocked ({label})")
    figure.tight_layout()
    figure.savefig(output_path, dpi=150)
    plt.close(figure)

def parse_args():
    parser = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    parser.add_argument("runs", nargs="+", help="run folders, for example reports/runs/<date_time>")
    parser.add_argument("--labels", nargs="*", help="one name per run (default: folder names)")
    parser.add_argument("--output-dir", default=str(Path("reports") / "charts"))
    return parser.parse_args()

def main():
    args = parse_args()
    labels = args.labels or [Path(run).name for run in args.runs]

    if len(labels) != len(args.runs):
        print("Give one label for each run.")
        return

    rows_per_run = [read_rows(run) for run in args.runs]
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    metrics_path = output_dir / "compare_metrics.png"
    reasons_path = output_dir / "block_reasons.png"

    draw_metrics([metrics_by_scenario(rows) for rows in rows_per_run], labels, metrics_path)
    draw_block_reasons(block_reason_counts(rows_per_run[-1]), labels[-1], reasons_path)

    print(f"Saved: {metrics_path}")
    print(f"Saved: {reasons_path}")

if __name__ == "__main__":
    main()
