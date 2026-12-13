import csv

import pytest

from plot_results import block_reason_counts, metrics_by_scenario, read_rows, scenario_of

FIELDS = ["category", "group", "tp", "fp", "fn", "tn", "block_reasons"]

def row(category, group, tp=0, fp=0, fn=0, tn=0, reasons=""):
    return {
        "category": category, "group": group, "tp": tp, "fp": fp,
        "fn": fn, "tn": tn, "block_reasons": reasons,
    }

ROWS = [
    row("benign", "benign/ied1a", fp=2, tn=98),
    row("attack", "attack/external", tp=10, tn=40, reasons="SOURCE_IP_NOT_ALLOWED: 10"),
    row("attack", "attack/compromised-scada", tp=30, fn=10, fp=1, tn=59,
        reasons="RATE_LIMIT_EXCEEDED: 25; UNSOLICITED_PLC_RESPONSE: 5"),
    row("attack", "attack/compromised-ied", tp=1, fn=34, tn=500),
]

def test_scenario_name_comes_from_the_group():
    assert scenario_of(ROWS[0]) is None
    assert scenario_of(ROWS[1]) == "external"
    assert scenario_of(ROWS[2]) == "compromised-scada"

def test_metrics_are_computed_for_each_scenario():
    metrics = metrics_by_scenario(ROWS)

    assert metrics["external"]["recall"] == pytest.approx(1.0)
    assert metrics["compromised-scada"]["recall"] == pytest.approx(30 / 40)
    assert metrics["compromised-scada"]["precision"] == pytest.approx(30 / 31)

def test_overall_uses_benign_external_and_compromised_scada_only():
    # The compromised-ied scenario has weak labels and must not be counted.
    overall = metrics_by_scenario(ROWS)["OVERALL"]

    assert overall["recall"] == pytest.approx(40 / 50)
    assert overall["precision"] == pytest.approx(40 / 43)

def test_block_reasons_are_added_up_for_attack_captures_only():
    rows = ROWS + [row("benign", "benign/ied1b", reasons="UNSOLICITED_PLC_RESPONSE: 7")]

    counts = block_reason_counts(rows)

    assert counts["SOURCE_IP_NOT_ALLOWED"] == 10
    assert counts["RATE_LIMIT_EXCEEDED"] == 25
    assert counts["UNSOLICITED_PLC_RESPONSE"] == 5

def test_rows_are_read_from_the_run_folder(tmp_path):
    with (tmp_path / "dataset_evaluation.csv").open("w", newline="", encoding="utf-8-sig") as file:
        writer = csv.DictWriter(file, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(ROWS)

    rows = read_rows(tmp_path)

    assert len(rows) == 4
    assert metrics_by_scenario(rows)["external"]["recall"] == pytest.approx(1.0)
