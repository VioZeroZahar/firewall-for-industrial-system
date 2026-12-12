import pytest

from evaluation.metrics import compute_metrics, format_rate

def test_metrics_for_a_known_confusion_matrix():
    # 1000 messages: 50 attacks (30 blocked, 20 missed), 950 normal (10 blocked).
    metrics = compute_metrics(tp=30, fp=10, fn=20, tn=940)

    assert metrics["accuracy"] == pytest.approx(0.97)
    assert metrics["precision"] == pytest.approx(0.75)
    assert metrics["recall"] == pytest.approx(0.60)
    assert metrics["f1"] == pytest.approx(2 * 0.75 * 0.60 / (0.75 + 0.60))
    assert metrics["false_positive_rate"] == pytest.approx(10 / 950)

def test_firewall_that_allows_everything_has_zero_recall():
    metrics = compute_metrics(tp=0, fp=0, fn=50, tn=950)

    assert metrics["accuracy"] == pytest.approx(0.95)
    assert metrics["recall"] == 0
    assert metrics["precision"] is None
    assert metrics["f1"] is None

def test_metrics_are_undefined_when_there_are_no_attacks():
    metrics = compute_metrics(tp=0, fp=5, fn=0, tn=95)

    assert metrics["recall"] is None
    assert metrics["precision"] == 0
    assert metrics["false_positive_rate"] == pytest.approx(0.05)

def test_f1_is_zero_when_precision_and_recall_are_zero():
    metrics = compute_metrics(tp=0, fp=5, fn=5, tn=90)

    assert metrics["f1"] == 0.0

def test_format_rate():
    assert format_rate(0.9994) == "99.94%"
    assert format_rate(None) == "n/a"
