"""Classification metrics for the firewall evaluation.

Positive = attack. A BLOCK decision is a positive prediction.
TP: attack blocked, FN: attack allowed, FP: normal traffic blocked, TN: normal traffic allowed.
"""

def safe_divide(numerator, denominator):
    """Return numerator / denominator, or None when the denominator is zero."""
    return numerator / denominator if denominator else None

def compute_metrics(tp, fp, fn, tn):
    """Return accuracy, precision, recall, F1 and false positive rate (None if undefined)."""
    precision = safe_divide(tp, tp + fp)
    recall = safe_divide(tp, tp + fn)

    if precision is None or recall is None:
        f1 = None
    elif precision + recall == 0:
        f1 = 0.0
    else:
        f1 = 2 * precision * recall / (precision + recall)

    return {
        "accuracy": safe_divide(tp + tn, tp + fp + fn + tn),
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "false_positive_rate": safe_divide(fp, fp + tn),
    }

def format_rate(value):
    """Format a ratio as a percentage with two decimals ('n/a' when undefined)."""
    return "n/a" if value is None else f"{100 * value:.2f}%"
