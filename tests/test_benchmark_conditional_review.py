"""Independent checks for benchmark accounting and offline workload."""

import pytest

from scripts.benchmark_conditional_review import HOLD, REFUTE, SUPPORT, metrics, run


def test_abstentions_are_not_true_negatives_or_successful_detections():
    rows = [
        {"label": label, "actual": actual}
        for label in ("positive", "negative")
        for actual in (SUPPORT, REFUTE, HOLD)
    ]
    rows.append({"label": "control", "actual": SUPPORT})
    result = metrics(rows)
    assert result == {
        "n": 6,
        "tp": 1,
        "fp": 1,
        "tn": 1,
        "fn": 1,
        "abstained_positive": 1,
        "abstained_negative": 1,
        "precision": 0.5,
        "recall": pytest.approx(1 / 3),
        "specificity": pytest.approx(1 / 3),
        "decision_coverage": pytest.approx(2 / 3),
        "abstention_rate": pytest.approx(1 / 3),
    }


def test_empty_denominators_are_undefined_not_perfect():
    empty = metrics([])
    assert empty["n"] == 0
    for name in (
        "precision",
        "recall",
        "specificity",
        "decision_coverage",
        "abstention_rate",
    ):
        assert empty[name] is None
    abstained = metrics([{"label": "positive", "actual": HOLD}])
    assert abstained["precision"] is None
    assert abstained["recall"] == 0
    assert abstained["abstention_rate"] == 1


def test_workload_retains_all_controls_without_authority():
    rows = run()
    assert len(rows) == 56
    assert len({(row["rule"], row["variant"]) for row in rows}) == 56
    assert all(row["actual"] == row["expected"] for row in rows)
    assert metrics(rows)["decision_coverage"] == 0.5
    assert metrics(rows)["abstained_positive"] == 7
    assert metrics(rows)["abstained_negative"] == 7
