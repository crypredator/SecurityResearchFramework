"""Guard the result-first diagnostic accounting and its safe boundaries."""

import json

import pytest

from scripts import benchmark_result_first_e2e_r1 as r1


def test_controller_diagnostic_frozen_expectations():
    report = r1.run()
    assert report["independent_holdout"] is False
    assert report["fixture_selected"] is True
    assert report["network_disabled"] is True
    assert report["import_scope_prebound"] is True
    assert report["metrics"] == {
        "cases": 42,
        "correct": 42,
        "outcomes": {
            "HOLD_CONDITIONAL_SUPPORT": 7,
            "CONDITIONAL_REFUTATION_ONLY": 7,
            "HOLD_UNRESOLVED": 14,
            "BLOCKED": 7,
            "source_replay_failed": 7,
        },
        "positive_controller_operations": [8] * 7,
        "positive_missing_fields": [13, 18, 18, 19, 11, 17, 11],
        "positive_required_locators": [2, 2, 2, 1, 0, 0, 0],
        "positive_shape_matches": [4, 4, 4, 4, 1, 2, 2],
        "local_evidence": 83,
        "portable_evidence": 83,
        "har_evidence": 76,
        "context_evidence": 7,
        "confirmed_findings": 0,
    }
    assert len({(row["rule"], row["variant"]) for row in report["rows"]}) == 42
    for row in report["rows"]:
        assert row["actual"] == row["expected"]
        assert row["confirmed_findings"] == 0
        if row["variant"] != "positive":
            assert row["local_evidence_count"] == row["portable_evidence_count"] == 0
            assert "review_note" not in row["actions"]
        if row["variant"] == "tampered":
            assert "copy_metadata" not in row["actions"]
        if row["variant"] == "missing":
            assert "supply_context" not in row["actions"]
        if row["variant"] in ("missing", "unaccepted"):
            assert "accept_context" not in row["actions"]
    serialized = json.dumps(report)
    for marker in (
        "api.invalid",
        "fixture-account",
        "fixture-admin",
        "fixture.har",
        "native_claim_id",
        "context_bytes",
        'local_evidence"',
        "receipt_id",
        "blob_id",
        "source_path",
        "synthetic-reviewer",
    ):
        # Aggregate counts are allowed, but never actual descriptors or source values.
        if marker == 'local_evidence"':
            continue
        assert marker not in serialized


def test_wrong_expected_outcome_is_not_accepted(monkeypatch, tmp_path):
    from test_replayed_reasoning import capture

    data, raw = capture(monkeypatch)
    with pytest.raises(AssertionError):
        r1._inspect(
            data, raw, tmp_path / "synthetic.har", "missing", "HOLD_CONDITIONAL_SUPPORT"
        )


def test_offline_guard_raises():
    with pytest.raises(AssertionError, match="network forbidden"):
        r1._offline()
