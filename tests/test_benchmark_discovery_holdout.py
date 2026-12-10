"""Independent tests of frozen corpus integrity and discovery metric accounting."""

import hashlib
import json

import pytest

from scripts import benchmark_discovery_holdout as benchmark


def test_frozen_corpus_and_ground_truth_are_not_har_input():
    corpus = benchmark.load_corpus()
    assert len(corpus["apps"]) == 4
    ids = set()
    for app in corpus["apps"]:
        raw = benchmark.make_har(app)
        entries = json.loads(raw)["log"]["entries"]
        assert len(entries) == len(app["cases"]) == 6
        for row, entry in zip(app["cases"], entries, strict=True):
            assert row["id"] not in ids
            ids.add(row["id"])
            assert row["rationale"].encode() not in raw
            assert entry["request"]["url"].endswith(row["path"])
            assert entry["request"]["method"] == row["method"]
            assert entry["response"]["status"] == row["status"]
            content = entry["response"]["content"]
            if row["body"] is None:
                assert "text" not in content
            else:
                assert json.loads(content["text"]) == row["body"]
        assert b'"label"' not in raw and b'"rationale"' not in raw
    assert len(ids) == 24


def test_modified_corpus_rejected(tmp_path, monkeypatch):
    raw = benchmark.CORPUS.read_bytes()
    altered = raw.replace(b'"violation"', b'"benign"', 1)
    assert altered != raw
    path = tmp_path / "altered.json"
    path.write_bytes(altered)
    monkeypatch.setattr(benchmark, "CORPUS", path)
    with pytest.raises(ValueError, match="^frozen_corpus_mismatch$"):
        benchmark.load_corpus()


def test_checkout_line_endings_do_not_change_labels(tmp_path, monkeypatch):
    raw = benchmark.CORPUS.read_bytes().replace(b"\r\n", b"\n")
    path = tmp_path / "corpus.json"
    expected = benchmark.load_corpus()
    monkeypatch.setattr(benchmark, "CORPUS", path)
    for payload in (raw, raw.replace(b"\n", b"\r\n")):
        path.write_bytes(payload)
        assert benchmark.load_corpus() == expected
    assert any(
        hashlib.sha256(payload).hexdigest() == benchmark.DIGEST
        for payload in (raw, raw.replace(b"\n", b"\r\n"))
    )


def test_review_metrics_keep_unknowns_and_misses_separate():
    rows = [
        {"label": label, "queued": queued}
        for label in ("violation", "benign", "unknown")
        for queued in (True, False)
    ]
    result = benchmark.summarize(rows)
    assert result["queued_violations"] == result["missed_violations"] == 1
    assert result["queued_benign"] == result["unqueued_benign"] == 1
    assert result["queued_unknown"] == result["unqueued_unknown"] == 1
    assert result["violation_review_recall"] == 0.5
    assert result["labelled_queue_yield"] == 0.5
    assert result["benign_review_rate"] == 0.5
    assert result["review_fraction"] == 0.5
    empty = benchmark.summarize([])
    assert empty["violation_review_recall"] is None
    assert empty["labelled_queue_yield"] is None
    assert empty["review_fraction"] is None
    with pytest.raises(ValueError, match="^invalid_label$"):
        benchmark.summarize([{"label": "unrecognized", "queued": True}])


def test_actual_workload_keeps_all_exchange_labels_and_is_repeatable():
    first = benchmark.run()
    second = benchmark.run()
    assert first["rows"] == second["rows"]
    assert first["summary"] == second["summary"]
    assert not first["representative"] and not first["external_labels"]
    counts = first["summary"]
    assert counts["n"] == 24
    assert (counts["violations"], counts["benign"], counts["unknown"]) == (9, 11, 4)
    assert counts["queued_violations"] + counts["missed_violations"] == 9
    assert counts["queued_benign"] + counts["unqueued_benign"] == 11
    assert counts["queued_unknown"] + counts["unqueued_unknown"] == 4
    assert all(a["import_status"] == "complete" for a in first["apps"])
    assert len({(r["app"], r["id"]) for r in first["rows"]}) == 24
    assert all(r["queued"] == bool(r["lead_kinds"]) for r in first["rows"])
