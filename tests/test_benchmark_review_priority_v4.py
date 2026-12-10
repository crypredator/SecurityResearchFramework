"""Independent tests for the frozen equal-budget benchmark."""

import copy

import pytest

from scripts import benchmark_review_priority_v4 as v4


def test_frozen_corpus_and_label_isolation():
    doc = v4.load_corpus()
    assert len(doc["traces"]) == 6
    assert sum(len(t["entries"]) for t in doc["traces"]) == 72
    for trace in doc["traces"]:
        raw = v4.make_har(trace)
        edited = copy.deepcopy(trace)
        for row in edited["entries"]:
            row.update(label="PRIVATE_LABEL", rationale="PRIVATE_RATIONALE")
        assert v4.make_har(edited) == raw
        assert b"PRIVATE_LABEL" not in raw and b"PRIVATE_RATIONALE" not in raw


def test_hash_rejects_modified_oracle(tmp_path, monkeypatch):
    raw = v4.CORPUS.read_bytes()
    altered = raw.replace(b'"violation"', b'"benign"', 1)
    assert raw != altered
    file = tmp_path / "altered.json"
    file.write_bytes(altered)
    monkeypatch.setattr(v4, "CORPUS", file)
    with pytest.raises(ValueError, match="^frozen_corpus_mismatch$"):
        v4.load_corpus()


def test_checkout_line_endings(tmp_path, monkeypatch):
    expected = v4.load_corpus()
    raw = v4.CORPUS.read_bytes().replace(b"\r\n", b"\n")
    file = tmp_path / "corpus.json"
    monkeypatch.setattr(v4, "CORPUS", file)
    for payload in (raw, raw.replace(b"\n", b"\r\n")):
        file.write_bytes(payload)
        assert v4.load_corpus() == expected


def test_measure_distinguishes_occurrences_and_cohorts():
    rows = [
        dict(ref="a", label="violation", target="x", category="monetary"),
        dict(ref="b", label="benign", target="x", category="monetary"),
        dict(ref="c", label="unknown", target="x", category="temporal"),
        dict(ref="d", label="benign", target="y", category=None),
    ]
    report = v4.measure(rows, {"a", "d"}, {"b", "c"}, {"c"})
    assert report == dict(
        workload=3,
        optional=1,
        deferred=1,
        pairs=2,
        targets=1,
        categories=2,
        marked=dict(violation=1, benign=1, unknown=1),
        deferred_labels=dict(violation=0, benign=1, unknown=0),
    )
    with pytest.raises(AssertionError, match="invalid_selection"):
        v4.measure(rows, {"a"}, {"b"}, {"c"})


def test_equal_budget_and_complete_accounting():
    result = v4.run()
    assert result == v4.run()
    assert not result["representative"] and not result["external_labels"]
    aggregate = result["aggregate"]
    assert aggregate["physical"] == 72
    assert aggregate["labels"] == dict(violation=24, benign=36, unknown=12)
    assert len({t["har_sha256"] for t in result["traces"]}) == 6
    for trace in result["traces"]:
        for budget in v4.BUDGETS:
            pair = trace["budgets"][str(budget)]
            a, b = pair["b2a"], pair["b2b"]
            assert a["workload"] == b["workload"]
            assert a["optional"] == b["optional"] == min(budget, trace["candidates"])
            assert a["deferred"] == b["deferred"] == trace["candidates"] - a["optional"]
            assert len(pair["a_only"]) == len(pair["b_only"])
            for report in (a, b):
                assert report["workload"] == trace["existing"] + report["optional"]
                assert sum(report["marked"].values()) == report["workload"]
                assert sum(report["deferred_labels"].values()) == report["deferred"]
                assert report["targets"] <= report["pairs"] <= report["workload"]
        for budget in (0, 512):
            pair = trace["budgets"][str(budget)]
            assert pair["b2a"] == pair["b2b"]
            assert not pair["a_only"] and not pair["b_only"]
