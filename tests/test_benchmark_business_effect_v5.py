"""Independent checks for the frozen observation benchmark."""

import copy

import pytest

from scripts import benchmark_business_effect_v5 as v5


def test_oracle_isolation_and_matched_policy_controls():
    doc = v5.load_corpus()
    traces = {t["id"]: t for t in doc["traces"]}
    assert len(traces) == 20
    for trace in traces.values():
        altered = copy.deepcopy(trace)
        altered.update(policy="PRIVATE_ORACLE", expected=[{"private": "MARKER"}])
        assert v5.make_har(altered) == v5.make_har(trace)
        assert b"PRIVATE_ORACLE" not in v5.make_har(trace)
    # Matched scenarios use distinct synthetic hosts. Normalize only for this check.
    for a, b in (
        ("normal-transition", "same-observed-transition"),
        ("unchanged", "unchanged-hidden-effect"),
    ):
        first, second = traces[a], traces[b]
        assert first["policy"] != second["policy"]
        assert first["expected"] == second["expected"]
        assert v5.make_har(first) == v5.make_har(second | {"host": first["host"]})


def test_modified_corpus_rejected(tmp_path, monkeypatch):
    raw = v5.CORPUS.read_bytes()
    path = tmp_path / "altered.json"
    changed = raw.replace(b'"violation"', b'"benign"', 1)
    assert changed != raw
    path.write_bytes(changed)
    monkeypatch.setattr(v5, "CORPUS", path)
    with pytest.raises(ValueError, match="^frozen_corpus_mismatch$"):
        v5.load_corpus()


def test_checkout_line_endings(tmp_path, monkeypatch):
    expected = v5.load_corpus()
    raw = v5.CORPUS.read_bytes().replace(b"\r\n", b"\n")
    path = tmp_path / "corpus.json"
    monkeypatch.setattr(v5, "CORPUS", path)
    for payload in (raw, raw.replace(b"\n", b"\r\n")):
        path.write_bytes(payload)
        assert v5.load_corpus() == expected


def test_empty_metrics():
    report = v5.summarize([])
    assert report["resolution_fraction"] is None
    assert report["expected_evaluations"] == report["actual_evaluations"] == 0


def test_deterministic_exact_observation_accounting():
    result = v5.run()
    assert result == v5.run()
    assert not result["representative"] and not result["external_labels"]
    m = result["metrics"]
    assert m["traces"] == m["exact_traces"] == 20
    assert m["physical"] == 67
    assert m["actual_evaluations"] == m["expected_evaluations"] == 20
    assert m["observed_outcomes"] == m["expected_outcomes"]
    assert sum(m["reason_counts"].values()) == m["observed_outcomes"]["abstained"]
    assert sum(v["traces"] for v in m["policy_traces"].values()) == 20
    assert len({t["har_sha256"] for t in result["traces"]}) == 20
    for trace in result["traces"]:
        assert trace["actual"] == trace["expected"]
        assert trace["physical"] == trace["scoped"] + trace["excluded"]
