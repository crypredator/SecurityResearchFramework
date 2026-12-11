"""V6 freeze, oracle isolation, and deterministic coverage accounting."""

import copy

import pytest

from scripts import benchmark_hypothesis_discovery_v6 as v6


def test_oracle_isolation():
    doc = v6.load_corpus()
    assert len(doc["traces"]) == 4
    for trace in doc["traces"]:
        altered = copy.deepcopy(trace)
        for row in altered["entries"]:
            row.update(label="PRIVATE_ORACLE", reason="PRIVATE_REASON", id="PRIVATE_ID")
        assert v6.make_har(altered) == v6.make_har(trace)
        assert b"PRIVATE_ORACLE" not in v6.make_har(altered)


def test_tampered_corpus_rejected(tmp_path, monkeypatch):
    path = tmp_path / "corpus.json"
    raw = v6.CORPUS.read_bytes()
    changed = raw.replace(b'"violation"', b'"benign"', 1)
    assert changed != raw
    path.write_bytes(changed)
    monkeypatch.setattr(v6, "CORPUS", path)
    with pytest.raises(ValueError, match="^frozen_corpus_mismatch$"):
        v6.load_corpus()


def test_checkout_line_endings(tmp_path, monkeypatch):
    expected = v6.load_corpus()
    raw = v6.CORPUS.read_bytes().replace(b"\r\n", b"\n")
    path = tmp_path / "corpus.json"
    monkeypatch.setattr(v6, "CORPUS", path)
    for payload in (raw, raw.replace(b"\n", b"\r\n")):
        path.write_bytes(payload)
        assert v6.load_corpus() == expected


def test_exact_inventory_counts():
    result = v6.run()
    assert result == v6.run()
    assert not result["representative"] and not result["external_labels"]
    rows = result["rows"]
    assert len(rows) == len({(r["trace"], r["id"]) for r in rows}) == 24
    assert len(result["traces"]) == 4
    for key in ("prior", "reference", "identity", "combined"):
        m = result["metrics"][key]
        assert (m["violations"], m["benign"], m["unknown"]) == (6, 14, 4)
        assert sum(r[key] for r in rows) == (
            m["queued_violations"] + m["queued_benign"] + m["queued_unknown"]
        )
    for row in rows:
        assert row["combined"] == (row["prior"] or row["reference"] or row["identity"])
    assert [
        result["metrics"][key]["queued_violations"]
        for key in ("prior", "reference", "identity", "combined")
    ] == [3, 4, 2, 5]
    assert [
        r["trace"] for r in rows if r["label"] == "violation" and not r["combined"]
    ] == ["functions"]
    assert all(t["incomplete"] for t in result["traces"])
