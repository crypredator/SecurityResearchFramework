"""V8 diagnostic integrity and accounting, not an accuracy acceptance claim."""

import copy

import pytest

from scripts import benchmark_alpha_gate_v8 as v8


def test_v8_oracle_isolation():
    for trace in v8.load_corpus()["traces"]:
        changed = copy.deepcopy(trace)
        for row in changed["entries"]:
            row.update(label="PRIVATE_ORACLE", kind="PRIVATE_KIND", id="PRIVATE_ID")
        assert v8.capture_bytes(trace) == v8.capture_bytes(changed)
        assert b"PRIVATE_ORACLE" not in v8.capture_bytes(changed)


def test_v8_frozen_digest(tmp_path, monkeypatch):
    raw = v8.CORPUS.read_bytes()
    path = tmp_path / "corpus.json"
    monkeypatch.setattr(v8, "CORPUS", path)
    for payload in (raw, raw.replace(b"\r\n", b"\n")):
        path.write_bytes(payload)
        assert len(v8.load_corpus()["traces"]) == 4
    path.write_bytes(raw.replace(b'"violation"', b'"benign"', 1))
    with pytest.raises(ValueError, match="^frozen_corpus_mismatch$"):
        v8.load_corpus()


def test_v8_determinism_and_negative_result_preserved():
    report = v8.run()
    assert report == v8.run()
    assert report["external_labels"] is report["representative"] is False
    rows = report["rows"]
    assert len(rows) == len({(r["trace"], r["id"]) for r in rows}) == 24
    assert all(t["incomplete"] and t["findings"] == 0 for t in report["traces"])
    a, b = (report["worlds"][w] for w in ("A", "B"))
    for mode in v8.MODES:
        m, n = a[mode], b[mode]
        assert (m["violations"], m["benign"], m["unknown"]) == (11, 9, 4)
        assert (n["violations"], n["benign"], n["unknown"]) == (0, 20, 4)
        assert n["queued_benign"] == m["queued_benign"] + m["queued_violations"]
        assert n["review_fraction"] == m["review_fraction"]
    assert [a[k]["queued_violations"] for k in v8.MODES] == [1, 3, 4, 4, 6]
    assert [a[k]["queued_benign"] for k in v8.MODES] == [2, 5, 5, 7, 8]
    assert sum(r["exact"] for r in rows if r["label"] == "violation") == 4
    assert {
        (r["trace"], r["id"])
        for r in rows
        if r["label"] == "violation" and not r["groups"]
    } == {
        ("teams", "e2"),
        ("teams", "e4"),
        ("billing", "e4"),
        ("delivery", "e4"),
        ("delivery", "e5"),
    }
