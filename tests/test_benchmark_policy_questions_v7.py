"""V7 frozen paired diagnostic integrity and independent accounting."""

import copy

import pytest

from scripts import benchmark_policy_questions_v7 as v7


def test_oracle_isolation():
    doc = v7.load_corpus()
    for trace in doc["traces"]:
        altered = copy.deepcopy(trace)
        for row in altered["entries"]:
            row["oracle"] = {"private": "ORACLE_ONLY_MARKER"}
            row["id"] = "PRIVATE_ID"
        assert v7.make_har(trace) == v7.make_har(altered)
        assert b"ORACLE_ONLY_MARKER" not in v7.make_har(altered)


def test_tampering_rejected(tmp_path, monkeypatch):
    path = tmp_path / "corpus.json"
    raw = v7.CORPUS.read_bytes()
    changed = raw.replace(b'"violation"', b'"benign"', 1)
    assert changed != raw
    path.write_bytes(changed)
    monkeypatch.setattr(v7, "CORPUS", path)
    with pytest.raises(ValueError, match="^frozen_corpus_mismatch$"):
        v7.load_corpus()


def test_checkout_line_endings(tmp_path, monkeypatch):
    expected = v7.load_corpus()
    raw = v7.CORPUS.read_bytes().replace(b"\r\n", b"\n")
    path = tmp_path / "corpus.json"
    monkeypatch.setattr(v7, "CORPUS", path)
    for payload in (raw, raw.replace(b"\n", b"\r\n")):
        path.write_bytes(payload)
        assert v7.load_corpus() == expected


def test_deterministic_paired_accounting():
    result = v7.run()
    assert result == v7.run()
    assert result["representative"] is result["external_labels"] is False
    rows = result["rows"]
    assert len(rows) == len({(r["trace"], r["id"]) for r in rows}) == 24
    assert len(result["traces"]) == 4
    assert all(t["physical"] == 6 and t["incomplete"] for t in result["traces"])
    a, b = (result["worlds"][w] for w in ("world_a", "world_b"))
    assert (a["exact_kind_hits"], a["exact_kind_total"]) == (5, 8)
    assert (a["supported_kind_hits"], a["supported_kind_total"]) == (5, 5)
    assert b["exact_kind_total"] == 0
    assert result["paired_flips"] == 8
    for key in v7.INVENTORIES:
        m, n = a["inventories"][key], b["inventories"][key]
        assert (m["violations"], m["benign"], m["unknown"]) == (8, 10, 6)
        assert (n["violations"], n["benign"], n["unknown"]) == (0, 18, 6)
        assert m["review_fraction"] == n["review_fraction"]
        assert n["queued_benign"] == m["queued_benign"] + m["queued_violations"]
        assert result["paired_marked"][key] == m["queued_violations"]
        assert sum(r[key] for r in rows) == (
            m["queued_violations"] + m["queued_benign"] + m["queued_unknown"]
        )
    assert [a["inventories"][k]["queued_violations"] for k in v7.INVENTORIES] == [
        3,
        7,
        6,
        7,
    ]
    assert [sum(r[k] for r in rows) for k in v7.INVENTORIES] == [4, 19, 13, 14]
    assert result["question_count"] == 14
    assert result["question_kinds"] == {"object_policy": 10, "tenant_policy": 4}
    assert result["dispositions"] == {
        "no_supported_anchor": 7,
        "representation_unavailable": 2,
        "review_questions": 13,
        "unsupported_transport": 2,
    }
    assert [
        (r["trace"], r["id"])
        for r in rows
        if r["oracle"]["world_a"] == "violation" and not r["union"]
    ] == [("settings", "e0")]
    assert all(r["union"] == (r["prior"] or r["questions"]) for r in rows)
