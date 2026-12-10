"""Independent checks for V3 oracle isolation and marginal workload accounting."""

import copy

import pytest

from scripts import benchmark_business_data_v3 as v3


def test_frozen_labels_never_enter_har():
    doc = v3.load_corpus()
    assert len(doc["traces"]) == 4
    ids = set()
    for trace in doc["traces"]:
        original = v3.make_har(trace)
        changed = copy.deepcopy(trace)
        for row in changed["entries"]:
            ids.add(row["id"])
            row.update(
                label="PRIVATE_LABEL",
                semantic="PRIVATE_SEMANTIC",
                rationale="PRIVATE_RATIONALE",
            )
        assert original == v3.make_har(changed)
        assert b"PRIVATE_LABEL" not in original
        assert b'"semantic"' not in original and b'"rationale"' not in original
    assert len(ids) == 32


def test_modified_oracle_rejected(tmp_path, monkeypatch):
    raw = v3.CORPUS.read_bytes()
    altered = raw.replace(b'"violation"', b'"benign"', 1)
    assert raw != altered
    path = tmp_path / "altered.json"
    path.write_bytes(altered)
    monkeypatch.setattr(v3, "CORPUS", path)
    with pytest.raises(ValueError, match="^frozen_corpus_mismatch$"):
        v3.load_corpus()


def test_checkout_line_endings(tmp_path, monkeypatch):
    expected = v3.load_corpus()
    raw = v3.CORPUS.read_bytes().replace(b"\r\n", b"\n")
    path = tmp_path / "corpus.json"
    monkeypatch.setattr(v3, "CORPUS", path)
    for payload in (raw, raw.replace(b"\n", b"\r\n")):
        path.write_bytes(payload)
        assert v3.load_corpus() == expected


def test_union_and_category_accounting():
    rows = []
    for label, prior, business, semantic, category in (
        ("violation", True, True, "monetary", "monetary"),
        ("violation", False, True, "quantity", "quantity"),
        ("benign", True, False, None, None),
        ("benign", False, True, None, "temporal"),
        ("unknown", False, True, "temporal", "temporal"),
        ("benign", False, False, None, None),
    ):
        rows.append(
            dict(
                label=label,
                baseline=prior,
                structural=False,
                prior=prior,
                business=business,
                combined=prior or business,
                semantic=semantic,
                category=category,
            )
        )
    result = v3.metrics(rows)
    assert result["overlap"] == dict(
        both=1,
        prior_only=1,
        business_only=3,
        neither=1,
        added_by_label=dict(violation=1, benign=1, unknown=1),
    )
    assert result["combined"]["review_fraction"] == pytest.approx(5 / 6)
    assert result["combined"]["violation_review_recall"] == 1
    assert result["category_accounting"]["temporal"] == dict(
        oracle=1,
        exact=1,
        emitted=2,
    )


def test_deterministic_real_workload_and_conservation():
    report = v3.run()
    assert report == v3.run()
    assert not report["representative"] and not report["external_labels"]
    rows = report["rows"]
    assert len(rows) == len({(r["trace"], r["id"]) for r in rows}) == 32
    assert len({t["har_sha256"] for t in report["traces"]}) == 4
    for row in rows:
        assert row["prior"] == (row["baseline"] or row["structural"])
        assert row["combined"] == (row["prior"] or row["business"])
        assert row["business"] == (row["category"] is not None)
    a = report["accounting"]
    assert a["assessed"] + a["unassessed"] + a["unsupported"] == 32
    assert a["assessed"] == a["matched"] + a["no_match"] + a["ambiguous"]
    assert a["matched"] == sum(r["business"] for r in rows) + a["omitted"]
    m = report["metrics"]
    assert m["prior"]["violations"] == 11
    assert m["prior"]["benign"] == 16
    assert m["prior"]["unknown"] == 5
    assert (
        sum(m["overlap"][k] for k in ("both", "prior_only", "business_only", "neither"))
        == 32
    )
