"""V10 integrity/accounting tests; authored diagnostics are not proof of efficacy."""

import copy

import pytest

from scripts import benchmark_discovery_diversity_v10 as v10


def test_frozen_corpus_and_tamper_rejection(tmp_path, monkeypatch):
    cases = v10.load_corpus()
    assert len(cases) == 24
    assert len({c["family"] for c in cases}) == 12
    path = tmp_path / "corpus.json"
    path.write_bytes(v10.CORPUS.read_bytes().replace(b'"faulty"', b'"altered"', 1))
    monkeypatch.setattr(v10, "CORPUS", path)
    with pytest.raises(ValueError, match="^frozen_corpus_mismatch$"):
        v10.load_corpus()


def test_oracle_metadata_isolated_and_counterfactual_bytes():
    cases = v10.load_corpus()
    for case in cases:
        changed = copy.deepcopy(case)
        changed.update(
            family="PRIVATE_ORACLE",
            variant="PRIVATE_VARIANT",
            kind="PRIVATE_KIND",
            reason="PRIVATE_REASON",
            violation=not case["violation"],
            hidden=not case["hidden"],
            target=0,
        )
        raw = v10.capture(case)
        assert v10.capture(changed) == raw
        assert b"PRIVATE_ORACLE" not in raw
        assert b"PRIVATE_REASON" not in raw
    for i in range(0, len(cases), 2):
        a, b = cases[i : i + 2]
        assert a["family"] == b["family"] and a["violation"] and not b["violation"]
        assert (v10.capture(a) == v10.capture(b)) is a["hidden"]


def test_accounting_determinism_and_prefix_preservation():
    report = v10.run()
    assert report == v10.run()
    assert not report["external_oracle"] and not report["representative"]
    assert (report["runs"], report["unique_captures"], report["exchanges"]) == (
        24,
        20,
        64,
    )
    assert all(r["findings"] == 0 for r in report["results"])
    for section, n in (("visible", 8), ("hidden", 4)):
        rows = [r for r in report["results"] if r["hidden"] == (section == "hidden")]
        prior = 0
        for stage in v10.MODES:
            m = report[section][stage]
            assert m == v10.summarize(rows, stage)
            assert m["positives"] == m["negatives"] == n
            assert prior <= m["exact_positive"] <= m["positive_marked"] <= n
            prior = m["exact_positive"]
            if section == "hidden":
                assert m["exact_positive"] == m["negative_exact"]
                assert m["positive_marked"] == m["negative_marked"]
        for mode in ("canonical", "scheduled"):
            prev = 0
            for budget in v10.BUDGETS:
                m = report[f"prefixes_{section}"][f"{mode}_{budget}"]
                assert m == v10.summarize(rows, f"{mode}_{budget}", prefix=True)
                assert prev <= m["exact_positive"] <= prior
                prev = m["exact_positive"]
                if section == "hidden":
                    assert m["positive_marked"] == m["negative_marked"]
