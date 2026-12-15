"""V11 frozen diagnostic and post-run isolation controls.

The benchmark target is not met. The regression test records known
coverage abstentions, rather than relabelling them as correct outcomes.
"""

from copy import deepcopy

import pytest

from scripts import benchmark_conditional_reasoning_v11 as v11
from srf.analyzers import CoverageContext, CoverageLimits
from srf.engines._decision_models import RoleReadDocument
from srf.engines.guided_verification import _read_configuration, _rule


def test_frozen_v11_baseline_and_known_limitations():
    report = v11.run()
    assert report["metrics"] == {
        "cases": 36,
        "original_correct": 29,
        "correct": 32,
        "conclusion_correct": 33,
        "controls": 9,
        "controls_correct": 9,
        "conclusions": {
            "CONDITIONAL_SUPPORT": 3,
            "CONDITIONAL_REFUTATION": 3,
            "CONTEXT_DEPENDENT": 3,
            "UNRESOLVED": 27,
        },
        "outcomes": {
            "evidence_satisfied": 9,
            "refuted": 6,
            "context_required": 12,
            "inconclusive": 17,
        },
        "visible_captures": 4,
    }
    mismatches = [r for r in report["cases"] if not r["correct"]]
    assert {r["id"] for r in mismatches} == {
        "property-support",
        "property-refute",
        "property-opposed",
        "property-support-and-missing",
    }
    assert all(r["actual"] == "UNRESOLVED" for r in mismatches)
    assert all("coverage_missing" in r["diagnostics"] for r in mismatches)
    assert all(r["correct"] for r in report["controls"])
    assert report["corpus_digest"] == v11.DIGEST
    assert report["errata_digest"] == v11.ERRATA_DIGEST


@pytest.mark.parametrize(
    ("name", "loader", "error"),
    [
        ("CORPUS", v11.load_corpus, "frozen_corpus_mismatch"),
        ("ERRATA", v11.load_errata, "frozen_errata_mismatch"),
    ],
)
def test_frozen_documents_reject_modification(
    tmp_path, monkeypatch, name, loader, error
):
    path = tmp_path / "altered.json"
    path.write_bytes(getattr(v11, name).read_bytes() + b" ")
    monkeypatch.setattr(v11, name, path)
    with pytest.raises(ValueError, match=error):
        loader()


def test_errata_preserves_expected_outcome_multiset_and_conclusions():
    corpus = v11.load_corpus()
    errata = v11.load_errata()
    assert len(errata) == 4
    for case in corpus["cases"]:
        if case["id"] in errata:
            assert case["contexts"] == [{}, None]
            assert case["outcomes"] == ["context_required", "evidence_satisfied"]
            assert errata[case["id"]] == ["evidence_satisfied", "context_required"]
            assert sorted(errata[case["id"]]) == sorted(case["outcomes"])
            assert case["expected"] == "UNRESOLVED"


def test_numeric_identity_domain_abstains_without_privacy_bypass():
    doc = v11.load_corpus()
    profile = doc["profiles"]["property"]
    source, _ = v11._prepare(doc["host"], profile)
    ctx = RoleReadDocument.model_validate(v11._document(source, doc["host"], profile))
    config = _read_configuration(
        ctx, _rule(profile["rule"]), tuple(profile["ordinals"])
    )
    assert config["policy"].mappings[0].numeric_domain == "quantity"
    assert config["policy"].mappings[0].usage == "resource_identity_comparison"
    coverage = CoverageContext(
        source,
        config["requests"],
        policy=config["policy"],
        limits=CoverageLimits(max_requests=2, max_records=2, max_exchanges=1000),
    )
    try:
        assert [(r.decision, r.reason) for r in coverage.batch.records] == [
            ("unknown", "applicability_unknown"),
            ("allow", "checked_for_usage"),
        ]
    finally:
        coverage.close()


@pytest.mark.parametrize(
    "suffix", ["support", "refute", "opposed", "support-and-missing"]
)
def test_post_run_string_identifier_isolation(suffix, monkeypatch):
    # Supplemental diagnostic, not part of the frozen pre-run score.
    monkeypatch.setattr("socket.socket", v11._offline)
    monkeypatch.setattr("socket.getaddrinfo", v11._offline)
    doc = v11.load_corpus()
    profile = deepcopy(doc["profiles"]["property"])
    profile["entries"][0]["body"]["resource_id"] = "91"
    profile["entries"][1]["body"]["id"] = "91"
    profile["policy"]["resource_id"] = "91"
    case = next(c for c in doc["cases"] if c["id"] == "property-" + suffix)
    report = v11.evaluate_case(
        doc["host"], profile, case, v11.load_errata().get(case["id"])
    )
    assert report["correct"]
