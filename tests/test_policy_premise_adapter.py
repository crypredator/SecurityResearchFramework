"""Independent source-replayed integration tests for G3c."""

import json
from itertools import combinations

import pytest
from pydantic import ValidationError
from test_context_reasoning import owner_alternative, scenario
from test_guided_verification import FIELD, OPERATION, OWNER, RELATION, SECRET, reencode
from test_policy_premise_reasoning import request_for
from test_policy_premise_reasoning import scenario as pure_scenario
from test_replayed_reasoning import capture

from srf.engines import context_reasoning as cr
from srf.engines import policy_premise_adapter as pa
from srf.engines import reason_over_policy_premises
from srf.engines.policy_premise_reasoning import (
    PolicyPremiseReasoningError,
    analyze_policy_premises,
)
from srf.knowledge import SourceReplayError


def run(data, raw, scenarios=None, **changes):
    source, args, selection, manifest, acceptance = data
    kwargs = dict(
        raw=raw,
        manifest=manifest,
        acceptance=acceptance,
        selection=selection,
        scenarios=(scenario(args),) if scenarios is None else scenarios,
    )
    return reason_over_policy_premises(source, **(kwargs | changes))


@pytest.mark.parametrize("rule", [OWNER, OPERATION, FIELD, SECRET])
def test_native_support_and_exact_evidence(monkeypatch, rule):
    data, raw = capture(monkeypatch, rule)
    original = pa.reason_over_contexts
    calls = []

    def spy(*a, **kw):
        calls.append(1)
        return original(*a, **kw)

    monkeypatch.setattr(pa, "reason_over_contexts", spy)
    report = run(data, raw)
    assert calls == [1]
    native = report.context_reasoning
    premise = report.premise_report
    assert native.conclusion == premise.conclusion == "CONDITIONAL_SUPPORT"
    assert (
        premise.scenarios[0].native_evidence_ids
        == native.outcomes[0].native_evidence_ids
    )
    assert not premise.incomplete and not premise.policy_truth_verified
    assert not data[0].case.findings
    assert "api.invalid" not in report.model_dump_json()


def test_real_owner_refutation_and_byte_equivalence(monkeypatch):
    data, raw = capture(monkeypatch)
    doc = json.loads(data[1]["context_bytes"])
    alternate = scenario(reencode(data[0], data[1], dict(reversed(tuple(doc.items())))))
    report = run(data, raw, (scenario(data[1]), alternate, owner_alternative(data)))
    p = report.premise_report
    assert p.conclusion == "CONTEXT_DEPENDENT"
    assert len(p.comparisons) == 3 and len(p.equivalent_context_groups) == 1
    assert sorted(x.changed_fields for x in p.comparisons) == [
        (),
        ("effective_subject",),
        ("effective_subject",),
    ]
    negative = next(x for x in p.scenarios if x.native_outcome == "refuted")
    assert negative.conditional_alternative_candidate == "authorized_owner"
    assert not negative.native_evidence_ids and not p.semantic_causation_verified


@pytest.mark.parametrize(
    "field,value",
    [
        ("origin", "https://other.invalid"),
        ("path", "/other"),
        ("schema_version", "unsupported"),
        ("request_id", "f" * 64),
    ],
)
def test_unbound_document_has_no_comparable_premises(monkeypatch, field, value):
    data, raw = capture(monkeypatch)
    doc = json.loads(data[1]["context_bytes"])
    doc[field] = value
    bad = scenario(reencode(data[0], data[1], doc))
    p = run(data, raw, (scenario(data[1]), bad)).premise_report
    assert p.conclusion == "UNRESOLVED" and p.incomplete
    bad_row = next(x for x in p.scenarios if x.native_outcome == "inconclusive")
    assert bad_row.premise_document_status == "invalid" and not bad_row.premise_fields
    (pair,) = p.comparisons
    assert not pair.changed_fields and not pair.unchanged_fields
    assert not p.equivalent_context_groups


def test_missing_unaccepted_and_blocked_documents(monkeypatch):
    data, raw = capture(monkeypatch)
    missing = cr.ReasoningScenario()
    unaccepted = cr.ReasoningScenario(context_bytes=data[1]["context_bytes"])
    p = run(data, raw, (missing, unaccepted)).premise_report
    assert p.conclusion == "UNRESOLVED"
    assert [r.premise_document_status for r in p.scenarios] == [
        "not_provided",
        "unaccepted",
    ]
    data, raw = capture(monkeypatch, host="other.invalid")
    p = run(data, raw, (missing, scenario(data[1]))).premise_report
    assert p.conclusion == "BLOCKED" and p.incomplete
    assert all(r.premise_document_status == "blocked" for r in p.scenarios)


def test_wrong_source_and_unsupported_rule_stop_projection(monkeypatch):
    data, raw = capture(monkeypatch)
    with pytest.raises(SourceReplayError):
        run(data, raw + b" ")
    data, raw = capture(monkeypatch, RELATION)

    def forbidden(*a, **kw):
        pytest.fail("unexpected native dispatch")

    monkeypatch.setattr(pa, "reason_over_contexts", forbidden)
    with pytest.raises(PolicyPremiseReasoningError, match="^invalid_input$"):
        run(data, raw)


def test_metadata_cannot_replace_native_outcome(monkeypatch):
    data, raw = capture(monkeypatch)
    report = run(data, raw)
    p = report.premise_report.model_copy(update={"descriptor_digest": "f" * 64})
    with pytest.raises(ValidationError):
        pa.PolicyPremiseAnalysis(
            context_reasoning=report.context_reasoning, premise_report=p
        )


def test_eight_documents_exact_pairwise_coverage():
    rows = [
        pure_scenario(OWNER, str(i), changes={"resource_id": i % 2}) for i in range(8)
    ]
    request = request_for(OWNER, rows)
    p = analyze_policy_premises(request)
    assert len(p.comparisons) == 28
    assert {
        (c.left_context_digest, c.right_context_digest) for c in p.comparisons
    } == set(combinations([r.context_digest for r in request.scenarios], 2))
    assert sorted(len(g.context_digests) for g in p.equivalent_context_groups) == [4, 4]


def test_bool_int_never_equal():
    rows = [
        pure_scenario(OWNER, "a", changes={"protected_value": True}),
        pure_scenario(OWNER, "b", changes={"protected_value": 1}),
    ]
    p = analyze_policy_premises(request_for(OWNER, rows))
    assert p.comparisons[0].changed_fields == ("protected_value",)
    assert not p.equivalent_context_groups


@pytest.mark.parametrize(
    "changes",
    [
        {"revision": True},
        {"schema_version": "wrong"},
        {"scenarios": ()},
        {"requirements": ("invalid",)},
        {"descriptor_digest": "x" * 64},
    ],
)
def test_unchecked_request_fixed_error(changes):
    good = request_for(OWNER, [pure_scenario(OWNER, "a")])
    with pytest.raises(PolicyPremiseReasoningError, match="^invalid_input$") as exc:
        analyze_policy_premises(good.model_copy(update=changes))
    assert exc.value.__context__ is None and exc.value.__cause__ is None
