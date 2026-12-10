"""Labelled synthetic controls for the existing seven-rule pipeline.

Labels are declared by controlled fixtures, not a real-world benchmark.
"""

import json
import socket
from types import SimpleNamespace

import pytest
import test_guided_verification as guided
from pydantic import ValidationError
from test_context_reasoning import scenario
from test_replayed_reasoning import capture

from srf.engines import false_positive_review as fp
from srf.engines.context_reasoning import ReasoningScenario
from srf.knowledge import SourceReplayError


def review(data, raw, scenarios=None, **changes):
    source, args, selection, manifest, acceptance = data
    kwargs = dict(
        raw=raw,
        manifest=manifest,
        acceptance=acceptance,
        selection=selection,
        scenarios=(scenario(args),) if scenarios is None else scenarios,
    )
    return fp.review_false_positives(source, **(kwargs | changes))


def benign_capture(monkeypatch, rule):
    name, changes = {
        guided.OWNER: ("owner", {"effective_subject": "fixture-account-a"}),
        guided.OPERATION: ("role_context", {"effective_role": "fixture-admin"}),
        guided.FIELD: ("role_context", {"effective_role": "fixture-admin"}),
        guided.SECRET: ("credential_case", {"effective_subject": "fixture-account-a"}),
        guided.RELATION: (
            "relationship",
            {
                "body": {
                    "id": "7",
                    "tenant_id": "1",
                    "phase": "completed",
                    "status": "completed",
                    "projection": True,
                }
            },
        ),
        guided.IDEMPOTENCY: ("idempotency", {"count": 1}),
        guided.CONFLICT: ("conflict", {"outcome": "approved"}),
    }[rule]
    original = getattr(guided, name)
    monkeypatch.setattr(guided, name, lambda *args: original(*args, **changes))
    return capture(monkeypatch, rule)


@pytest.mark.parametrize("rule", guided.RULE_IDS)
def test_labelled_positive_keeps_support_but_not_confirmation(monkeypatch, rule):
    data, raw = capture(monkeypatch, rule)
    result = review(data, raw)
    assert result.disposition == "HOLD_CONDITIONAL_SUPPORT"
    assert result.reasoning.outcomes[0].status == "evidence_satisfied"
    assert result.scenarios[0].action == "REVIEW_CONDITIONAL_SUPPORT"
    assert not result.confirmation_allowed
    assert not result.global_suppression_allowed
    assert result.reasoning.independently_unassessed_alternatives
    assert result.reasoning.independently_unverified_requirements
    assert not data[0].case.findings


@pytest.mark.parametrize("rule", guided.RULE_IDS)
def test_labelled_benign_control_is_refuted_not_finding(monkeypatch, rule):
    data, raw = benign_capture(monkeypatch, rule)
    from srf.engines import list_verification_options

    shape = next(x for x in list_verification_options(data[0]).rules if x.rule == rule)
    assert shape.matching_shape
    result = review(data, raw)
    assert result.disposition == "CONDITIONAL_REFUTATION_ONLY"
    (row,) = result.scenarios
    assert row.action == "REVIEW_CONDITIONAL_REFUTATION"
    assert row.conditional_refutation == result.reasoning.outcomes[0].diagnostic
    assert result.reasoning.outcomes[0].status == "refuted"
    assert not result.reasoning.outcomes[0].native_evidence_ids
    assert not result.confirmation_allowed and not result.global_suppression_allowed
    assert not data[0].case.findings


@pytest.mark.parametrize("rule", guided.RULE_IDS)
def test_missing_context_cannot_create_positive(monkeypatch, rule):
    data, raw = capture(monkeypatch, rule)
    result = review(data, raw, (ReasoningScenario(),))
    assert result.disposition == "HOLD_UNRESOLVED"
    assert result.scenarios[0].action == "OBTAIN_OR_REVIEW_POLICY_CONTEXT"
    assert result.reasoning.outcomes[0].diagnostic == "context_missing"


@pytest.mark.parametrize("rule", guided.RULE_IDS)
def test_stale_context_cannot_reuse_previous_support(monkeypatch, rule):
    data, raw = capture(monkeypatch, rule)
    original = scenario(data[1])
    stale = ReasoningScenario(
        context_bytes=original.context_bytes + b" ",
        accepted_context=original.accepted_context,
    )
    result = review(data, raw, (original, stale))
    assert result.disposition == "HOLD_UNRESOLVED"
    assert {x.status for x in result.reasoning.outcomes} == {
        "evidence_satisfied",
        "context_required",
    }
    assert {x.action for x in result.scenarios} == {
        "REVIEW_CONDITIONAL_SUPPORT",
        "OBTAIN_OR_REVIEW_POLICY_CONTEXT",
    }


@pytest.mark.parametrize("rule", guided.RULE_IDS)
def test_wrong_binding_does_not_count_as_refutation(monkeypatch, rule):
    data, raw = capture(monkeypatch, rule)
    doc = json.loads(data[1]["context_bytes"])
    member = doc["first"] if "first" in doc else doc
    member["request_id"] = "0" * 64
    wrong = scenario(guided.reencode(data[0], data[1], doc))
    result = review(data, raw, (wrong,))
    assert result.disposition == "HOLD_UNRESOLVED"
    assert result.scenarios[0].action == "RECONCILE_CONTEXT_BINDING"
    assert result.scenarios[0].conditional_refutation is None


@pytest.mark.parametrize("rule", guided.RULE_IDS[:4])
def test_conflicting_contexts_are_never_majority_voted(monkeypatch, rule):
    data, raw = capture(monkeypatch, rule)
    base = scenario(data[1])
    doc = json.loads(base.context_bytes)
    if "owner" in doc:
        doc["effective_subject"] = doc["owner"]
    else:
        doc["effective_role"] = doc["allowed_role"]
    other = scenario(guided.reencode(data[0], data[1], doc))
    result = review(data, raw, (base, other, ReasoningScenario()))
    assert result.disposition == "HOLD_CONFLICTING_CONTEXT_OUTCOMES"
    assert len(result.scenarios) == 3
    assert {x.action for x in result.scenarios} == {
        "REVIEW_CONDITIONAL_SUPPORT",
        "REVIEW_CONDITIONAL_REFUTATION",
        "OBTAIN_OR_REVIEW_POLICY_CONTEXT",
    }
    assert not result.reasoning.semantic_contradiction_verified
    assert not result.confirmation_allowed
    assert not result.global_suppression_allowed


def test_scope_and_source_fail_closed(monkeypatch):
    data, raw = capture(monkeypatch, host="other.invalid")
    result = review(data, raw)
    assert result.disposition == "BLOCKED"
    assert result.scenarios[0].action == "CHECK_SCOPE_OR_SELECTION"
    with pytest.raises(SourceReplayError, match="^source_mismatch$"):
        review(data, raw + b" ")


@pytest.mark.parametrize(
    "diagnostic,action",
    [
        ("coverage_missing", "CHECK_CAPTURE_COVERAGE"),
        ("delivery_unproven", "CHECK_CAPTURE_COVERAGE"),
        ("native_proof_unavailable", "REVIEW_NATIVE_DEPENDENCY"),
        ("dependency_error", "REVIEW_NATIVE_DEPENDENCY"),
        ("invalid_config", "REVIEW_INPUT_OR_CONFIGURATION"),
        ("assessment_mismatch", "REVIEW_INPUT_OR_CONFIGURATION"),
        ("provenance_conflict", "RECONCILE_CONTEXT_BINDING"),
    ],
)
def test_diagnostic_action_table(diagnostic, action):
    row = SimpleNamespace(status="inconclusive", diagnostic=diagnostic)
    assert fp._action(row) == action


def test_projection_and_flags_not_overridable(monkeypatch):
    data, raw = capture(monkeypatch)
    result = review(data, raw)
    for changes in (
        {"confirmation_allowed": True},
        {"global_suppression_allowed": 0},
        {"disposition": "CONDITIONAL_REFUTATION_ONLY"},
        {"scenarios": ()},
        {
            "scenarios": (
                result.scenarios[0].model_copy(
                    update={
                        "action": "REVIEW_CONDITIONAL_REFUTATION",
                    }
                ),
            )
        },
    ):
        with pytest.raises(ValidationError):
            fp.FalsePositiveReview(**(dict(result) | changes))
    with pytest.raises(ValidationError):
        fp.ScenarioReview(
            submitted_context_digest=None, action="REVIEW_CONDITIONAL_REFUTATION"
        )


def test_offline_deterministic_public_api(monkeypatch):
    from srf.engines import review_false_positives

    data, raw = capture(monkeypatch)
    before = data[0].case.model_dump()

    def forbidden(*args, **kwargs):
        pytest.fail("unexpected network operation")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    result = review(data, raw)
    assert result == review(data, raw)
    assert review_false_positives is fp.review_false_positives
    assert data[0].case.model_dump() == before
    assert "api.invalid" not in result.model_dump_json()
