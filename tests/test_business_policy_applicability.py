"""Independent tests for exact H12 business-policy applicability, not findings."""

import hashlib
import json
from copy import deepcopy
from pathlib import Path

import pytest
from pydantic import ValidationError
from test_business_effect_context import setup as setup_source
from test_business_invariant_review import mutation, read, repeated, workflow
from test_interleaved_business_events import intervening
from test_semantic_response import raw_har

from srf.analyzers import build_research_review
from srf.engines import (
    AcceptedBusinessPolicy,
    BusinessPolicyScenario,
    review_business_policy_applicability,
)
from srf.knowledge import SourceReplayError

FIXTURE_PATH = (
    Path(__file__).parents[1] / "scripts" / "business_policy_h13g3_extension.json"
)
FIXTURE_SHA256 = "a970077fa6712ce4d6196023cad6c588d76cd82e2ccd3f71ec5ca3b5f22e5bda"


def interleaved_workflow(count):
    entries = workflow()
    for i in range(count):
        row = intervening(path=f"/fixture/context/{i}")
        row["startedDateTime"] = f"2026-01-01T00:00:01.{100 + i * 80:03d}Z"
        entries.append(row)
    return entries


def prepared(entries):
    source, args = setup_source(entries)
    raw = raw_har(entries)
    review = build_research_review(source, **args)
    (question,) = review.inventory.invariants.questions
    rows = {row.occurrence_id: row for row in review.inventory.effects.context.rows}
    exchanges = {exchange.occurrence_id: exchange for exchange in source.exchanges}
    selected = question.occurrence_ids + question.intervening_ids
    ordered = sorted(selected, key=lambda ref: rows[ref].exporter_bounds_us)
    window = []
    for index, ref in enumerate(ordered):
        exchange = exchanges[ref]
        request = next(
            message
            for message in exchange.messages
            if message.core.direction == "request"
        )
        response = next(
            message
            for message in exchange.messages
            if message.core.direction == "response"
        )
        window.append(
            {
                "window_index": index,
                "occurrence_id": ref,
                "request_id": request.core.id,
                "response_id": response.core.id,
                "role": "main" if ref in question.occurrence_ids else "intervening",
            }
        )
    target = exchanges[question.target_occurrence_id]
    target_request = next(
        message for message in target.messages if message.core.direction == "request"
    )
    body = target_request.body.decoded
    if body is None:
        body = target_request.body.text.encode("utf-8")
    mutation_digest = hashlib.sha256(body).hexdigest()
    if question.relation == "repeated_equal_request_observed_increment":
        mutations = [exchanges[ref] for ref in question.occurrence_ids[1::2]]
        bodies = []
        for exchange in mutations:
            request = next(
                message
                for message in exchange.messages
                if message.core.direction == "request"
            )
            raw_body = request.body.decoded
            if raw_body is None:
                raw_body = request.body.text.encode("utf-8")
            bodies.append(raw_body)
        assert len(bodies) == 2 and bodies[0] == bodies[1]
    return {
        "source": source,
        "raw": raw,
        "manifest": args["manifest"],
        "acceptance": args["acceptance"],
        "question": question,
        "window": window,
        "target_request": target_request,
        "mutation_digest": mutation_digest,
        "review": review,
    }


def document(ctx, policy, **changes):
    q = ctx["question"]
    request = ctx["target_request"]
    result = {
        "schema_version": "business-policy-window.h13g3.v1",
        "scope": ctx["acceptance"].model_dump(),
        "question_id": q.id,
        "relation": q.relation,
        "target_occurrence_id": q.target_occurrence_id,
        "window": deepcopy(ctx["window"]),
        "method": request.method,
        "url": request.url,
        "mutation_request_digest": ctx["mutation_digest"],
        "operation_key": "synthetic-operation",
        "policy_version": "synthetic-policy-v1",
        "policy_complete": True,
        "subject_scope": "operation_wide",
        "resource_scope": "exact_route_operation",
        "temporal_basis": "ordered_h12_members_only",
        "policy": policy,
    }
    return result | changes


def scenario(ctx, doc, *, accepted=True, digest=None, scope=None):
    raw = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()
    accepted_policy = (
        AcceptedBusinessPolicy(
            scope=scope or ctx["acceptance"],
            document_digest=digest or hashlib.sha256(raw).hexdigest(),
            authority="analyst_accepted_business_policy_description",
        )
        if accepted
        else None
    )
    return BusinessPolicyScenario(
        document_bytes=raw,
        accepted_policy=accepted_policy,
    )


def invoke(ctx, *scenarios):
    return review_business_policy_applicability(
        ctx["source"],
        raw=ctx["raw"],
        manifest=ctx["manifest"],
        acceptance=ctx["acceptance"],
        question_id=ctx["question"].id,
        scenarios=scenarios or (BusinessPolicyScenario(),),
    )


def policy_for(case):
    if case["relation"] == "transition_outside_advertised_set":
        return {
            "kind": "transition",
            "allowed_transitions": [
                {"from_state": before, "to_state": after}
                for before, after in case.get("allowed_transitions", [])
            ],
        }
    return {
        "kind": "repeat",
        "max_identical_mutations_per_window": case[
            "max_identical_mutations_per_window"
        ],
    }


def load_fixture():
    raw = FIXTURE_PATH.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == FIXTURE_SHA256
    fixture = json.loads(raw)
    assert fixture["schema"] == "srf-business-policy-h13g3-extension.v1"
    assert fixture["frozen_before_implementation"] is True
    return fixture


@pytest.mark.parametrize(
    "case",
    load_fixture()["cases"][:12],
    ids=lambda case: case["id"],
)
def test_frozen_h13g3_policy_controls(case):
    if case["relation"] == "transition_outside_advertised_set":
        count = case.get("intervening_count", 0)
        ctx = prepared(interleaved_workflow(count) if count else workflow())
    else:
        ctx = prepared(repeated())
    policy = policy_for(case)
    doc = document(
        ctx,
        policy,
        policy_complete=case.get("policy_complete", True),
        subject_scope=case.get("subject_scope", "operation_wide"),
        resource_scope=case.get("resource_scope", "exact_route_operation"),
    )
    out = invoke(ctx, scenario(ctx, doc))
    assert out.outcomes[0].status == case["expected"]
    assert out.question_id == ctx["question"].id
    assert out.window == tuple(type(out.window[0])(**row) for row in ctx["window"])
    assert out.target_occurrence_id == ctx["question"].target_occurrence_id
    assert out.conclusion_scope == "DECLARED_BUSINESS_POLICY_APPLICABILITY_ONLY"
    assert not out.policy_truth_verified
    assert not out.backend_effect_verified
    assert not out.finding_created
    assert not out.suppression_allowed
    assert not out.dispatch_enabled


def test_opposed_policy_descriptions_are_context_dependent():
    ctx = prepared(workflow())
    allowed = scenario(
        ctx,
        document(
            ctx,
            {
                "kind": "transition",
                "allowed_transitions": [
                    {"from_state": "initial", "to_state": "complete"}
                ],
            },
        ),
    )
    denied = scenario(
        ctx,
        document(
            ctx,
            {
                "kind": "transition",
                "allowed_transitions": [{"from_state": "initial", "to_state": "ready"}],
            },
        ),
    )
    out = invoke(ctx, allowed, denied)
    assert tuple(row.status for row in out.outcomes) == (
        "DECLARED_ALLOWED",
        "DECLARED_NOT_ALLOWED",
    )
    assert out.conclusion == "CONTEXT_DEPENDENT"


def test_missing_policy_is_unresolved_and_does_not_remove_h12_question():
    ctx = prepared(workflow())
    out = invoke(ctx)
    assert out.conclusion == "UNRESOLVED"
    assert out.outcomes[0].diagnostic == "context_missing"
    assert (
        ctx["question"]
        in build_research_review(
            ctx["source"], manifest=ctx["manifest"], acceptance=ctx["acceptance"]
        ).inventory.invariants.questions
    )


def test_exact_intervening_members_are_retained_in_report():
    ctx = prepared(interleaved_workflow(2))
    doc = document(
        ctx,
        {
            "kind": "transition",
            "allowed_transitions": [{"from_state": "initial", "to_state": "complete"}],
        },
    )
    out = invoke(ctx, scenario(ctx, doc))
    assert len(out.window) == 5
    assert [member.role for member in out.window].count("intervening") == 2
    assert tuple(member.window_index for member in out.window) == tuple(range(5))
    assert (
        tuple(
            member.occurrence_id
            for member in out.window
            if member.role == "intervening"
        )
        == ctx["question"].intervening_ids
    )
    assert "intervening_event_noninterference" in out.unverified_premises


@pytest.mark.parametrize(
    "change",
    [
        {"question_id": "f" * 64},
        {"target_occurrence_id": "e" * 64},
        {"method": "POST"},
        {"url": "https://example.invalid/other"},
        {"mutation_request_digest": "a" * 64},
        {"relation": "repeated_equal_request_observed_increment"},
    ],
)
def test_document_binding_mismatch_is_unresolved(change):
    ctx = prepared(workflow())
    doc = document(
        ctx,
        {
            "kind": "transition",
            "allowed_transitions": [{"from_state": "initial", "to_state": "complete"}],
        },
        **change,
    )
    out = invoke(ctx, scenario(ctx, doc))
    assert out.outcomes[0].status == "UNRESOLVED"
    assert out.outcomes[0].diagnostic in {"binding_mismatch", "invalid_context"}


@pytest.mark.parametrize("mutation", ["omit", "duplicate", "reorder", "replace"])
def test_window_membership_cannot_hide_or_rewrite_intervening_events(mutation):
    ctx = prepared(interleaved_workflow(1))
    doc = document(
        ctx,
        {
            "kind": "transition",
            "allowed_transitions": [{"from_state": "initial", "to_state": "complete"}],
        },
    )
    if mutation == "omit":
        doc["window"] = doc["window"][:-1]
    elif mutation == "duplicate":
        doc["window"][1] = deepcopy(doc["window"][0])
    elif mutation == "reorder":
        doc["window"] = list(reversed(doc["window"]))
    else:
        doc["window"][1]["request_id"] = "f" * 64
    out = invoke(ctx, scenario(ctx, doc))
    assert out.outcomes[0].status == "UNRESOLVED"


def test_unaccepted_document_wrong_digest_and_wrong_scope_are_unresolved():
    ctx = prepared(workflow())
    doc = document(
        ctx,
        {
            "kind": "transition",
            "allowed_transitions": [{"from_state": "initial", "to_state": "complete"}],
        },
    )
    assert invoke(ctx, scenario(ctx, doc, accepted=False)).conclusion == "UNRESOLVED"
    assert (
        invoke(ctx, scenario(ctx, doc, digest="f" * 64)).outcomes[0].diagnostic
        == "context_unaccepted"
    )
    wrong_scope = ctx["acceptance"].model_copy(update={"scope_digest": "f" * 64})
    assert (
        invoke(ctx, scenario(ctx, doc, scope=wrong_scope)).outcomes[0].diagnostic
        == "context_unaccepted"
    )


def test_duplicate_json_keys_and_unknown_fields_fail_closed():
    ctx = prepared(workflow())
    doc = document(
        ctx,
        {
            "kind": "transition",
            "allowed_transitions": [{"from_state": "initial", "to_state": "complete"}],
        },
    )
    raw = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()
    duplicate = raw[:-1] + b', "schema_version":"business-policy-window.h13g3.v1"}'
    accepted = AcceptedBusinessPolicy(
        scope=ctx["acceptance"],
        document_digest=hashlib.sha256(duplicate).hexdigest(),
        authority="analyst_accepted_business_policy_description",
    )
    out = invoke(
        ctx, BusinessPolicyScenario(document_bytes=duplicate, accepted_policy=accepted)
    )
    assert out.outcomes[0].diagnostic == "invalid_context"
    doc["unexpected"] = True
    out = invoke(ctx, scenario(ctx, doc))
    assert out.outcomes[0].diagnostic == "invalid_context"


@pytest.mark.parametrize(
    "policy,complete",
    [
        (
            {
                "kind": "transition",
                "allowed_transitions": [
                    {"from_state": "initial", "to_state": "complete"},
                    {"from_state": "initial", "to_state": "complete"},
                ],
            },
            True,
        ),
        (
            {
                "kind": "transition",
                "allowed_transitions": [
                    {"from_state": "initial", "to_state": "initial"}
                ],
            },
            True,
        ),
        (
            {
                "kind": "transition",
                "allowed_transitions": [
                    {"from_state": "x" * 65, "to_state": "complete"}
                ],
            },
            True,
        ),
        ({"kind": "repeat", "max_identical_mutations_per_window": 2}, True),
    ],
)
def test_invalid_or_mismatched_policy_rules_are_unresolved(policy, complete):
    ctx = prepared(workflow())
    doc = document(ctx, policy, policy_complete=complete)
    out = invoke(ctx, scenario(ctx, doc))
    assert out.outcomes[0].status == "UNRESOLVED"


def test_repeat_limit_is_exact_int_and_document_limits_are_enforced():
    ctx = prepared(repeated())
    doc = document(
        ctx,
        {"kind": "repeat", "max_identical_mutations_per_window": True},
    )
    out = invoke(ctx, scenario(ctx, doc))
    assert out.outcomes[0].status == "UNRESOLVED"
    with pytest.raises(ValidationError):
        BusinessPolicyScenario(document_bytes=b"x" * 16385)
    with pytest.raises(ValueError, match="invalid_business_policy_scenarios"):
        invoke(ctx, *(BusinessPolicyScenario() for _ in range(9)))


def test_wrong_relation_selection_and_source_replay_are_rejected():
    ctx = prepared(workflow())
    with pytest.raises(ValueError, match="invalid_business_policy_selection"):
        review_business_policy_applicability(
            ctx["source"],
            raw=ctx["raw"],
            manifest=ctx["manifest"],
            acceptance=ctx["acceptance"],
            question_id="f" * 64,
        )
    with pytest.raises(SourceReplayError):
        review_business_policy_applicability(
            ctx["source"],
            raw=ctx["raw"] + b" ",
            manifest=ctx["manifest"],
            acceptance=ctx["acceptance"],
            question_id=ctx["question"].id,
        )


def test_private_state_and_policy_values_never_enter_portable_report(monkeypatch):
    def offline(*args, **kwargs):
        pytest.fail("unexpected network operation")

    monkeypatch.setattr("socket.socket", offline)
    monkeypatch.setattr("socket.getaddrinfo", offline)
    entries = [
        read({"state": "PRIVATE_BEFORE", "allowed_next_states": []}, 1),
        mutation({"state": "PRIVATE_AFTER"}, 2, method="PATCH"),
        read({"state": "PRIVATE_AFTER"}, 3),
    ]
    ctx = prepared(entries)
    doc = document(
        ctx,
        {
            "kind": "transition",
            "allowed_transitions": [
                {"from_state": "PRIVATE_BEFORE", "to_state": "PRIVATE_AFTER"}
            ],
        },
        operation_key="PRIVATE_OPERATION_KEY",
        policy_version="PRIVATE_POLICY_VERSION",
    )
    before = ctx["source"].case.model_dump()
    out = invoke(ctx, scenario(ctx, doc))
    encoded = out.model_dump_json()
    for secret in (
        "PRIVATE_BEFORE",
        "PRIVATE_AFTER",
        "PRIVATE_OPERATION_KEY",
        "PRIVATE_POLICY_VERSION",
        "https://example.invalid/fixture",
    ):
        assert secret not in encoded
    assert ctx["source"].case.model_dump() == before
    assert not ctx["source"].case.findings
    assert out.outcomes[0].status == "DECLARED_ALLOWED"
    assert {
        "accepted_policy_description_truth",
        "same_authenticated_subject",
        "resource_identity",
        "backend_effect_and_causality",
        "capture_completeness",
        "intervening_event_noninterference",
        "clock_domain_and_elapsed_time",
        "actual_repeat_effect_count",
    } <= set(out.unverified_premises)


def test_report_rejects_authority_escalation_and_is_deterministic():
    ctx = prepared(workflow())
    doc = document(
        ctx,
        {
            "kind": "transition",
            "allowed_transitions": [{"from_state": "initial", "to_state": "complete"}],
        },
    )
    item = scenario(ctx, doc)
    first = invoke(ctx, item)
    second = invoke(ctx, item)
    assert first == second
    with pytest.raises(ValidationError):
        type(first)(**(first.model_dump() | {"finding_created": True}))
    with pytest.raises(ValidationError):
        type(first)(**(first.model_dump() | {"policy_truth_verified": True}))
