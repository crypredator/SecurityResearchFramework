"""Synthetic Stage B verification; no traffic or live targets."""

import json
import socket

import pytest
from test_coverage_sources import change_message, imported
from test_sensitive_data import entry
from test_source_coverage import MARKER

from srf.analyzers import business_invariants as bi
from srf.analyzers.analysis_foundation import FoundationOptions
from srf.analyzers.business_logic import LifecycleProfile
from srf.analyzers.source_coverage import (
    CoverageLimits,
    CoverageRequest,
    PrivacyPolicyV1,
    SourceLocator,
    SourceMapping,
)
from srf.analyzers.workflow_correlation import (
    TenantScopeMapping,
    WorkflowCorrelationProfile,
)
from srf.integrations.http.models import ImportOptions


def fixture(
    bodies,
    *,
    method="PATCH",
    origins=None,
    tenants=None,
    resources=None,
    registration="synthetic-stage-b",
    tenant_policy="require_known_match",
):
    """Build explicit mappings for declared synthetic observed fields."""
    entries = []
    for i, body in enumerate(bodies):
        origin = origins[i] if origins else "api.invalid"
        tenant = tenants[i] if tenants else "1"
        resource = resources[i] if resources else "7"
        obj = entry(
            url=f"https://{origin}/tenants/{tenant}/orders/{resource}",
            response_body=json.dumps(body),
        )
        obj["request"]["method"] = method
        obj["startedDateTime"] = f"2026-01-01T00:00:0{i}.000000Z"
        entries.append(obj)
    result = imported(entries, ImportOptions(registration_key=registration))
    names = tuple(dict.fromkeys(k for body in bodies for k in body))
    mappings = []
    for name in names:
        sample = next(
            (body[name] for body in bodies if name in body and body[name] is not None),
            "",
        )
        operand = {str: "string", int: "integer", bool: "boolean"}.get(
            type(sample), "string"
        )
        identity = name in ("id", "tenant_id")
        mappings.append(
            SourceMapping(
                name=name,
                kind="response_json_member",
                operand=operand,
                usage="resource_identity_comparison"
                if identity
                else "state_comparison",
                numeric_domain=("sequence_number" if name == "sequence" else "quantity")
                if operand == "integer"
                else "unspecified",
                namespace_ref=int(name == "tenant_id"),
            )
        )
    policy = PrivacyPolicyV1(mappings=tuple(mappings))
    life = LifecycleProfile(
        state_fields=tuple(n for n in names if n not in ("id", "tenant_id"))
    )
    profile = WorkflowCorrelationProfile(
        lifecycle_profile=life,
        tenant_policy=tenant_policy,
        tenant_mappings=(
            TenantScopeMapping(
                mapping_id="tenant-map",
                source="json",
                direction="response",
                name="tenant_id",
            ),
        )
        if tenant_policy == "require_known_match" and "tenant_id" in names
        else (),
    )
    requests = tuple(
        CoverageRequest(
            mapping_ref=names.index(name),
            usage=mappings[names.index(name)].usage,
            locator=SourceLocator(
                occurrence_id=row.occurrence_id,
                message_id=row.messages[1].core.id,
                direction="response",
                slot=1,
                kind="response_json_member",
                ordinal=j,
            ),
        )
        for row, body in zip(result.exchanges, bodies, strict=True)
        for j, name in enumerate(body)
    )
    return result, requests, policy, profile, {name: i for i, name in enumerate(names)}


def analyze(c, rule, **kw):
    source, requests, policy, profile, _ = c
    return bi.analyze_business_invariants(
        source,
        requests,
        profiles=(bi.InvariantProfile(rules=(rule,)),),
        policy=policy,
        profile=profile,
        **kw,
    )


def transition(c, cls=bi.AllowedTransition, **kw):
    names = c[-1]
    return cls(
        **(
            dict(
                rule_id=1,
                collection="orders",
                operation="update_candidate",
                before_ref=names["phase"],
                after_ref=names["status"],
                tenant_independent=True,
                record_basis="explicit_transition_record",
                pairs=(("pending", "approved"),),
            )
            | kw
        )
    )


def relationship(c, **kw):
    names = c[-1]
    return bi.RequiredRelationship(
        **(
            dict(
                rule_id=1,
                collection="orders",
                operation="update_candidate",
                record_basis="same_response_projection",
                left_ref=names["phase"],
                right_ref=names["status"],
                tenant_independent=True,
                value_type="enum",
            )
            | kw
        )
    )


def monotonic(c, **kw):
    names = c[-1]
    return bi.MonotonicConstraint(
        **(
            dict(
                rule_id=1,
                collection="orders",
                operation="update_candidate",
                value_ref=names["revision"],
                order_ref=names["sequence"],
                epoch_ref=names["epoch"],
                resource_ref=names["id"],
                tenant_ref=names["tenant_id"],
                projection_ref=names["projection"],
                order_basis="authoritative_sequence",
                scale="revision",
            )
            | kw
        )
    )


def mono_body(value=18, order=1, epoch=1, projection=True, resource="7", tenant="1"):
    return {
        "id": resource,
        "tenant_id": tenant,
        "revision": value,
        "sequence": order,
        "epoch": epoch,
        "projection": projection,
    }


@pytest.mark.parametrize(
    "after,expected",
    [
        ("approved", "consistent_with_observations"),
        ("completed", "candidate"),
        ("unknown-synthetic", "indeterminate"),
        (None, "indeterminate"),
    ],
)
def test_allowed_transition(after, expected):
    c = fixture([{"phase": "pending", "status": after}])
    result = analyze(c, transition(c))
    assert result.status != "failed", result.diagnostics
    assert [r.outcome for r in result.evaluations] == [expected]
    assert len(result.candidates) == int(expected == "candidate")


@pytest.mark.parametrize(
    "basis,intermediate,expected",
    [
        ("snapshots", False, "indeterminate"),
        ("explicit_transition_record", True, "not_applicable"),
        ("explicit_transition_record", None, "indeterminate"),
        ("explicit_transition_record", False, "candidate"),
    ],
)
def test_immediacy_and_intermediate_counterevidence(basis, intermediate, expected):
    c = fixture(
        [{"phase": "pending", "status": "completed", "intermediate": intermediate}]
    )
    # Null has no supported type. Declare the boolean role, still require coverage.
    if intermediate is None:
        p = c[2]
        mappings = tuple(
            m.model_copy(update={"operand": "boolean"})
            if m.name == "intermediate"
            else m
            for m in p.mappings
        )
        c = (*c[:2], PrivacyPolicyV1(mappings=mappings), *c[3:])
    result = analyze(
        c, transition(c, record_basis=basis, intermediate_ref=c[-1]["intermediate"])
    )
    assert result.status != "failed"
    assert result.evaluations[0].outcome == expected
    assert bool(result.candidates) == (expected == "candidate")


@pytest.mark.parametrize(
    "exception,expected",
    [
        (True, "consistent_with_observations"),
        (False, "candidate"),
        (None, "indeterminate"),
    ],
)
def test_forbidden_transition_exception(exception, expected):
    c = fixture([{"phase": "pending", "status": "completed", "exception": exception}])
    p = c[2]
    c = (
        *c[:2],
        PrivacyPolicyV1(
            mappings=tuple(
                m.model_copy(update={"operand": "boolean"})
                if m.name == "exception"
                else m
                for m in p.mappings
            )
        ),
        *c[3:],
    )
    rule = transition(
        c,
        bi.ForbiddenTransition,
        pairs=(("pending", "completed"),),
        exception_ref=c[-1]["exception"],
    )
    result = analyze(c, rule)
    assert result.evaluations[0].outcome == expected
    assert bool(result.candidates) == (expected == "candidate")


def test_different_operation_is_not_applicable():
    c = fixture([{"phase": "pending", "status": "completed"}], method="GET")
    result = analyze(c, transition(c))
    assert result.evaluations[0].outcome == "not_applicable"


@pytest.mark.parametrize(
    "left,right,kind,relation,pairs,expected",
    [
        ("pending", "pending", "enum", "equal", (), "consistent_with_observations"),
        ("pending", "approved", "enum", "equal", (), "candidate"),
        (17, 17, "integer", "equal", (), "consistent_with_observations"),
        (
            17,
            18,
            "integer",
            "allowed_pairs",
            ((17, 18),),
            "consistent_with_observations",
        ),
        (17, 19, "integer", "allowed_pairs", ((17, 18),), "candidate"),
        (False, True, "boolean", "equal", (), "candidate"),
        ("unlisted-a", "unlisted-b", "opaque_string", "equal", (), "candidate"),
    ],
)
def test_required_relationship(left, right, kind, relation, pairs, expected):
    c = fixture([{"phase": left, "status": right}])
    result = analyze(
        c, relationship(c, value_type=kind, relation=relation, pairs=pairs)
    )
    assert result.evaluations[0].outcome == expected
    assert bool(result.candidates) == (expected == "candidate")


@pytest.mark.parametrize(
    "second,changes,expected",
    [
        (mono_body(17, 2), {}, "candidate"),
        (mono_body(19, 2), {}, "consistent_with_observations"),
        (mono_body(18, 2), {"allow_equal": False}, "candidate"),
        (mono_body(17, 2, epoch=2), {}, "not_applicable"),
        (mono_body(17, 1), {}, "indeterminate"),
        (mono_body(17, 2, projection=False), {}, "indeterminate"),
        (mono_body(17, 2), {"order_basis": "unknown"}, "indeterminate"),
        (mono_body(17, 2), {"scale": "unknown"}, "indeterminate"),
        (mono_body(17, 2), {"direction": "decreasing"}, "consistent_with_observations"),
    ],
)
def test_monotonic(second, changes, expected):
    c = fixture([mono_body(), second])
    result = analyze(c, monotonic(c, **changes))
    assert result.status != "failed", result.diagnostics
    assert result.evaluations[0].outcome == expected
    assert bool(result.candidates) == (expected == "candidate")


def test_monotonic_authoritative_order_not_har_order():
    c = fixture([mono_body(17, 2), mono_body(18, 1)])
    result = analyze(c, monotonic(c))
    assert len(result.candidates) == 1


@pytest.mark.parametrize(
    "changes",
    [
        {"origins": ["api.invalid", "other.invalid"]},
        {"tenants": ["1", "2"]},
        {"resources": ["7", "8"]},
        {"tenant_policy": "single_tenant_capture"},
        {"tenant_policy": "tenant_not_applicable"},
    ],
)
def test_cross_event_scope_does_not_infer_equivalence(changes):
    b = [mono_body(), mono_body(17, 2)]
    if "tenants" in changes:
        b[1]["tenant_id"] = "2"
    if "resources" in changes:
        b[1]["id"] = "8"
    c = fixture(b, **changes)
    result = analyze(c, monotonic(c))
    assert not result.candidates
    assert result.status != "failed"


def test_missing_tenant_clearance_prevents_monotonic_candidate():
    c = fixture([mono_body(), mono_body(17, 2)])
    req = tuple(r for r in c[1] if r.mapping_ref != c[-1]["tenant_id"])
    c = (c[0], req, *c[2:])
    result = analyze(c, monotonic(c))
    assert not result.candidates and result.summary.indeterminate > 0


def test_sensitive_operand_never_emitted():
    c = fixture([{"phase": "pending", "status": MARKER}])
    result = analyze(c, transition(c))
    assert not result.candidates and result.summary.indeterminate > 0
    assert MARKER not in result.model_dump_json()


def test_candidate_budget_atomic_and_deterministic():
    c = fixture([{"phase": "pending", "status": "completed"}] * 2)
    rule = transition(c)
    report = analyze(c, rule, limits=bi.InvariantLimits(max_candidates=1))
    assert report.status == "partial"
    assert len(report.candidates) == 1 and report.summary.suppressed_candidates == 1
    assert report == analyze(c, rule, limits=bi.InvariantLimits(max_candidates=1))
    limited = analyze(c, rule, options=FoundationOptions(max_evidence=4))
    assert not limited.candidates and limited.summary.suppressed_candidates == 2


def test_repeated_receipt_does_not_change_candidate_id():
    a = fixture(
        [{"phase": "pending", "status": "completed"}], registration="synthetic-a"
    )
    b = fixture(
        [{"phase": "pending", "status": "completed"}], registration="synthetic-b"
    )
    x, y = analyze(a, transition(a)), analyze(b, transition(b))
    assert x.source_receipt_id != y.source_receipt_id
    assert x.candidates[0].id == y.candidates[0].id
    assert x.candidates[0].supporting[0].operand.binding.receipt_id != (
        y.candidates[0].supporting[0].operand.binding.receipt_id
    )


def test_different_semantic_rules_have_different_candidate_ids():
    c = fixture([{"phase": "pending", "status": "completed"}])
    a = analyze(c, transition(c))
    b = analyze(c, transition(c, pairs=(("approved", "pending"),)))
    assert a.candidates[0].id != b.candidates[0].id


def test_no_network_no_core_mutation(monkeypatch):
    c = fixture([{"phase": "pending", "status": "completed"}])
    before = c[0].model_dump(mode="json")

    def denied(*a, **kw):
        pytest.fail("network forbidden")

    monkeypatch.setattr(socket, "socket", denied)
    monkeypatch.setattr(socket, "getaddrinfo", denied)
    report = analyze(c, transition(c))
    assert report.candidates
    assert c[0].model_dump(mode="json") == before
    assert report == analyze(c, transition(c))


def test_exhaustion_before_required_operand():
    c = fixture([{"phase": "pending", "status": "completed"}])
    report = analyze(
        c, transition(c), options=FoundationOptions(max_operand_attempts=1)
    )
    assert not report.candidates and report.status == "partial"
    report = analyze(
        c,
        transition(c),
        options=FoundationOptions(coverage=CoverageLimits(max_records=1)),
    )
    assert not report.candidates and report.status == "partial"


def test_duplicate_json_representation_and_null_abstain():
    c = fixture([{"phase": "pending", "status": "completed"}])
    body = c[0].exchanges[0].messages[1].body
    text = '{"phase":"pending","status":"completed","status":"approved"}'
    bad = change_message(
        c[0],
        0,
        1,
        body=body.model_copy(
            update={
                "text": text,
                "exported_text_bytes": len(text),
                "declared_size": len(text),
            }
        ),
    )
    result = analyze((bad, *c[1:]), transition(c))
    assert not result.candidates


def test_epoch_reset_may_reuse_sequence_without_violation():
    c = fixture([mono_body(18, 1, epoch=1), mono_body(17, 1, epoch=2)])
    result = analyze(c, monotonic(c))
    assert not result.candidates
    assert [r.outcome for r in result.evaluations] == ["not_applicable"]
    assert {e.role for e in result.evaluations[0].supporting} == {
        "epoch_left",
        "epoch_right",
        "resource_left",
        "resource_right",
        "tenant_left",
        "tenant_right",
        "projection_left",
        "projection_right",
    }


def test_monotonic_enum_uses_declared_order_not_lexical_order():
    c = fixture([mono_body("approved", 1), mono_body("pending", 2)])
    result = analyze(
        c,
        monotonic(
            c,
            value_type="enum",
            scale="ordinal_enum",
            enum_order=("pending", "approved", "completed"),
        ),
    )
    assert result.summary.candidates == 1


def test_duplicate_authoritative_order_does_not_choose_one_observation():
    c = fixture([mono_body(18, 1), mono_body(17, 1), mono_body(16, 2)])
    result = analyze(c, monotonic(c))
    assert not result.candidates
    assert result.evaluations[0].reason == "ambiguous_order"


def test_same_event_tenant_dependent_requires_declared_scope_coverage():
    c = fixture(
        [{"id": "7", "tenant_id": "1", "phase": "pending", "status": "completed"}]
    )
    r = transition(
        c,
        tenant_independent=False,
        resource_ref=c[-1]["id"],
        tenant_ref=c[-1]["tenant_id"],
    )
    valid = analyze(c, r)
    assert valid.summary.candidates == 1
    assert {e.role for e in valid.candidates[0].supporting} == {
        "before",
        "after",
        "resource",
        "tenant",
    }
    requests = tuple(req for req in c[1] if req.mapping_ref != c[-1]["tenant_id"])
    denied = analyze((c[0], requests, *c[2:]), r)
    assert denied.summary.indeterminate == 1 and not denied.candidates


def test_missing_and_incompatible_observed_values_do_not_create_candidates():
    c = fixture(
        [{"phase": 17, "status": 17}, {"phase": 17}, {"phase": 17, "status": False}]
    )
    result = analyze(c, relationship(c, value_type="integer"))
    assert [r.outcome for r in result.evaluations] == [
        "consistent_with_observations",
        "indeterminate",
        "indeterminate",
    ]
    assert not result.candidates


def test_projection_guard_must_be_observed_true():
    c = fixture([{"phase": "pending", "status": "completed", "projection": False}])
    result = analyze(c, relationship(c, projection_ref=c[-1]["projection"]))
    assert result.evaluations[0].outcome == "not_applicable"
    assert not result.candidates


def test_candidate_proof_is_resolvable_in_public_result():
    c = fixture([{"phase": "pending", "status": "completed"}])
    report = analyze(c, transition(c))
    candidate = report.candidates[0]
    records = {r.request_slot: r for r in report.coverage.records}
    for evidence in candidate.supporting:
        operand = evidence.operand
        record = records[operand.coverage_request_slot]
        assert record.decision == "allow" and record.complete and record.proof
        assert record.binding == operand.binding
        assert record.binding.receipt_id == report.source_receipt_id
        assert evidence.upstream_observation_id
        assert evidence.operation_intent_id
        assert evidence.selector.endswith(f"@member/{operand.binding.locator.ordinal}")
    assert candidate.rule_tag == "allowed_transition"
    assert candidate.confidence == "limited"
    assert candidate.counterevidence_status == "unknown"
    assert candidate.basis == "same_response_record"


def test_privacy_safe_result_and_configuration_failure(caplog):
    c = fixture(
        [{"phase": "private-synthetic-value", "status": "different-synthetic-value"}]
    )
    result = analyze(c, relationship(c, value_type="opaque_string"))
    assert result.candidates
    for output in (result.model_dump_json(), repr(result), str(result), caplog.text):
        assert "private-synthetic-value" not in output
        assert "different-synthetic-value" not in output
        assert "api.invalid" not in output
    invalid = relationship(c, value_type="opaque_string").model_copy(
        update={"tag": MARKER}
    )
    profile = bi.InvariantProfile(rules=()).model_copy(update={"rules": (invalid,)})
    failure = bi.analyze_business_invariants(
        c[0],
        c[1],
        profiles=(profile,),
        policy=c[2],
        profile=c[3],
        options=FoundationOptions(max_diagnostics=0),
    )
    assert failure.status == "failed" and not failure.candidates
    assert failure.summary.suppressed_diagnostics == 1
    assert MARKER not in failure.model_dump_json()


def test_evaluation_budget_stops_deterministically_before_next_evaluation():
    c = fixture([{"phase": "pending", "status": "completed"}] * 2)
    r = transition(c)
    for cap in (0, 1):
        report = analyze(c, r, limits=bi.InvariantLimits(max_evaluations=cap))
        assert report.status == "partial"
        assert report.summary.evaluations == cap
        assert report.summary.evaluation_truncated
        assert "evaluations" in report.summary.exhausted


def test_comparison_budget_does_not_publish_partial_evidence():
    c = fixture([{"phase": "pending", "status": "completed"}])
    report = analyze(c, transition(c), options=FoundationOptions(max_comparisons=1))
    assert report.status == "partial" and not report.candidates
    assert report.summary.comparisons == 1
    assert report.evaluations[0].outcome == "indeterminate"


def test_stage_b_aggregate_output_reservation_is_not_independent_of_foundation():
    c = fixture([{"phase": "pending", "status": "completed"}])
    first = analyze(c, transition(c))
    opts = FoundationOptions()
    aggregate = opts.aggregate.model_copy(
        update={"max_output_slots": first.manifest.reservation.output_slots}
    )
    report = analyze(c, transition(c), options=FoundationOptions(aggregate=aggregate))
    assert report.status == "partial" and not report.candidates
    assert "aggregate" in report.summary.exhausted


def test_shared_payload_conflict_prevents_any_rule_evaluation():
    from test_coverage_sources import shared

    source = shared()
    message = source.exchanges[1].messages[1]
    bad = change_message(
        source, 1, 1, body=message.body.model_copy(update={"text": '{"phase":"other"}'})
    )
    c = fixture([{"phase": "pending", "status": "completed"}])
    report = analyze((bad, (), *c[2:]), transition(c))
    assert report.status == "failed" and not report.candidates
    assert report.summary.evaluations == 0


def test_wrong_source_ordinal_cannot_grant_candidate():
    c = fixture([{"phase": "pending", "status": "completed"}])
    first = c[1][0]
    request = first.model_copy(
        update={"locator": first.locator.model_copy(update={"ordinal": 1})}
    )
    report = analyze((c[0], (request, *c[1][1:]), *c[2:]), transition(c))
    assert not report.candidates
    assert report.summary.indeterminate == 1


def test_public_package_exports_stage_b():
    from srf.analyzers import InvariantProfile, analyze_business_invariants

    assert analyze_business_invariants is bi.analyze_business_invariants
    assert InvariantProfile is bi.InvariantProfile


def test_consistent_and_refuted_premise_keep_resolvable_evidence():
    c = fixture([{"phase": "pending", "status": "approved", "intermediate": False}])
    rule = transition(c, intermediate_ref=c[-1]["intermediate"])
    result = analyze(c, rule)
    verdict = result.evaluations[0]
    assert verdict.outcome == "consistent_with_observations"
    assert {e.role for e in verdict.supporting} == {"before", "after", "intermediate"}
    records = {rec.request_slot: rec for rec in result.coverage.records}
    for evidence in verdict.supporting:
        assert (
            records[evidence.operand.coverage_request_slot].binding
            == evidence.operand.binding
        )
        assert records[evidence.operand.coverage_request_slot].proof
    assert result.profiles[verdict.profile_ref].semantic_id
    assert verdict.operation_intent_id and verdict.operation_request_message_id
    c = fixture([{"phase": "pending", "status": "completed", "intermediate": True}])
    verdict = analyze(
        c, transition(c, intermediate_ref=c[-1]["intermediate"])
    ).evaluations[0]
    assert verdict.outcome == "not_applicable"
    assert {e.role for e in verdict.supporting} == {"before", "after", "intermediate"}


def test_consistency_cannot_be_emitted_if_proof_budget_is_exhausted():
    c = fixture([{"phase": "pending", "status": "approved"}])
    result = analyze(c, transition(c), options=FoundationOptions(max_evidence=2))
    assert result.status == "partial"
    assert result.evaluations[0].outcome == "indeterminate"
    assert not result.evaluations[0].supporting
    assert result.summary.suppressed_evaluations == 1
    assert result.summary.evidence_references == 2


def test_relationship_requires_explicit_same_projection_semantics():
    c = fixture([{"phase": "pending", "status": "completed"}])
    report = analyze(c, relationship(c, record_basis="unknown"))
    assert report.evaluations[0].outcome == "indeterminate"
    assert not report.candidates


@pytest.mark.parametrize(
    "flag,expected",
    [
        (False, "not_applicable"),
        (True, "candidate"),
        (None, "indeterminate"),
    ],
)
def test_transition_projection_counterevidence(flag, expected):
    c = fixture([{"phase": "pending", "status": "completed", "projection": flag}])
    p = c[2]
    c = (
        *c[:2],
        PrivacyPolicyV1(
            mappings=tuple(
                m.model_copy(update={"operand": "boolean"})
                if m.name == "projection"
                else m
                for m in p.mappings
            )
        ),
        *c[3:],
    )
    report = analyze(c, transition(c, projection_ref=c[-1]["projection"]))
    assert report.evaluations[0].outcome == expected
    assert bool(report.candidates) == (expected == "candidate")


@pytest.mark.parametrize("claimed_tenant", ["1", "2"])
def test_workflow_header_claim_is_not_lifecycle_tenant_binding(claimed_tenant):
    body = {"id": "7", "tenant_id": "1", "phase": "pending", "status": "completed"}
    raw = entry(
        url="https://api.invalid/tenants/1/orders/7",
        request_headers=[{"name": "tenant_id", "value": claimed_tenant}],
        response_body=json.dumps(body),
    )
    raw["request"]["method"] = "PATCH"
    source = imported([raw])
    row = source.exchanges[0]
    names = tuple(body)
    mappings = tuple(
        SourceMapping(
            name=n,
            kind="request_header" if i == 1 else "response_json_member",
            operand="string",
            usage="resource_identity_comparison" if i < 2 else "state_comparison",
            namespace_ref=int(i == 1),
        )
        for i, n in enumerate(names)
    )
    policy = PrivacyPolicyV1(mappings=mappings)
    profile = WorkflowCorrelationProfile(
        lifecycle_profile=LifecycleProfile(state_fields=("phase", "status")),
        tenant_mappings=(
            TenantScopeMapping(
                mapping_id="tenant-map",
                source="header",
                direction="request",
                name="tenant_id",
            ),
        ),
    )
    requests = tuple(
        CoverageRequest(
            mapping_ref=i,
            usage=m.usage,
            locator=SourceLocator(
                occurrence_id=row.occurrence_id,
                message_id=row.messages[0 if i == 1 else 1].core.id,
                direction="request" if i == 1 else "response",
                slot=0 if i == 1 else 1,
                kind=m.kind,
                ordinal=0 if i == 1 else i,
            ),
        )
        for i, m in enumerate(mappings)
    )
    c = (source, requests, policy, profile, {n: i for i, n in enumerate(names)})
    rule = transition(c, tenant_independent=False, resource_ref=0, tenant_ref=1)
    report = analyze(c, rule)
    assert report.status == "partial" and not report.candidates
    assert report.evaluations[0].reason == "unknown_scope"


def test_rule_config_snapshot_must_match_owned_foundation(monkeypatch):
    from contextlib import contextmanager

    c = fixture([{"phase": "pending", "status": "completed"}])
    original = bi._own_run

    @contextmanager
    def changed(*args, **kwargs):
        workflow = kwargs["profile"]
        life = workflow.lifecycle_profile
        alternate = life.model_copy(
            update={"state_fields": tuple(reversed(life.state_fields))}
        )
        kwargs["profile"] = workflow.model_copy(update={"lifecycle_profile": alternate})
        with original(*args, **kwargs) as run:
            assert run.bundle is not None
            yield run

    monkeypatch.setattr(bi, "_own_run", changed)
    report = analyze(c, transition(c))
    assert report.status == "failed" and not report.candidates
    assert report.manifest is None


def test_no_rule_work_iterator_advancement_after_evaluation_limit(monkeypatch):
    c = fixture([{"phase": "pending", "status": "completed"}] * 2)
    original = bi.rules.work_items
    yielded = []

    def tracked(*a, **kw):
        for item in original(*a, **kw):
            yielded.append(item)
            yield item

    monkeypatch.setattr(bi.rules, "work_items", tracked)
    rule = transition(c)
    result = analyze(c, rule, limits=bi.InvariantLimits(max_evaluations=1))
    assert result.summary.evaluations == len(yielded) == 1
    assert result.summary.evaluation_truncated
    yielded.clear()
    result = analyze(c, rule, limits=bi.InvariantLimits(max_evaluations=2))
    assert result.summary.evaluations == len(yielded) == 2
    assert not result.summary.evaluation_truncated


def test_stage_b_planning_visits_share_aggregate_budget(monkeypatch):
    c = fixture([{"phase": "pending", "status": "completed"}])
    r = transition(c)
    first = analyze(c, r)
    opts = FoundationOptions()
    aggregate = opts.aggregate.model_copy(
        update={
            "max_exchange_visits": first.manifest.reservation.exchange_visits,
        }
    )

    def denied(*a, **kw):
        pytest.fail("Stage B index must not be built after reservation denial")

    monkeypatch.setattr(bi.rules, "build_index", denied)
    limited = analyze(c, r, options=FoundationOptions(aggregate=aggregate))
    assert limited.status == "partial" and not limited.candidates
    assert limited.summary.evaluations == 0
    assert "aggregate" in limited.summary.exhausted


def test_namespace_mismatch_fails_before_foundation(monkeypatch):
    c = fixture([{"phase": "pending", "status": "completed"}])

    def denied(*a, **kw):
        pytest.fail("invalid rule must not dispatch Foundation")

    monkeypatch.setattr(bi, "_own_run", denied)
    report = analyze(c, transition(c, namespace_ref=1))
    assert report.status == "failed" and not report.candidates
