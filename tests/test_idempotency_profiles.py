"""Synthetic Stage C1 profile and window checks."""

import pytest

from srf.analyzers._foundation_config import FoundationError
from srf.analyzers._idempotency_profiles import (
    MAX_TICK,
    IdempotencyLimits,
    IdempotencyProfile,
    classify_window,
    prepare_profile,
)
from srf.analyzers.business_logic import LifecycleProfile
from srf.analyzers.source_coverage import PrivacyPolicyV1, SourceMapping
from srf.analyzers.workflow_correlation import (
    TenantScopeMapping,
    WorkflowCorrelationProfile,
)


def profile_fixture():
    # Role names are closed vocabulary, not values extracted from traffic.
    roles = (
        ("id", "response_json_member", "string", "resource_identity_comparison", 0),
        (
            "tenant_id",
            "response_json_member",
            "string",
            "resource_identity_comparison",
            1,
        ),
        ("Idempotency-Key", "request_header", "string", "idempotency_comparison", 2),
        (
            "effect_id",
            "response_json_member",
            "string",
            "effect_identity_comparison",
            3,
        ),
        ("quantity", "request_json_member", "integer", "state_comparison", 0),
        ("attempt_id", "request_json_member", "string", "state_comparison", 4),
        ("effect_attempt_id", "response_json_member", "string", "state_comparison", 4),
        ("window_id", "response_json_member", "string", "state_comparison", 5),
        ("window_start", "response_json_member", "integer", "state_comparison", 5),
        ("admission_tick", "response_json_member", "integer", "state_comparison", 5),
        ("clock_id", "response_json_member", "string", "state_comparison", 5),
        ("final_status", "response_json_member", "string", "state_comparison", 3),
        ("authoritative", "response_json_member", "boolean", "state_comparison", 3),
        ("canonical", "response_json_member", "boolean", "state_comparison", 3),
        ("reversed", "response_json_member", "boolean", "state_comparison", 3),
        ("effect_count", "response_json_member", "integer", "state_comparison", 3),
        ("window_complete", "response_json_member", "boolean", "state_comparison", 3),
    )
    mappings = tuple(
        SourceMapping(
            name=name,
            kind=kind,
            operand=operand,
            usage=usage,
            namespace_ref=namespace,
            numeric_domain=(
                "sequence_number"
                if name in ("window_start", "admission_tick")
                else "quantity"
                if operand == "integer"
                else "unspecified"
            ),
        )
        for name, kind, operand, usage, namespace in roles
    )
    policy = PrivacyPolicyV1(mappings=mappings)
    lifecycle = LifecycleProfile(
        state_fields=tuple(m.name for m in mappings if m.usage == "state_comparison")
    )
    workflow = WorkflowCorrelationProfile(
        lifecycle_profile=lifecycle,
        tenant_mappings=(
            TenantScopeMapping(
                mapping_id="tenant-map",
                source="json",
                direction="response",
                name="tenant_id",
            ),
        ),
    )
    profile = IdempotencyProfile(
        profile_id=1,
        version=1,
        rule_id=1,
        rule_version=1,
        method="PATCH",
        collection="orders",
        route_shape="tenant_item",
        operation_basis="declared_item_route",
        policy_basis="one_effect_per_key_window",
        resource_ref=0,
        tenant_ref=1,
        key_ref=2,
        effect_ref=3,
        request_refs=(4,),
        request_basis="declared_complete_retry_fields",
        attempt_ref=5,
        effect_attempt_ref=6,
        linkage_basis="authoritative_attempt_echo",
        window_ref=7,
        start_ref=8,
        admission_ref=9,
        clock_ref=10,
        clock_basis="authoritative_relative_server_ms",
        ttl_ms=1000,
        start_uncertainty_ms=0,
        admission_uncertainty_ms=0,
        final_status_ref=11,
        terminal_status="completed",
        authority_ref=12,
        canonical_ref=13,
        reversal_ref=14,
        effect_basis="canonical_final_business_record",
        alias_basis="canonical_identity_guard",
        reversal_basis="explicit_reversal_guard",
        count_ref=15,
        completeness_ref=16,
        count_basis="authoritative_window_count",
    )
    return profile, workflow, policy


def test_prepares_independent_validated_snapshots():
    p, w, policy = profile_fixture()
    actual, workflow, privacy, digest = prepare_profile(p, w, policy)
    assert (actual, workflow, privacy) == (p, w, policy)
    assert actual is not p and workflow is not w and privacy is not policy
    assert len(digest) == 64
    assert prepare_profile(p, w, policy)[-1] == digest


@pytest.mark.parametrize(
    "changes",
    [
        {"ttl_ms": 500},
        {"ttl_ms": None},
        {"route_shape": "item"},
        {"method": "PUT"},
        {"admission_uncertainty_ms": 1},
        {"terminal_status": "created"},
    ],
)
def test_semantic_identity_includes_all_declared_semantics(changes):
    p, w, policy = profile_fixture()
    modified = p.model_copy(update=changes)
    assert modified.profile_id == p.profile_id and modified.version == p.version
    assert prepare_profile(modified, w, policy)[-1] != prepare_profile(p, w, policy)[-1]


@pytest.mark.parametrize(
    "changes",
    [
        {"key_ref": 3},
        {"effect_ref": 2},
        {"request_refs": ()},
        {"request_refs": (4, 4)},
        {"count_ref": None},
        {"ttl_ms": False},
        {"ttl_ms": 0},
        {"ttl_ms": MAX_TICK + 1},
        {"route_shape": "action"},
        {"method": "GET"},
        {"clock_basis": "har"},
        {"authority_ref": 127},
        {"terminal_status": "pending"},
    ],
)
def test_unchecked_invalid_profile_is_rejected(changes):
    p, w, policy = profile_fixture()
    with pytest.raises(FoundationError, match="^invalid_profile$"):
        prepare_profile(p.model_copy(update=changes), w, policy)


@pytest.mark.parametrize(
    "ref,changes",
    [
        (2, {"name": "Authorization"}),
        (2, {"name": "private-synthetic-marker"}),
        (2, {"kind": "response_json_member"}),
        (2, {"usage": "resource_identity_comparison"}),
        (3, {"namespace_ref": 0}),
        (3, {"operand": "integer", "numeric_domain": "quantity"}),
        (3, {"name": "id"}),
        (4, {"kind": "response_json_member"}),
        (6, {"namespace_ref": 0}),
        (8, {"numeric_domain": "quantity"}),
        (9, {"namespace_ref": 0}),
        (12, {"operand": "string"}),
        (14, {"kind": "request_json_member"}),
        (15, {"numeric_domain": "signed_delta"}),
    ],
)
def test_invalid_mapping_is_rejected_without_echo(ref, changes):
    p, w, policy = profile_fixture()
    mappings = list(policy.mappings)
    mappings[ref] = mappings[ref].model_copy(update=changes)
    bad = policy.model_copy(update={"mappings": tuple(mappings)})
    with pytest.raises(FoundationError, match="^invalid_profile$") as exc:
        prepare_profile(p, w, bad)
    assert "private-synthetic-marker" not in repr(exc.value)


def test_duplicate_header_case_and_cross_usage_mapping_is_ambiguous():
    p, w, policy = profile_fixture()
    for other in (
        policy.mappings[2].model_copy(update={"name": "idempotency-key"}),
        policy.mappings[2].model_copy(update={"usage": "resource_identity_comparison"}),
    ):
        bad = policy.model_copy(update={"mappings": (*policy.mappings, other)})
        with pytest.raises(FoundationError, match="^invalid_profile$"):
            prepare_profile(p, w, bad)


def test_non_state_integer_identity_requires_sequence_domain():
    p, w, policy = profile_fixture()
    mappings = list(policy.mappings)
    mappings[3] = mappings[3].model_copy(
        update={"operand": "integer", "numeric_domain": "sequence_number"}
    )
    good = policy.model_copy(update={"mappings": tuple(mappings)})
    assert prepare_profile(p, w, good)[-1] != prepare_profile(p, w, policy)[-1]


def test_supported_request_key_sources():
    p, w, policy = profile_fixture()
    for kind in ("request_json_member", "request_form_param"):
        mappings = list(policy.mappings)
        mappings[2] = mappings[2].model_copy(
            update={"kind": kind, "name": "idempotency_key"}
        )
        assert prepare_profile(
            p, w, policy.model_copy(update={"mappings": tuple(mappings)})
        )[-1]


def test_config_budget_and_tenant_scope():
    p, w, policy = profile_fixture()
    with pytest.raises(FoundationError, match="^config_limit$"):
        prepare_profile(p, w, policy, max_profile_bytes=0)
    for workflow in (
        w.model_copy(
            update={"tenant_policy": "single_tenant_capture", "tenant_mappings": ()}
        ),
        w.model_copy(
            update={
                "tenant_mappings": (
                    w.tenant_mappings[0].model_copy(
                        update={"source": "header", "direction": "request"}
                    ),
                )
            }
        ),
    ):
        with pytest.raises(FoundationError, match="^invalid_profile$"):
            prepare_profile(p, workflow, policy)


@pytest.mark.parametrize(
    "args,expected",
    [
        ((100, 100, 10, 0, 0), "inside"),
        ((100, 109, 10, 0, 0), "inside"),
        ((100, 110, 10, 0, 0), "outside"),
        ((100, 99, 10, 0, 0), "outside"),
        ((100, 101, 10, 1, 1), "indeterminate"),
        ((100, 102, 10, 1, 1), "inside"),
        ((100, 108, 10, 1, 1), "indeterminate"),
        ((100, 112, 10, 1, 1), "outside"),
        ((100, 98, 10, 1, 1), "indeterminate"),
        ((100, 100, None, 0, 0), "indeterminate"),
        ((100, 100, 0, 0, 0), "indeterminate"),
        ((True, 100, 10, 0, 0), "indeterminate"),
        ((100, 100.0, 10, 0, 0), "indeterminate"),
        ((MAX_TICK, MAX_TICK, 1, 0, 0), "indeterminate"),
        ((0, 0, 10, 1, 0), "indeterminate"),
        ((100, MAX_TICK, 10, 0, 1), "indeterminate"),
        ((-1, 100, 10, 0, 0), "indeterminate"),
    ],
)
def test_half_open_window_boundaries(args, expected):
    assert classify_window(*args) == expected


def test_limits_are_strict_and_bounded():
    for kwargs in (
        {"max_groups": -1},
        {"max_group_members": 513},
        {"max_profiles": True},
    ):
        with pytest.raises(ValueError):
            IdempotencyLimits(**kwargs)
