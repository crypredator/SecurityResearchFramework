"""Synthetic tests for the PHASE 14.3.1 trusted orchestration boundary."""

import json
import socket
from dataclasses import FrozenInstanceError

import pytest
from test_coverage_sources import change_message, imported, request_for, shared
from test_sensitive_data import entry
from test_source_coverage import MARKER, RESOURCE, setup_case

from srf.analyzers import analysis_foundation as af
from srf.analyzers import source_coverage as sc
from srf.analyzers import workflow_correlation as wc
from srf.analyzers.business_logic import LifecycleProfile
from srf.integrations.http.models import ImportOptions


def run_case(c, options=None, profile=None):
    result, req, policy = c
    return af.analyze_foundation(
        result, (req,), policy=policy, options=options, profile=profile
    )


def pair_case(
    left=17,
    right=18,
    *,
    left_operand="integer",
    right_operand="integer",
    right_namespace=0,
):
    result = imported(
        [
            entry(
                response_body=json.dumps({"revision": left, "version": right}),
            )
        ]
    )
    _, a, pa = request_for(
        result, name="revision", operand=left_operand, domain="quantity"
    )
    _, b, pb = request_for(
        result, name="version", ordinal=1, operand=right_operand, domain="quantity"
    )
    mb = pb.mappings[0].model_copy(update={"namespace_ref": right_namespace})
    policy = sc.PrivacyPolicyV1(mappings=(pa.mappings[0], mb))
    return result, (a, b.model_copy(update={"mapping_ref": 1})), policy


def internal(c, options=None, profile=None):
    result, requests, policy = c
    return af._own_run(
        result,
        requests,
        policy=policy,
        options=options or af.FoundationOptions(),
        profile=profile or wc.WorkflowCorrelationProfile(),
    )


def test_positive_coverage_binding_and_safe_projection(caplog):
    c = setup_case("private-synthetic-state", tenant=MARKER, include_params=False)
    report = run_case(c)
    assert report.status != "failed"
    assert report.summary.resolved == 1 and report.summary.candidate_count == 0
    assert report.summary.upstream_calls == 3 and report.summary.coverage_calls == 1
    ev = report.operands[0].evidence
    assert ev.binding.locator == c[1].locator
    assert ev.binding.receipt_id == c[0].receipt.id
    assert ev.binding.blob_id == c[0].receipt.blob_id
    assert ev.observation_ref is not None
    assert ev.event_ref == 0 and ev.operand_type == "string"
    assert report.coverage.records[0].proof is not None
    assert report.manifest.business_options.max_fields == 4096
    assert report.manifest.sensitive_options.max_total_evidence == 100000
    for output in (
        str(report),
        repr(report),
        report.model_dump_json(),
        json.dumps(report.model_dump(mode="json")),
        caplog.text,
    ):
        assert MARKER not in output
        assert "private-synthetic-state" not in output
        assert "api.invalid" not in output


def test_private_bundle_frozen_and_releases_transient_references():
    result, requests, policy = pair_case()
    with internal((result, requests, policy)) as run:
        assert run.analysis().summary.resolved == 2
        assert run.bundle.source is result
        assert run.bundle.config.policy == policy
        assert run.bundle.config.policy is not policy
        with pytest.raises(FrozenInstanceError):
            run.bundle.source = None
        assert run.compare(0, 1, "lt") == ("true", None)
        assert run.compare(1, 0, "lt") == ("false", None)
        assert run.compare(0, 1, "eq") == ("false", None)
        assert run.analysis().summary.comparisons == 3
        assert run.values
    assert run.closed and not run.values and not run.slot_keys
    assert run.bundle is run.context is run.source is run.resolver is None
    assert run.compare(0, 1, "lt") == ("indeterminate", "closed_context")


@pytest.mark.parametrize(
    "left,right,operand1,operand2,namespace",
    [
        (False, 0, "boolean", "integer", 0),
        ("17", 17, "string", "integer", 0),
        (17, 17, "integer", "integer", 1),
    ],
)
def test_internal_comparison_has_no_coercion_or_cross_namespace(
    left, right, operand1, operand2, namespace
):
    c = pair_case(
        left,
        right,
        left_operand=operand1,
        right_operand=operand2,
        right_namespace=namespace,
    )
    with internal(c) as run:
        assert run.analysis().summary.resolved == 2
        assert run.compare(0, 1, "eq") == ("indeterminate", "type_mismatch")
        assert run.analysis().summary.comparisons == 0


def test_internal_comparison_budget_is_checked_before_work():
    with internal(pair_case(), af.FoundationOptions(max_comparisons=1)) as run:
        assert run.compare(0, 1, "lt") == ("true", None)
        assert run.compare(0, 1, "lt") == ("indeterminate", "comparison_limit")
        result = run.analysis()
        assert result.status == "partial"
        assert result.summary.comparisons == 1
        assert "comparisons" in result.summary.exhausted


def test_exact_effective_options_and_no_extra_dependency_runs(monkeypatch):
    c = setup_case(include_params=False)
    w = wc.WorkflowCorrelationOptions(
        max_exchanges=4,
        max_json_bytes=1024,
        max_total_json_bytes=3072,
        max_url_bytes=1024,
        max_json_depth=8,
        max_json_nodes=128,
        max_headers_per_message=12,
        max_parameters_per_message=16,
        max_diagnostics=11,
    )
    calls = []
    original_b = af.analyze_business_logic
    original_s = af.analyze_sensitive_data
    original_w = af.analyze_workflows

    def b(source, options=None, profile=None):
        calls.append(("business", source, options, profile))
        return original_b(source, options=options, profile=profile)

    def s(source, options=None):
        calls.append(("sensitive", source, options, None))
        return original_s(source, options=options)

    def workflow(source, options=None, profile=None):
        calls.append(("workflow", source, options, profile))
        return original_w(source, options=options, profile=profile)

    monkeypatch.setattr(af, "analyze_business_logic", b)
    monkeypatch.setattr(wc, "analyze_business_logic", b)
    monkeypatch.setattr(af, "analyze_sensitive_data", s)
    monkeypatch.setattr(wc, "analyze_sensitive_data", s)
    monkeypatch.setattr(af, "analyze_workflows", workflow)
    report = run_case(c, af.FoundationOptions(workflow=w))
    assert report.summary.resolved == 1
    assert [x[0] for x in calls] == [
        "business",
        "sensitive",
        "workflow",
        "business",
        "sensitive",
    ]
    assert all(x[1] is c[0] for x in calls)
    assert calls[0][2] == calls[3][2] == report.manifest.business_options
    assert calls[1][2] == calls[4][2] == report.manifest.sensitive_options
    assert calls[0][3] == calls[3][3]
    assert calls[2][2] == w
    assert report.manifest.business_options.max_total_bytes == 3072
    assert report.manifest.sensitive_options.max_total_body_bytes == 3072
    assert report.manifest.sensitive_options.max_headers_per_message == 12
    assert len(type(report.manifest.business_options).model_fields) == 9
    assert len(type(report.manifest.sensitive_options).model_fields) == 17


def test_empty_bundle_still_validates_receipt_and_options(monkeypatch):
    source = imported([], ImportOptions(registration_key="empty-a"))
    other = imported([], ImportOptions(registration_key="empty-b"))
    valid = af.analyze_foundation(source)
    assert valid.status != "failed" and valid.manifest is not None
    assert valid.summary.requested == 0
    fake = af.analyze_workflows(other)
    monkeypatch.setattr(af, "analyze_workflows", lambda *a, **kw: fake)
    invalid = af.analyze_foundation(source)
    assert invalid.status == "failed"
    assert invalid.manifest is invalid.coverage is None
    assert invalid.diagnostics[-1].code == "dependency_mismatch"


def test_empty_sensitive_from_other_receipt_fails_closed(monkeypatch):
    source = imported([], ImportOptions(registration_key="sensitive-empty-a"))
    other = imported([], ImportOptions(registration_key="sensitive-empty-b"))
    fake = af.analyze_sensitive_data(other)
    monkeypatch.setattr(af, "analyze_sensitive_data", lambda *a, **kw: fake)
    report = af.analyze_foundation(source)
    assert report.status == "failed" and report.manifest is None
    assert report.diagnostics[-1].code == "dependency_mismatch"


def test_same_profile_id_version_different_mappings_cannot_join_bundle(monkeypatch):
    result, req, policy = setup_case(include_params=False)
    original = af.analyze_workflows
    profile = wc.WorkflowCorrelationProfile()
    alt = profile.model_copy(
        update={
            "lifecycle_profile": LifecycleProfile(
                state_fields=("phase", "revision", "alternate_field")
            )
        }
    )
    assert alt.profile_id == profile.profile_id and alt.version == profile.version
    monkeypatch.setattr(
        af,
        "analyze_workflows",
        lambda source, options=None, profile=None: original(
            source, options=options, profile=alt
        ),
    )
    report = af.analyze_foundation(result, (req,), profile=profile, policy=policy)
    assert report.status == "failed" and report.summary.resolved == 0
    assert report.diagnostics[-1].code == "dependency_mismatch"


def test_version_and_native_event_mismatches_fail_closed(monkeypatch):
    c = setup_case(include_params=False)
    original = af.analyze_business_logic

    def fake(source, options=None, profile=None):
        r = original(source, options=options, profile=profile)
        e = r.events[0].model_copy(update={"receipt_id": "0" * 64})
        return r.model_copy(update={"events": (e,)})

    monkeypatch.setattr(af, "analyze_business_logic", fake)
    report = run_case(c)
    assert report.status == "failed" and not report.operands
    assert report.diagnostics[-1].code == "dependency_mismatch"


def test_native_field_ordinal_mismatch_cannot_authorize_operand(monkeypatch):
    c = setup_case(include_params=False)
    original = af.analyze_business_logic

    def fake(source, options=None, profile=None):
        r = original(source, options=options, profile=profile)
        return r.model_copy(
            update={
                "observed": (r.observed[0].model_copy(update={"member_ordinal": 1}),)
            }
        )

    monkeypatch.setattr(af, "analyze_business_logic", fake)
    report = run_case(c)
    assert report.status == "failed" and report.summary.resolved == 0


def test_public_api_does_not_accept_external_bundle():
    source = imported([])
    with pytest.raises(TypeError):
        af.analyze_foundation(source, bundle=object())
    with pytest.raises(TypeError):
        af.analyze_foundation(source, manifest=object())
    with pytest.raises(TypeError):
        af.analyze_foundation(source, evaluator=lambda: None)


@pytest.mark.parametrize(
    "field,value",
    [
        ("max_input_bytes", 0),
        ("max_input_nodes", 0),
        ("max_core_refs", 0),
        ("max_input_exchanges", 0),
        ("max_requests", 0),
        ("max_resolver_comparison_bytes", 0),
    ],
)
def test_preflight_hard_stops_without_upstream_dispatch(field, value, monkeypatch):
    def forbidden(*a, **kw):
        pytest.fail("upstream must not start")

    monkeypatch.setattr(af, "analyze_business_logic", forbidden)
    report = run_case(setup_case(), af.FoundationOptions(**{field: value}))
    assert report.status in ("partial", "failed")
    assert report.summary.upstream_calls == 0
    assert report.summary.resolved == 0
    assert report.manifest is None
    assert report.summary.exhausted


@pytest.mark.parametrize(
    "limit", list(type(af.FoundationOptions().aggregate).model_fields)
)
def test_aggregate_reservation_checked_before_upstream(limit, monkeypatch):
    def forbidden(*a, **kw):
        pytest.fail("aggregate reservation must precede upstream")

    monkeypatch.setattr(af, "analyze_business_logic", forbidden)
    aggregate = af.FoundationOptions().aggregate.model_copy(update={limit: 0})
    report = run_case(setup_case(), af.FoundationOptions(aggregate=aggregate))
    assert report.status == "partial"
    assert report.summary.upstream_calls == 0
    assert "aggregate" in report.summary.exhausted


def test_coverage_record_missing_even_when_legacy_checks_finish():
    c = setup_case(include_params=False)
    opts = af.FoundationOptions(coverage=sc.CoverageLimits(max_records=0))
    report = run_case(c, opts)
    assert report.manifest is not None and report.coverage is not None
    assert report.summary.resolved == 0
    assert report.operands[0].decision == "unknown"
    assert report.operands[0].reason == "locator_uncovered"
    assert report.summary.extraction_attempts == 0


def test_privacy_block_prevents_any_downstream_extraction():
    report = run_case(setup_case(MARKER, include_params=False))
    assert report.summary.blocked == 1 and report.summary.extraction_attempts == 0
    assert report.operands[0].evidence is None
    assert report.coverage.records[0].decision == "block"
    assert MARKER not in report.model_dump_json()


@pytest.mark.parametrize(
    "body",
    [
        '{"phase":"ready","x":{"n":1,"n":2}}',
        '{"phase":"ready","phase":"other"}',
        '{"phase":"ready"} trailing',
        '{"phase":null}',
        '{"phase":false}',
    ],
)
def test_invalid_unsupported_or_mismatched_body_never_resolves(body):
    report = run_case(setup_case(body=body, include_params=False))
    assert report.summary.resolved == 0
    assert report.summary.extraction_attempts == 0


def test_partial_localized_import_preserves_independent_coverage():
    result = imported(
        [
            entry(response_body='{"phase":"ready"}'),
            entry(
                response_body='{"phase":"ready"}',
                request_headers=[{"name": "broken", "value": 42}],
            ),
        ]
    )
    report = run_case(request_for(result, position=0))
    assert result.status == "partial"
    assert report.status == "partial" and report.summary.resolved == 1
    assert report.coverage.records[0].loss_scope == "isolated_elsewhere"


def test_shared_payload_conflict_outside_requested_occurrence_fails_before_upstream():
    result = shared()
    body = (
        result.exchanges[1]
        .messages[1]
        .body.model_copy(update={"text": '{"phase":"other"}'})
    )
    bad = change_message(result, 1, 1, body=body)
    report = run_case(request_for(bad, position=0))
    assert report.status == "failed" and report.summary.upstream_calls == 0
    assert report.diagnostics[-1].code == "dependency_mismatch"


def test_original_header_ordinal_gap_never_receives_clearance():
    result = imported(
        [
            entry(
                request_headers=[
                    {"name": None, "value": "bad"},
                    {"name": "phase", "value": "ready"},
                ]
            )
        ]
    )
    assert result.exchanges[0].messages[0].headers[0].ordinal == 1
    for ordinal in (0, 1):
        report = run_case(
            request_for(result, kind="request_header", usage=RESOURCE, ordinal=ordinal)
        )
        assert report.summary.resolved == 0 and report.summary.extraction_attempts == 0


def test_second_operand_source_budget_preserves_completed_first():
    result, requests, policy = pair_case()
    first = af.analyze_foundation(result, requests[:1], policy=policy)
    assert first.summary.resolved == 1
    cap = first.summary.resolver_source_bytes
    report = af.analyze_foundation(
        result,
        requests,
        policy=policy,
        options=af.FoundationOptions(max_resolver_source_bytes=cap),
    )
    assert report.status == "partial"
    assert [x.decision for x in report.operands] == ["resolved", "unknown"]
    assert "source_bytes" in report.summary.exhausted
    assert report.summary.resolver_source_bytes <= cap


@pytest.mark.parametrize(
    "field,expected",
    [
        ("max_operand_attempts", "operands"),
        ("max_operand_bytes", "operand_bytes"),
        ("max_transient_entries", "transient_entries"),
        ("max_transient_bytes", "transient_bytes"),
        ("max_evidence", "evidence"),
    ],
)
def test_operand_and_evidence_limits_fail_closed(field, expected):
    report = run_case(setup_case(), af.FoundationOptions(**{field: 0}))
    assert report.status == "partial" and report.summary.resolved == 0
    assert expected in report.summary.exhausted
    assert report.operands[0].evidence is None


def test_diagnostics_suppression_independent_of_partial_status():
    report = run_case(setup_case(MARKER), af.FoundationOptions(max_diagnostics=0))
    assert report.status == "partial"
    assert not report.diagnostics and report.summary.suppressed_diagnostics > 0
    assert "diagnostics" in report.summary.exhausted


def test_repeated_receipt_stable_source_links_not_transferred_authorization():
    a = setup_case(registry_key="synthetic-reg-a", include_params=False)
    b = setup_case(registry_key="synthetic-reg-b", include_params=False)
    ar, br = run_case(a), run_case(b)
    assert ar.summary.resolved == br.summary.resolved == 1
    assert ar.manifest.source_blob_id == br.manifest.source_blob_id
    assert ar.manifest.source_receipt_id != br.manifest.source_receipt_id
    assert (
        ar.operands[0].evidence.binding.locator
        == br.operands[0].evidence.binding.locator
    )
    assert ar.manifest.numeric_config_id == br.manifest.numeric_config_id
    with internal((a[0], (a[1],), a[2])) as run:
        assert not run.context.permits(
            b[0], b[1], policy=b[2], limits=run.options.coverage
        )


def test_typed_float_config_identity_and_nonfinite_rejection():
    base = setup_case(include_params=False)
    source, req, policy = base
    reports = []
    for seconds in (15, 15.0, 15.125):
        limits = source.run.options.model_copy(update={"max_seconds": seconds})
        result = source.model_copy(
            update={"run": source.run.model_copy(update={"options": limits})}
        )
        reports.append(af.analyze_foundation(result, (req,), policy=policy))
    assert all(x.summary.resolved == 1 for x in reports)
    ids = [x.manifest.numeric_config_id for x in reports]
    assert ids[0] == ids[1] and ids[0] != ids[2]
    for seconds in (float("nan"), float("inf"), float("-inf")):
        limits = source.run.options.model_copy(update={"max_seconds": seconds})
        result = source.model_copy(
            update={"run": source.run.model_copy(update={"options": limits})}
        )
        report = af.analyze_foundation(result, (req,), policy=policy)
        assert report.status == "failed" and report.summary.upstream_calls == 0


def test_invalid_private_profile_metadata_never_leaks_into_output(caplog):
    c = setup_case(label=MARKER)
    report = run_case(c)
    assert report.status == "failed" and report.summary.upstream_calls == 0
    assert report.diagnostics[-1].code == "invalid_profile"
    assert MARKER not in report.model_dump_json()
    assert MARKER not in caplog.text


def test_source_and_config_unchecked_models_fail_before_dependencies():
    result, req, policy = setup_case()
    bad = change_message(
        result, 0, 1, headers=list(result.exchanges[0].messages[1].headers)
    )
    report = af.analyze_foundation(bad, (req,), policy=policy)
    assert report.status == "failed" and report.summary.upstream_calls == 0
    opts = af.FoundationOptions().model_copy(update={"max_requests": 2**31})
    report = run_case((result, req, policy), opts)
    assert report.status == "failed" and report.summary.upstream_calls == 0


def test_no_network_deterministic_and_no_core_mutation(monkeypatch):
    c = setup_case(include_params=False)
    before = c[0].model_dump(mode="json")
    a = run_case(c)

    def denied(*a, **kw):
        pytest.fail("network access is forbidden")

    monkeypatch.setattr(socket, "socket", denied)
    monkeypatch.setattr(socket, "getaddrinfo", denied)
    b = run_case(c)
    assert a == b
    assert c[0].model_dump(mode="json") == before


def test_untrusted_exception_text_is_not_a_diagnostic(monkeypatch):
    def broken(*a, **kw):
        raise ValueError(MARKER)

    monkeypatch.setattr(af, "analyze_business_logic", broken)
    report = run_case(setup_case())
    assert report.status == "failed" and MARKER not in report.model_dump_json()


def cross_event_case(
    *,
    same_tenant=True,
    same_resource=True,
    same_origin=True,
    include_resource=True,
    include_tenant=True,
    tenant_namespace=1,
    tenant_policy="require_known_match",
):
    rows = []
    for i, revision in enumerate((18, 17)):
        tenant = "1" if i == 0 or same_tenant else "2"
        resource = "7" if i == 0 or same_resource else "8"
        origin = "api.invalid" if i == 0 or same_origin else "other.invalid"
        obj = entry(
            url=f"https://{origin}/tenants/{tenant}/orders/{resource}",
            response_body=json.dumps(
                {"id": resource, "tenant_id": tenant, "revision": revision}
            ),
        )
        obj["startedDateTime"] = f"2026-01-01T00:00:0{i}.000000Z"
        rows.append(obj)
    result = imported(rows)
    _, a, pa = request_for(
        result, name="revision", ordinal=2, operand="integer", domain="quantity"
    )
    _, b, _ = request_for(
        result,
        position=1,
        name="revision",
        ordinal=2,
        operand="integer",
        domain="quantity",
    )
    _, x, px = request_for(result, name="id", ordinal=0, usage=RESOURCE)
    _, y, _ = request_for(result, position=1, name="id", ordinal=0, usage=RESOURCE)
    _, t, pt = request_for(result, name="tenant_id", ordinal=1, usage=RESOURCE)
    _, u, _ = request_for(
        result, position=1, name="tenant_id", ordinal=1, usage=RESOURCE
    )
    policy = sc.PrivacyPolicyV1(
        mappings=(
            pa.mappings[0],
            px.mappings[0],
            pt.mappings[0].model_copy(update={"namespace_ref": tenant_namespace}),
        )
    )
    requests = (a, b)
    if include_resource:
        requests += tuple(r.model_copy(update={"mapping_ref": 1}) for r in (x, y))
    if include_tenant:
        requests += tuple(r.model_copy(update={"mapping_ref": 2}) for r in (t, u))
    tenant_mappings = (
        (
            wc.TenantScopeMapping(
                mapping_id="tenant-map",
                source="json",
                direction="response",
                name="tenant_id",
            ),
        )
        if tenant_policy == "require_known_match"
        else ()
    )
    profile = wc.WorkflowCorrelationProfile(
        tenant_policy=tenant_policy, tenant_mappings=tenant_mappings
    )
    return (result, requests, policy), profile


def test_cross_event_typed_compare_requires_observed_scope_and_covered_resource():
    c, profile = cross_event_case()
    with internal(c, profile=profile) as run:
        result = run.analysis()
        assert result.summary.resolved == 6
        refs = {x.request_slot: x.evidence for x in result.operands}
        assert refs[2].resource_ref is not None and refs[3].resource_ref is not None
        assert refs[4].tenant_observation_ref is not None
        assert refs[5].tenant_observation_ref is not None
        assert run.compare(1, 0, "lt") == ("true", None)
        assert run.compare(0, 1, "lt") == ("false", None)
        assert run.analysis().summary.comparisons == 6
        assert result.summary.candidate_count == 0


@pytest.mark.parametrize(
    "kwargs",
    [
        {"same_tenant": False},
        {"same_resource": False},
        {"same_origin": False},
        {"include_resource": False},
        {"include_tenant": False},
        {"tenant_namespace": 0},
        {"tenant_policy": "single_tenant_capture"},
        {"tenant_policy": "tenant_not_applicable"},
    ],
)
def test_cross_event_compare_does_not_infer_scope(kwargs):
    c, profile = cross_event_case(**kwargs)
    with internal(c, profile=profile) as run:
        assert run.analysis().summary.resolved >= 2
        assert run.compare(0, 1, "lt") == ("indeterminate", "unknown_scope")
        assert run.analysis().summary.comparisons == 0


def test_cross_event_comparison_budget_includes_resource_equality():
    c, profile = cross_event_case()
    with internal(
        c, profile=profile, options=af.FoundationOptions(max_comparisons=1)
    ) as run:
        assert run.compare(1, 0, "lt") == ("indeterminate", "comparison_limit")
        assert run.analysis().summary.comparisons == 1


def test_public_enum_and_opaque_string_are_separate_types():
    c = pair_case(
        "pending", "unlisted-synthetic", left_operand="string", right_operand="string"
    )
    with internal(c) as run:
        refs = {x.request_slot: x.evidence for x in run.analysis().operands}
        assert refs[0].semantic_type == "enum"
        assert refs[1].semantic_type == "opaque_string"
        assert run.compare(0, 1, "eq") == ("indeterminate", "type_mismatch")


def test_legacy_path_only_resource_does_not_require_new_raw_path_operands():
    result = imported(
        [
            entry(
                url="https://api.invalid/tenants/1/orders/7",
                response_body='{"tenant_id":"1","phase":"ready"}',
            )
        ]
    )
    report = run_case(request_for(result, ordinal=1))
    assert report.status != "failed" and report.summary.resolved == 1


def test_partial_unknown_global_import_has_no_trusted_bundle():
    entries = [entry(response_body='{"phase":"ready"}')] * 2
    result = imported(
        entries, ImportOptions(max_entries=1, registration_key="partial-global")
    )
    report = run_case(request_for(result))
    assert result.status == "partial"
    assert report.status == "partial" and report.summary.upstream_calls == 0
    assert report.summary.resolved == 0 and report.manifest is None


def test_coverage_from_another_receipt_cannot_be_used(monkeypatch):
    a = setup_case(registry_key="synthetic-clearance-a", include_params=False)
    b = setup_case(registry_key="synthetic-clearance-b", include_params=False)
    batch = sc.inspect_source_coverage(
        b[0], (b[1],), policy=b[2], limits=sc.CoverageLimits()
    )
    monkeypatch.setattr(sc, "inspect_source_coverage", lambda *a, **kw: batch)
    report = run_case(a)
    assert report.status == "failed" and report.summary.resolved == 0
    assert report.manifest is None and report.coverage is None


def test_absent_positive_proof_cannot_be_used_even_if_decision_says_allow(monkeypatch):
    c = setup_case(include_params=False)
    batch = sc.inspect_source_coverage(
        c[0], (c[1],), policy=c[2], limits=sc.CoverageLimits()
    )
    fake = batch.model_copy(
        update={"records": (batch.records[0].model_copy(update={"proof": None}),)}
    )
    monkeypatch.setattr(sc, "inspect_source_coverage", lambda *a, **kw: fake)
    report = run_case(c)
    assert report.summary.resolved == 0
    assert report.summary.extraction_attempts == 0


def test_diagnostics_limit_cannot_hide_invalid_configuration():
    c = setup_case(label=MARKER)
    report = run_case(c, af.FoundationOptions(max_diagnostics=0))
    assert report.status == "failed"
    assert report.summary.suppressed_diagnostics == 1
    assert report.diagnostics == ()


def test_upstream_version_mismatch_is_not_trusted(monkeypatch):
    c = setup_case(include_params=False)
    original = af.analyze_sensitive_data
    monkeypatch.setattr(
        af,
        "analyze_sensitive_data",
        lambda *args, **kwargs: original(*args, **kwargs).model_copy(
            update={"ruleset_version": "2"}
        ),
    )
    result = run_case(c)
    assert result.status == "failed" and result.summary.resolved == 0
    assert result.diagnostics[-1].code == "dependency_mismatch"


def test_repeated_locator_uses_bounded_transient_cache():
    result, req, policy = setup_case(include_params=False)
    report = af.analyze_foundation(result, (req, req), policy=policy)
    assert report.summary.resolved == 2
    assert report.summary.transient_entries == 1
    assert report.summary.cache_hits == 1
    assert report.summary.extraction_attempts == 1


@pytest.mark.parametrize("kind", ["origin", "tenant", "observation", "resource"])
def test_mismatched_upstream_scope_membership_fails_closed(monkeypatch, kind):
    c, profile = cross_event_case()
    original_w = af.analyze_workflows
    original_b = af.analyze_business_logic

    def fake_workflow(*args, **kwargs):
        result = original_w(*args, **kwargs)
        if kind == "observation":
            observations = result.tenant_observations
            return result.model_copy(
                update={
                    "tenant_observations": (
                        observations[0].model_copy(update={"message_id": "0" * 64}),
                        *observations[1:],
                    )
                }
            )
        field = "origin_scope_id" if kind == "origin" else "tenant_scope_id"
        return result.model_copy(
            update={
                "events": (
                    result.events[0].model_copy(update={field: "0" * 64}),
                    *result.events[1:],
                )
            }
        )

    def fake_business(*args, **kwargs):
        result = original_b(*args, **kwargs)
        return result.model_copy(
            update={
                "resources": (
                    result.resources[0].model_copy(update={"group_id": "0" * 64}),
                    *result.resources[1:],
                )
            }
        )

    if kind == "resource":
        monkeypatch.setattr(af, "analyze_business_logic", fake_business)
    else:
        monkeypatch.setattr(af, "analyze_workflows", fake_workflow)
    report = af.analyze_foundation(c[0], c[1], policy=c[2], profile=profile)
    assert report.status == "failed" and report.summary.resolved == 0
    assert report.manifest is None
    assert report.diagnostics[-1].code == "dependency_mismatch"


def test_public_package_exports_foundation_api():
    from srf.analyzers import AggregateLimits, FoundationOptions, analyze_foundation

    assert analyze_foundation is af.analyze_foundation
    assert isinstance(FoundationOptions().aggregate, AggregateLimits)


def test_partial_summary_with_invalid_counts_fails_before_upstream():
    result, req, policy = setup_case(include_params=False)
    summary = result.summary.model_copy(update={"partial_records": -1})
    report = af.analyze_foundation(
        result.model_copy(update={"summary": summary}), (req,), policy=policy
    )
    assert report.status == "failed" and report.summary.upstream_calls == 0


@pytest.mark.parametrize(
    "kind",
    [
        "failed_with_allow",
        "incomplete_proof",
        "bad_reason",
        "bad_summary",
        "wrong_version",
        "diagnostic_code",
        "negative_counter",
        "invalid_slot",
    ],
)
def test_review_rejects_malformed_coverage_dependency(monkeypatch, kind):
    c = setup_case(include_params=False)
    batch = sc.inspect_source_coverage(
        c[0], (c[1],), policy=c[2], limits=sc.CoverageLimits()
    )
    rec = batch.records[0]
    if kind == "failed_with_allow":
        fake = batch.model_copy(update={"status": "failed"})
    elif kind == "incomplete_proof":
        proof = rec.proof.model_copy(update={"name_done": False})
        fake = batch.model_copy(
            update={"records": (rec.model_copy(update={"proof": proof}),)}
        )
    elif kind == "bad_reason":
        fake = batch.model_copy(
            update={"records": (rec.model_copy(update={"reason": MARKER}),)}
        )
    elif kind == "bad_summary":
        fake = batch.model_copy(
            update={"summary": batch.summary.model_copy(update={"allowed": 0})}
        )
    elif kind == "wrong_version":
        fake = batch.model_copy(update={"detector_version": "2"})
    elif kind == "diagnostic_code":
        diagnostic = sc.CoverageDiagnostic(code="checked_for_usage").model_copy(
            update={"code": MARKER}
        )
        fake = batch.model_copy(update={"diagnostics": (diagnostic,)})
    elif kind == "negative_counter":
        fake = batch.model_copy(
            update={"summary": batch.summary.model_copy(update={"candidate_bytes": -1})}
        )
    else:
        fake = batch.model_copy(
            update={"records": (rec.model_copy(update={"request_slot": 9}),)}
        )
    monkeypatch.setattr(sc, "inspect_source_coverage", lambda *a, **kw: fake)
    report = run_case(c)
    assert report.status == "failed"
    assert report.manifest is report.coverage is None
    assert report.summary.resolved == report.summary.extraction_attempts == 0
    assert MARKER not in report.model_dump_json()


def test_genuine_failed_coverage_retains_safe_counters_but_no_bundle():
    c = setup_case(include_params=False)
    opts = af.FoundationOptions(coverage=sc.CoverageLimits(max_total_source_bytes=0))
    with internal((c[0], (c[1],), c[2]), options=opts) as run:
        result = run.analysis()
        assert result.status == "failed"
        assert result.manifest is None and run.bundle is None
        assert result.coverage.status == "failed"
        assert result.coverage.summary.allowed == 0
        assert "source_bytes" in result.coverage.summary.exhausted
        assert result.summary.resolved == 0


def test_tenant_clearance_budget_gap_never_authorizes_cross_event_comparison():
    c, profile = cross_event_case()
    with internal(
        c,
        profile=profile,
        options=af.FoundationOptions(
            max_evidence=4,
        ),
    ) as run:
        assert run.analysis().summary.resolved == 4
        assert run.compare(0, 1, "lt")[0] == "indeterminate"
        assert run.analysis().summary.comparisons == 0


def test_scope_comparison_requires_tenant_resource_and_state_budget():
    c, profile = cross_event_case()
    for cap in (0, 1, 2, 3):
        with internal(
            c, profile=profile, options=af.FoundationOptions(max_comparisons=cap)
        ) as run:
            assert run.analysis().summary.resolved == 6
            assert run.compare(1, 0, "lt") == (
                ("true", None) if cap == 3 else ("indeterminate", "comparison_limit")
            )
            assert run.analysis().summary.comparisons == cap


def test_uncanonical_core_metadata_is_not_silently_normalized():
    result, req, policy = setup_case(include_params=False)
    receipt = result.receipt.model_copy(update={"source": " synthetic HAR "})
    bad = result.model_copy(update={"receipt": receipt})
    report = run_case((bad, req, policy))
    assert report.status == "failed" and report.summary.upstream_calls == 0


def test_long_case_metadata_is_bounded_before_computed_id_work(monkeypatch):
    c = setup_case(tenant="synthetic-" + "x" * 2000, include_params=False)
    monkeypatch.setattr(
        af, "analyze_business_logic", lambda *a, **kw: pytest.fail("unexpected call")
    )
    report = run_case(c)
    assert report.status == "partial"
    assert report.summary.upstream_calls == 0 and "input" in report.summary.exhausted


def test_declared_output_reservation_covers_group_reference_multipliers():
    c = setup_case(include_params=False)
    report = run_case(c)
    reservation = report.manifest.reservation
    w = report.manifest.workflow_options
    assert reservation.output_slots >= 5 * w.max_groups * w.max_group_members
    cap = reservation.output_slots - 1
    agg = af.FoundationOptions().aggregate.model_copy(update={"max_output_slots": cap})
    limited = run_case(c, af.FoundationOptions(aggregate=agg))
    assert limited.status == "partial" and limited.summary.upstream_calls == 0
