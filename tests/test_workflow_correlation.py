import io
import json

import pytest
from pydantic import ValidationError

import srf.analyzers.workflow_correlation as workflow_correlation_module
from srf.analyzers import (
    CorrelationFieldMapping,
    TenantScopeMapping,
    WorkflowCorrelationOptions,
    WorkflowCorrelationProfile,
    analyze_workflows,
)
from srf.core.models import identity
from srf.core.validation import ResearchCase
from srf.integrations.http.har import import_artifact
from srf.integrations.http.models import ImportOptions


def entry(
    second=0,
    *,
    url="https://api.invalid/tenants/1/orders/7",
    method="POST",
    request_headers=None,
    response_headers=None,
    request_body=None,
    request_mime="application/json",
    request_params=None,
    response_body='{"state":"completed"}',
    response_mime="application/json",
    response_status=200,
    started=None,
    duration=10,
):
    record = {
        "time": duration,
        "request": {
            "method": method,
            "url": url,
            "httpVersion": "HTTP/1.1",
            "headers": list(request_headers or []),
            "cookies": [],
            "bodySize": 0,
        },
        "response": {
            "status": response_status,
            "statusText": "Observed",
            "httpVersion": "HTTP/1.1",
            "headers": list(response_headers or []),
            "cookies": [],
            "content": {
                "text": response_body,
                "size": len(response_body.encode("utf-8")),
                "mimeType": response_mime,
            },
            "bodySize": len(response_body.encode("utf-8")),
            "redirectURL": "",
        },
        "timings": {},
    }
    if started is None:
        record["startedDateTime"] = f"2026-01-02T03:04:{second:02d}.000Z"
    else:
        record["startedDateTime"] = started
    if request_params is not None or request_body is not None:
        post_data = {"mimeType": request_mime}
        if request_params is not None:
            post_data["params"] = list(request_params)
        if request_body is not None:
            post_data["text"] = request_body
        record["request"]["postData"] = post_data
    return record


def load(entries, *, case=None, import_options=None):
    raw = json.dumps(
        {"log": {"version": "1.2", "entries": entries}},
        ensure_ascii=False,
    ).encode("utf-8")
    return import_artifact(
        case or ResearchCase(case="workflow-test"),
        io.BytesIO(raw),
        import_options or ImportOptions(source="synthetic workflow HAR"),
    )


def header_profile(
    *,
    name="X-Workflow-ID",
    tenant_policy="tenant_not_applicable",
    tenant_mappings=(),
    namespace="checkout",
):
    return WorkflowCorrelationProfile(
        profile_id="checkout",
        version="1",
        correlation_mappings=(
            CorrelationFieldMapping(
                mapping_id="workflow-header",
                role="workflow_id",
                namespace=namespace,
                source="header",
                direction="request",
                name=name,
            ),
        ),
        tenant_mappings=tuple(tenant_mappings),
        tenant_policy=tenant_policy,
    )


def header(name, value):
    return {"name": name, "value": value}


def test_explicit_header_key_groups_same_origin_events():
    records = [
        entry(0, request_headers=[header("X-Workflow-ID", "wf-17")]),
        entry(3, request_headers=[header("x-workflow-id", "wf-17")]),
    ]
    result = analyze_workflows(load(records), profile=header_profile())

    assert result.status == "complete"
    assert len(result.events) == 2
    assert len(result.observations) == 2
    assert result.tenant_policy == "tenant_not_applicable"
    assert len(result.groups) == 1
    assert result.groups[0].role == "workflow_id"
    assert result.groups[0].namespace == "checkout"
    assert result.groups[0].tenant_basis == "not_applicable"
    assert {event.tenant_scope_status for event in result.events} == {"not_applicable"}
    assert {event.tenant_scope_basis for event in result.events} == {"not_applicable"}
    assert len(result.workflows) == 1
    assert result.workflows[0].event_ids == tuple(sorted(e.id for e in result.events))


def test_different_values_and_different_origins_do_not_correlate():
    profile = header_profile()
    different_values = analyze_workflows(
        load(
            [
                entry(0, request_headers=[header("X-Workflow-ID", "wf-a")]),
                entry(3, request_headers=[header("X-Workflow-ID", "wf-b")]),
            ]
        ),
        profile=profile,
    )
    different_origins = analyze_workflows(
        load(
            [
                entry(0, request_headers=[header("X-Workflow-ID", "wf-a")]),
                entry(
                    3,
                    url="https://other.invalid/tenants/1/orders/8",
                    request_headers=[header("X-Workflow-ID", "wf-a")],
                ),
            ]
        ),
        profile=profile,
    )

    assert not different_values.groups
    assert not different_origins.groups
    assert not different_origins.workflows


def test_namespace_is_part_of_the_correlation_key():
    records = [
        entry(0, request_headers=[header("X-Workflow-ID", "same")]),
        entry(3, request_headers=[header("X-Workflow-ID", "same")]),
    ]
    first = analyze_workflows(load(records), profile=header_profile(namespace="orders"))
    second = analyze_workflows(
        load(records), profile=header_profile(namespace="payments")
    )

    assert first.groups[0].id != second.groups[0].id
    assert first.profile_id != second.profile_id


@pytest.mark.parametrize(
    "name",
    [
        "password",
        "api_key",
        "Authorization",
        "session_id",
        "email",
        "card_number",
        "iban",
        "cvv",
        "x-csrf-token",
        "client_secret",
    ],
)
def test_sensitive_mapping_names_are_rejected(name):
    with pytest.raises(ValidationError):
        CorrelationFieldMapping(
            mapping_id="unsafe",
            role="workflow_id",
            namespace="checkout",
            source="header",
            direction="request",
            name=name,
        )


def test_sensitive_value_in_benign_header_is_excluded_and_never_echoed():
    secret = "person@example.org"
    result = analyze_workflows(
        load(
            [
                entry(0, request_headers=[header("X-Workflow-ID", secret)]),
                entry(3, request_headers=[header("X-Workflow-ID", secret)]),
            ]
        ),
        profile=header_profile(),
    )
    serialized = result.model_dump_json()

    assert not result.observations
    assert not result.groups
    assert result.summary.sensitive_values_excluded == 2
    assert result.summary.skipped_observations == 2
    assert "sensitive_value_excluded" in {item.code for item in result.diagnostics}
    assert secret not in serialized
    assert secret not in repr(result)


def test_duplicate_matching_headers_are_ambiguous():
    result = analyze_workflows(
        load(
            [
                entry(
                    request_headers=[
                        header("X-Workflow-ID", "first"),
                        header("X-Workflow-ID", "second"),
                    ]
                )
            ]
        ),
        profile=header_profile(),
    )

    assert not result.observations
    assert result.summary.skipped_observations == 1
    assert "correlation_mapping_ambiguous" in {item.code for item in result.diagnostics}


def test_typed_string_and_integer_values_do_not_match():
    profile = WorkflowCorrelationProfile(
        profile_id="typed",
        tenant_policy="tenant_not_applicable",
        correlation_mappings=(
            CorrelationFieldMapping(
                mapping_id="request-header",
                role="workflow_id",
                namespace="typed",
                source="header",
                direction="request",
                name="X-Workflow-ID",
            ),
            CorrelationFieldMapping(
                mapping_id="response-json",
                role="workflow_id",
                namespace="typed",
                source="json",
                direction="response",
                name="workflow_id",
            ),
        ),
    )
    records = [
        entry(0, request_headers=[header("X-Workflow-ID", "7")]),
        entry(3, response_body='{"workflow_id":7,"state":"done"}'),
    ]
    result = analyze_workflows(load(records), profile=profile)

    assert {item.value_type for item in result.observations} == {"string", "integer"}
    assert not result.groups


def test_json_mapping_reads_only_top_level_scalar_fields():
    profile = WorkflowCorrelationProfile(
        tenant_policy="tenant_not_applicable",
        correlation_mappings=(
            CorrelationFieldMapping(
                mapping_id="json-id",
                role="workflow_id",
                namespace="checkout",
                source="json",
                direction="response",
                name="workflow_id",
            ),
        ),
    )
    nested = analyze_workflows(
        load(
            [
                entry(response_body='{"nested":{"workflow_id":"wf-1"}}'),
                entry(3, response_body='{"nested":{"workflow_id":"wf-1"}}'),
            ]
        ),
        profile=profile,
    )
    top_level = analyze_workflows(
        load(
            [
                entry(response_body='{"workflow_id":"wf-1","state":"done"}'),
                entry(3, response_body='{"workflow_id":"wf-1","state":"done"}'),
            ]
        ),
        profile=profile,
    )

    assert not nested.observations
    assert len(top_level.groups) == 1


def test_duplicate_json_keys_make_body_mapping_unavailable():
    profile = WorkflowCorrelationProfile(
        tenant_policy="tenant_not_applicable",
        correlation_mappings=(
            CorrelationFieldMapping(
                mapping_id="json-id",
                role="workflow_id",
                namespace="checkout",
                source="json",
                direction="response",
                name="workflow_id",
            ),
        ),
    )
    result = analyze_workflows(
        load([entry(response_body='{"workflow_id":"first","workflow_id":"second"}')]),
        profile=profile,
    )

    assert not result.observations
    assert "json_duplicate_key" in {item.code for item in result.diagnostics}


def test_form_mapping_uses_har_post_data_params_not_raw_body():
    profile = WorkflowCorrelationProfile(
        tenant_policy="tenant_not_applicable",
        correlation_mappings=(
            CorrelationFieldMapping(
                mapping_id="form-id",
                role="workflow_id",
                namespace="checkout",
                source="form",
                direction="request",
                name="workflow_id",
            ),
        ),
    )
    raw_only = analyze_workflows(
        load(
            [
                entry(
                    request_body="workflow_id=wf-1",
                    request_mime="application/x-www-form-urlencoded",
                )
            ]
        ),
        profile=profile,
    )
    structured = analyze_workflows(
        load(
            [
                entry(
                    request_body="workflow_id=wf-1",
                    request_mime="application/x-www-form-urlencoded",
                    request_params=[{"name": "workflow_id", "value": "wf-1"}],
                ),
                entry(
                    3,
                    request_body="workflow_id=wf-1",
                    request_mime="application/x-www-form-urlencoded",
                    request_params=[{"name": "workflow_id", "value": "wf-1"}],
                ),
            ]
        ),
        profile=profile,
    )

    assert not raw_only.observations
    assert raw_only.status == "partial"
    assert raw_only.summary.skipped_observations == 1
    assert "form_parameters_unavailable" in {item.code for item in raw_only.diagnostics}
    assert len(structured.groups) == 1


def test_repeated_query_parameter_is_ambiguous():
    profile = WorkflowCorrelationProfile(
        tenant_policy="tenant_not_applicable",
        correlation_mappings=(
            CorrelationFieldMapping(
                mapping_id="query-id",
                role="workflow_id",
                namespace="checkout",
                source="query",
                direction="request",
                name="workflow_id",
            ),
        ),
    )
    result = analyze_workflows(
        load(
            [
                entry(
                    url="https://api.invalid/tenants/1/orders/7?workflow_id=one&workflow_id=two"
                )
            ]
        ),
        profile=profile,
    )

    assert not result.observations
    assert "correlation_mapping_ambiguous" in {item.code for item in result.diagnostics}


def test_query_parameter_order_is_not_rewritten_for_uri_matching():
    records = [
        entry(
            0,
            url="https://api.invalid/orders/7",
            response_status=202,
            response_headers=[header("Location", "/operations/42?a=1&b=2")],
        ),
        entry(
            3,
            url="https://api.invalid/operations/42?b=2&a=1",
            method="GET",
        ),
    ]
    result = analyze_workflows(
        load(records),
        profile=WorkflowCorrelationProfile(tenant_policy="tenant_not_applicable"),
    )

    assert len(result.async_operations) == 1
    assert result.async_operations[0].polling_observation == "not_observed_in_capture"
    assert not result.links


def test_tenant_scope_known_values_are_required_by_default():
    tenant = TenantScopeMapping(
        mapping_id="tenant-header",
        source="header",
        direction="request",
        name="X-Tenant-ID",
    )
    profile = header_profile(
        tenant_policy="require_known_match",
        tenant_mappings=(tenant,),
    )
    same_tenant = analyze_workflows(
        load(
            [
                entry(
                    0,
                    request_headers=[
                        header("X-Workflow-ID", "wf-1"),
                        header("X-Tenant-ID", "tenant-a"),
                    ],
                ),
                entry(
                    3,
                    request_headers=[
                        header("X-Workflow-ID", "wf-1"),
                        header("X-Tenant-ID", "tenant-a"),
                    ],
                ),
            ]
        ),
        profile=profile,
    )
    different_tenants = analyze_workflows(
        load(
            [
                entry(
                    0,
                    request_headers=[
                        header("X-Workflow-ID", "wf-1"),
                        header("X-Tenant-ID", "tenant-a"),
                    ],
                ),
                entry(
                    3,
                    request_headers=[
                        header("X-Workflow-ID", "wf-1"),
                        header("X-Tenant-ID", "tenant-b"),
                    ],
                ),
            ]
        ),
        profile=profile,
    )
    unknown_tenant = analyze_workflows(
        load(
            [
                entry(
                    0,
                    request_headers=[
                        header("X-Workflow-ID", "wf-1"),
                        header("X-Tenant-ID", "tenant-a"),
                    ],
                ),
                entry(
                    3,
                    request_headers=[header("X-Workflow-ID", "wf-1")],
                ),
            ]
        ),
        profile=profile,
    )

    assert len(same_tenant.groups) == 1
    assert {event.tenant_scope_basis for event in same_tenant.events} == {"observed"}
    assert not different_tenants.groups
    assert not unknown_tenant.groups
    assert "tenant_scope_unknown" in {item.code for item in unknown_tenant.diagnostics}


def test_unknown_tenant_does_not_merge_without_explicit_single_tenant_policy():
    records = [
        entry(0, request_headers=[header("X-Workflow-ID", "wf-1")]),
        entry(3, request_headers=[header("X-Workflow-ID", "wf-1")]),
    ]
    conservative = analyze_workflows(
        load(records),
        profile=header_profile(tenant_policy="require_known_match"),
    )
    assumed = analyze_workflows(
        load(records),
        profile=header_profile(tenant_policy="single_tenant_capture"),
    )

    assert not conservative.groups
    assert len(assumed.groups) == 1
    assert assumed.groups[0].tenant_basis == "profile_assumption"
    assert {event.tenant_scope_basis for event in assumed.events} == {
        "profile_assumption"
    }
    assert assumed.workflows[0].tenant_scope_status == "assumed_single_tenant"


def test_tenant_path_mapping_is_explicit_and_keeps_string_type():
    profile = WorkflowCorrelationProfile(
        tenant_policy="require_known_match",
        tenant_mappings=(
            TenantScopeMapping(mapping_id="tenant-path", source="tenant_path"),
        ),
        correlation_mappings=(
            CorrelationFieldMapping(
                mapping_id="workflow-header",
                role="workflow_id",
                namespace="checkout",
                source="header",
                direction="request",
                name="X-Workflow-ID",
            ),
        ),
    )
    result = analyze_workflows(
        load(
            [
                entry(
                    0,
                    url="https://api.invalid/tenants/007/orders/1",
                    request_headers=[header("X-Workflow-ID", "wf-1")],
                ),
                entry(
                    3,
                    url="https://api.invalid/tenants/007/orders/2",
                    request_headers=[header("X-Workflow-ID", "wf-1")],
                ),
            ]
        ),
        profile=profile,
    )

    assert len(result.tenant_observations) == 2
    assert {item.value_type for item in result.tenant_observations} == {"string"}
    assert len(result.groups) == 1


def test_sensitive_tenant_path_segment_is_not_used():
    profile = WorkflowCorrelationProfile(
        tenant_policy="require_known_match",
        tenant_mappings=(
            TenantScopeMapping(mapping_id="tenant-path", source="tenant_path"),
        ),
    )
    result = analyze_workflows(
        load([entry(url="https://api.invalid/tenants/person@example.org/orders/1")]),
        profile=profile,
    )

    assert not result.tenant_observations
    assert result.events[0].tenant_scope_status == "unavailable"
    assert result.summary.sensitive_values_excluded == 1


def test_tenant_mapping_conflict_fails_closed():
    profile = WorkflowCorrelationProfile(
        tenant_policy="require_known_match",
        tenant_mappings=(
            TenantScopeMapping(
                mapping_id="tenant-header",
                source="header",
                direction="request",
                name="X-Tenant-ID",
            ),
            TenantScopeMapping(
                mapping_id="tenant-json",
                source="json",
                direction="request",
                name="tenant_id",
            ),
        ),
    )
    result = analyze_workflows(
        load(
            [
                entry(
                    request_headers=[header("X-Tenant-ID", "tenant-a")],
                    request_body='{"tenant_id":"tenant-b"}',
                )
            ]
        ),
        profile=profile,
    )

    assert result.events[0].tenant_scope_status == "conflict"
    assert result.events[0].tenant_scope_id is None
    assert "tenant_scope_conflict" in {item.code for item in result.diagnostics}


def test_async_202_location_creates_poll_candidate_when_strictly_ordered():
    result = analyze_workflows(
        load(
            [
                entry(
                    0,
                    url="https://api.invalid/orders/7",
                    response_status=202,
                    response_headers=[header("Location", "/operations/42")],
                ),
                entry(
                    3,
                    url="https://api.invalid/operations/42",
                    method="GET",
                ),
            ]
        ),
        profile=WorkflowCorrelationProfile(tenant_policy="tenant_not_applicable"),
    )

    assert len(result.async_operations) == 1
    assert result.async_operations[0].polling_observation == "observed"
    assert (
        result.async_operations[0].handoff_occurrence_id
        == result.events[0].occurrence_id
    )
    assert (
        result.async_operations[0].handoff_message_id
        == result.events[0].response_message_id
    )
    assert result.async_operations[0].handoff_selector.endswith("/headers/0")
    assert result.async_operations[0].temporal_basis == (
        "exporter_interval_ordering_candidate"
    )
    assert result.links[0].relation_type == "async_poll_candidate"
    assert result.links[0].temporal_relation == "ordered_by_exporter_intervals"


def test_repeated_ordered_polls_link_all_followup_events():
    result = analyze_workflows(
        load(
            [
                entry(
                    0,
                    url="https://api.invalid/orders/7",
                    response_status=202,
                    response_headers=[header("Location", "/operations/42")],
                ),
                entry(3, url="https://api.invalid/operations/42", method="GET"),
                entry(5, url="https://api.invalid/operations/42", method="GET"),
            ]
        ),
        profile=WorkflowCorrelationProfile(tenant_policy="tenant_not_applicable"),
    )

    assert len(result.links) == 2
    assert all(item.relation_type == "async_poll_candidate" for item in result.links)
    assert len(result.async_operations[0].followup_event_ids) == 2


def test_async_target_match_without_strict_time_is_not_called_a_poll():
    result = analyze_workflows(
        load(
            [
                entry(
                    started="2026-01-02T03:04:00Z",
                    url="https://api.invalid/orders/7",
                    response_status=202,
                    response_headers=[header("Location", "/operations/42")],
                ),
                entry(
                    started="2026-01-02T03:04:03Z",
                    url="https://api.invalid/operations/42",
                    method="GET",
                ),
            ]
        ),
        profile=WorkflowCorrelationProfile(tenant_policy="tenant_not_applicable"),
    )

    assert result.links[0].relation_type == ("async_followup_target_match_candidate")
    assert result.links[0].temporal_relation == "unknown"
    assert result.async_operations[0].polling_observation == "ambiguous"
    assert result.async_operations[0].temporal_basis == "unknown"


def test_cross_origin_location_is_rejected():
    result = analyze_workflows(
        load(
            [
                entry(
                    url="https://api.invalid/orders/7",
                    response_status=202,
                    response_headers=[
                        header("Location", "https://evil.invalid/operations/42")
                    ],
                ),
                entry(3, url="https://evil.invalid/operations/42", method="GET"),
            ]
        ),
        profile=WorkflowCorrelationProfile(tenant_policy="tenant_not_applicable"),
    )

    assert not result.links
    assert not result.async_operations
    assert "location_origin_mismatch" in {item.code for item in result.diagnostics}


def test_duplicate_location_headers_are_ambiguous():
    result = analyze_workflows(
        load(
            [
                entry(
                    response_status=202,
                    response_headers=[
                        header("Location", "/operations/42"),
                        header("Location", "/operations/43"),
                    ],
                )
            ]
        ),
        profile=WorkflowCorrelationProfile(tenant_policy="tenant_not_applicable"),
    )

    assert not result.async_operations
    assert "location_header_ambiguous" in {item.code for item in result.diagnostics}


def test_location_header_limit_is_checked_before_duplicate_matching():
    result = analyze_workflows(
        load(
            [
                entry(
                    response_status=202,
                    response_headers=[
                        header("Location", "/operations/42"),
                        header("Location", "/operations/43"),
                    ],
                )
            ]
        ),
        options=WorkflowCorrelationOptions(max_headers_per_message=1),
        profile=WorkflowCorrelationProfile(tenant_policy="tenant_not_applicable"),
    )

    codes = {item.code for item in result.diagnostics}
    assert not result.async_operations
    assert "header_limit" in codes
    assert "location_header_ambiguous" not in codes


def test_sensitive_query_names_in_location_are_rejected():
    result = analyze_workflows(
        load(
            [
                entry(
                    response_status=202,
                    response_headers=[
                        header("Location", "/operations/42?session_id=synthetic")
                    ],
                ),
                entry(
                    3,
                    url="https://api.invalid/operations/42?session_id=synthetic",
                    method="GET",
                ),
            ]
        ),
        profile=WorkflowCorrelationProfile(tenant_policy="tenant_not_applicable"),
    )

    assert not result.async_operations
    assert "invalid_location_target" in {item.code for item in result.diagnostics}


def test_202_without_location_is_only_a_transport_event():
    result = analyze_workflows(
        load([entry(response_status=202)]),
        profile=WorkflowCorrelationProfile(tenant_policy="tenant_not_applicable"),
    )

    assert not result.async_operations
    assert not result.links


def test_explicit_parent_operation_mapping_creates_directed_link():
    profile = WorkflowCorrelationProfile(
        tenant_policy="tenant_not_applicable",
        correlation_mappings=(
            CorrelationFieldMapping(
                mapping_id="async-id",
                role="async_operation_id",
                namespace="jobs",
                source="json",
                direction="response",
                name="async_operation_id",
            ),
            CorrelationFieldMapping(
                mapping_id="parent-id",
                role="parent_operation_id",
                namespace="jobs",
                source="json",
                direction="request",
                name="parent_operation_id",
            ),
        ),
    )
    result = analyze_workflows(
        load(
            [
                entry(
                    0,
                    response_body='{"async_operation_id":"job-7","state":"queued"}',
                ),
                entry(
                    3,
                    request_body='{"parent_operation_id":"job-7"}',
                ),
            ]
        ),
        profile=profile,
    )

    assert len(result.links) == 1
    assert result.links[0].relation_type == "parent_child_operation"
    assert result.links[0].source_event_id == result.events[0].id
    assert result.links[0].target_event_id == result.events[1].id
    assert len(result.workflows) == 1


def test_parent_operation_cycles_are_preserved_and_reported():
    profile = WorkflowCorrelationProfile(
        tenant_policy="tenant_not_applicable",
        correlation_mappings=(
            CorrelationFieldMapping(
                mapping_id="async-id",
                role="async_operation_id",
                namespace="jobs",
                source="json",
                direction="response",
                name="async_operation_id",
            ),
            CorrelationFieldMapping(
                mapping_id="parent-id",
                role="parent_operation_id",
                namespace="jobs",
                source="json",
                direction="request",
                name="parent_operation_id",
            ),
        ),
    )
    result = analyze_workflows(
        load(
            [
                entry(
                    0,
                    request_body='{"parent_operation_id":"job-b"}',
                    response_body='{"async_operation_id":"job-a"}',
                ),
                entry(
                    3,
                    request_body='{"parent_operation_id":"job-a"}',
                    response_body='{"async_operation_id":"job-b"}',
                ),
            ]
        ),
        profile=profile,
    )

    assert len(result.links) == 2
    assert "workflow_cycle_observed" in {item.code for item in result.diagnostics}


def test_traceparent_groups_are_independent_and_raw_ids_are_not_exposed():
    trace_id = "1" * 32
    span_id = "2" * 16
    value = f"00-{trace_id}-{span_id}-01"
    result = analyze_workflows(
        load(
            [
                entry(
                    0,
                    request_headers=[header("traceparent", value)],
                ),
                entry(
                    3,
                    url="https://other.invalid/tenants/9/orders/8",
                    request_headers=[header("traceparent", value)],
                ),
            ]
        )
    )
    serialized = result.model_dump_json()

    assert len(result.trace_observations) == 2
    assert len(result.trace_groups) == 1
    assert not result.groups
    assert not result.workflows
    assert trace_id not in serialized
    assert span_id not in serialized


@pytest.mark.parametrize(
    "traceparent",
    [
        "00-" + "0" * 32 + "-" + "2" * 16 + "-01",
        "00-" + "1" * 32 + "-" + "0" * 16 + "-01",
        "01-" + "1" * 32 + "-" + "2" * 16 + "-01",
        "malformed",
    ],
)
def test_invalid_traceparent_is_not_grouped(traceparent):
    result = analyze_workflows(
        load([entry(request_headers=[header("traceparent", traceparent)])])
    )

    assert not result.trace_observations
    assert "traceparent_invalid" in {item.code for item in result.diagnostics}


def test_deterministic_source_linked_ids_survive_reimport():
    records = [
        entry(0, request_headers=[header("X-Workflow-ID", "stable-workflow")]),
        entry(3, request_headers=[header("X-Workflow-ID", "stable-workflow")]),
    ]
    profile = header_profile()
    first = analyze_workflows(load(records), profile=profile)
    second = analyze_workflows(load(records), profile=profile)

    assert first.source_receipt_id != second.source_receipt_id
    assert [item.id for item in first.events] == [item.id for item in second.events]
    assert [item.id for item in first.groups] == [item.id for item in second.groups]
    assert [item.id for item in first.workflows] == [
        item.id for item in second.workflows
    ]


def test_raw_values_are_absent_from_serialized_analysis_and_ids():
    secret = "workflow-value-not-for-output"
    result = analyze_workflows(
        load(
            [
                entry(0, request_headers=[header("X-Workflow-ID", secret)]),
                entry(3, request_headers=[header("X-Workflow-ID", secret)]),
            ]
        ),
        profile=header_profile(),
    )
    serialized = result.model_dump_json()
    identifiers = [
        result.profile_id,
        *(item.id for item in result.events),
        *(item.id for item in result.observations),
        *(item.id for item in result.groups),
        *(item.id for item in result.workflows),
    ]

    assert secret not in serialized
    assert all(secret not in value for value in identifiers)
    assert repr(result) == "<WorkflowAnalysis>"


def test_limits_mark_results_partial_and_never_expand_unbounded_groups():
    records = [
        entry(
            second,
            request_headers=[header("X-Workflow-ID", "wf-large")],
        )
        for second in range(3)
    ]
    result = analyze_workflows(
        load(records),
        options=WorkflowCorrelationOptions(max_group_members=2),
        profile=header_profile(),
    )

    assert result.status == "partial"
    assert len(result.groups) == 1
    assert result.groups[0].member_count == 3
    assert result.groups[0].truncated
    assert len(result.groups[0].event_ids) == 2


def test_value_and_observation_limits_are_reported():
    profile = header_profile()
    too_long = analyze_workflows(
        load([entry(request_headers=[header("X-Workflow-ID", "long-value")])]),
        options=WorkflowCorrelationOptions(max_value_bytes=4),
        profile=profile,
    )
    too_many = analyze_workflows(
        load(
            [
                entry(0, request_headers=[header("X-Workflow-ID", "wf-1")]),
                entry(3, request_headers=[header("X-Workflow-ID", "wf-1")]),
            ]
        ),
        options=WorkflowCorrelationOptions(max_observations=1),
        profile=profile,
    )

    assert not too_long.observations
    assert too_long.summary.skipped_observations == 1
    assert "correlation_value_limit" in {item.code for item in too_long.diagnostics}
    assert too_many.status == "partial"
    assert len(too_many.observations) == 1
    assert too_many.summary.skipped_observations == 1
    assert "correlation_observation_limit" in {
        item.code for item in too_many.diagnostics
    }


def test_exchange_limit_is_partial_and_reports_skipped_work():
    result = analyze_workflows(
        load(
            [
                entry(0, request_headers=[header("X-Workflow-ID", "wf-1")]),
                entry(3, request_headers=[header("X-Workflow-ID", "wf-1")]),
            ]
        ),
        options=WorkflowCorrelationOptions(max_exchanges=1),
        profile=header_profile(),
    )

    assert result.status == "partial"
    assert result.summary.emitted_events == 1
    assert result.summary.skipped_exchanges == 1


def test_invalid_receipt_provenance_fails_closed():
    imported = load([entry()])
    invalid = imported.model_copy(update={"receipt": None})
    result = analyze_workflows(invalid)

    assert result.status == "failed"
    assert not result.events
    assert "receipt_provenance_mismatch" in {item.code for item in result.diagnostics}


def test_header_optional_whitespace_is_trimmed_without_case_folding_value():
    records = [
        entry(0, request_headers=[header("X-Workflow-ID", "  wf-17\t")]),
        entry(3, request_headers=[header("x-workflow-id", "wf-17")]),
        entry(6, request_headers=[header("X-Workflow-ID", "WF-17")]),
    ]
    result = analyze_workflows(load(records), profile=header_profile())

    assert len(result.groups) == 1
    assert result.groups[0].member_count == 2


def test_credential_assignment_inside_benign_header_is_excluded():
    value = "token=synthetic-secret-value"
    result = analyze_workflows(
        load([entry(request_headers=[header("X-Workflow-ID", value)])]),
        profile=header_profile(),
    )

    assert not result.observations
    assert result.summary.sensitive_values_excluded == 1
    assert result.summary.skipped_observations == 1
    assert "sensitive_value_excluded" in {item.code for item in result.diagnostics}
    assert value not in result.model_dump_json()


def test_resource_identifiers_are_not_accepted_as_workflow_ids():
    with pytest.raises(ValidationError):
        CorrelationFieldMapping(
            mapping_id="resource-id",
            role="workflow_id",
            namespace="checkout",
            source="header",
            direction="request",
            name="resource_id",
        )


def test_origin_normalization_handles_host_case_and_default_port_only():
    result = analyze_workflows(
        load(
            [
                entry(
                    0,
                    url="https://API.INVALID:443/tenants/1/orders/7",
                    request_headers=[header("X-Workflow-ID", "wf-1")],
                ),
                entry(
                    3,
                    url="https://api.invalid/tenants/1/orders/8",
                    request_headers=[header("X-Workflow-ID", "wf-1")],
                ),
            ]
        ),
        profile=header_profile(),
    )

    assert len(result.groups) == 1


def test_control_characters_in_request_url_do_not_establish_origin_scope():
    result = analyze_workflows(
        load(
            [
                entry(
                    0,
                    url="https://api.inva\nlid/tenants/1/orders/7",
                    request_headers=[header("X-Workflow-ID", "wf-1")],
                ),
                entry(
                    3,
                    url="https://api.invalid/tenants/1/orders/8",
                    request_headers=[header("X-Workflow-ID", "wf-1")],
                ),
            ]
        ),
        profile=header_profile(),
    )

    assert not result.groups
    assert "origin_scope_unknown" in {item.code for item in result.diagnostics}


def test_sensitive_json_value_is_excluded_by_phase13_source_locator():
    value = "person@example.org"
    profile = WorkflowCorrelationProfile(
        tenant_policy="tenant_not_applicable",
        correlation_mappings=(
            CorrelationFieldMapping(
                mapping_id="json-workflow",
                role="workflow_id",
                namespace="checkout",
                source="json",
                direction="response",
                name="workflow_id",
            ),
        ),
    )
    result = analyze_workflows(
        load(
            [entry(response_body=json.dumps({"workflow_id": value, "state": "done"}))]
        ),
        profile=profile,
    )

    assert not result.observations
    assert result.summary.sensitive_values_excluded == 1
    assert value not in result.model_dump_json()


@pytest.mark.parametrize(
    "body",
    [
        '{"workflow_id":true}',
        '{"workflow_id":1.5}',
        '{"workflow_id":null}',
        '{"workflow_id":{}}',
        '{"workflow_id":[]}',
        '{"workflow_id":""}',
    ],
)
def test_non_scalar_or_empty_json_values_never_correlate(body):
    profile = WorkflowCorrelationProfile(
        tenant_policy="tenant_not_applicable",
        correlation_mappings=(
            CorrelationFieldMapping(
                mapping_id="json-workflow",
                role="workflow_id",
                namespace="checkout",
                source="json",
                direction="response",
                name="workflow_id",
            ),
        ),
    )
    result = analyze_workflows(
        load([entry(response_body=body)]),
        profile=profile,
    )

    assert not result.observations
    assert not result.groups


def test_truncated_json_body_is_not_used_for_correlation():
    profile = WorkflowCorrelationProfile(
        tenant_policy="tenant_not_applicable",
        correlation_mappings=(
            CorrelationFieldMapping(
                mapping_id="json-workflow",
                role="workflow_id",
                namespace="checkout",
                source="json",
                direction="response",
                name="workflow_id",
            ),
        ),
    )
    result = analyze_workflows(
        load(
            [entry(response_body='{"workflow_id":"wf-1","state":"completed"}')],
            import_options=ImportOptions(max_body=12, source="truncated body test"),
        ),
        profile=profile,
    )

    assert not result.observations
    assert result.status == "partial"
    assert result.events[0].tenant_scope_status == "not_applicable"
    assert "json_unavailable" in {item.code for item in result.diagnostics}


def test_unsupported_json_charset_is_not_guessed():
    profile = WorkflowCorrelationProfile(
        tenant_policy="tenant_not_applicable",
        correlation_mappings=(
            CorrelationFieldMapping(
                mapping_id="json-workflow",
                role="workflow_id",
                namespace="checkout",
                source="json",
                direction="response",
                name="workflow_id",
            ),
        ),
    )
    result = analyze_workflows(
        load(
            [
                entry(
                    response_body='{"workflow_id":"wf-1","state":"done"}',
                    response_mime="application/json; charset=windows-1251",
                )
            ]
        ),
        profile=profile,
    )

    assert not result.observations
    assert "json_unsupported_charset" in {item.code for item in result.diagnostics}


def test_too_many_location_matches_are_reported_as_ambiguous():
    records = [
        entry(
            0,
            url="https://api.invalid/orders/7",
            response_status=202,
            response_headers=[header("Location", "/operations/42")],
        ),
        *[
            entry(
                second,
                url="https://api.invalid/operations/42",
                method="GET",
            )
            for second in range(3, 10)
        ],
    ]
    result = analyze_workflows(
        load(records),
        options=WorkflowCorrelationOptions(max_group_members=2),
        profile=WorkflowCorrelationProfile(tenant_policy="tenant_not_applicable"),
    )

    assert len(result.async_operations) == 1
    assert result.async_operations[0].polling_observation == "ambiguous"
    assert not result.async_operations[0].followup_event_ids
    assert "async_followup_ambiguous" in {item.code for item in result.diagnostics}


def test_profile_identity_changes_when_lifecycle_mapping_changes():
    base = WorkflowCorrelationProfile(tenant_policy="tenant_not_applicable")
    changed = WorkflowCorrelationProfile(
        tenant_policy="tenant_not_applicable",
        lifecycle_profile=base.lifecycle_profile.model_copy(update={"version": "2"}),
    )
    records = [entry()]
    first = analyze_workflows(load(records), profile=base)
    second = analyze_workflows(load(records), profile=changed)

    assert first.profile_id != second.profile_id
    assert first.lifecycle_profile_id != second.lifecycle_profile_id


def test_role_is_part_of_correlation_identity():
    profile = WorkflowCorrelationProfile(
        tenant_policy="tenant_not_applicable",
        correlation_mappings=(
            CorrelationFieldMapping(
                mapping_id="workflow-id",
                role="workflow_id",
                namespace="shared",
                source="header",
                direction="request",
                name="X-Workflow-ID",
            ),
            CorrelationFieldMapping(
                mapping_id="async-id",
                role="async_operation_id",
                namespace="shared",
                source="json",
                direction="response",
                name="async_operation_id",
            ),
        ),
    )
    result = analyze_workflows(
        load(
            [
                entry(
                    0,
                    request_headers=[header("X-Workflow-ID", "same-value")],
                ),
                entry(
                    3,
                    response_body='{"async_operation_id":"same-value","state":"done"}',
                ),
            ]
        ),
        profile=profile,
    )

    assert not result.groups


def test_tenant_path_values_from_different_tenants_do_not_merge():
    profile = WorkflowCorrelationProfile(
        tenant_policy="require_known_match",
        tenant_mappings=(
            TenantScopeMapping(mapping_id="tenant-path", source="tenant_path"),
        ),
        correlation_mappings=(
            CorrelationFieldMapping(
                mapping_id="workflow-id",
                role="workflow_id",
                namespace="checkout",
                source="header",
                direction="request",
                name="X-Workflow-ID",
            ),
        ),
    )
    result = analyze_workflows(
        load(
            [
                entry(
                    0,
                    url="https://api.invalid/tenants/tenant-a/orders/1",
                    request_headers=[header("X-Workflow-ID", "wf-1")],
                ),
                entry(
                    3,
                    url="https://api.invalid/tenants/tenant-b/orders/2",
                    request_headers=[header("X-Workflow-ID", "wf-1")],
                ),
            ]
        ),
        profile=profile,
    )

    assert not result.groups
    assert {item.tenant_scope_status for item in result.events} == {"known"}


def test_sensitive_query_and_form_values_are_excluded():
    query_profile = WorkflowCorrelationProfile(
        tenant_policy="tenant_not_applicable",
        correlation_mappings=(
            CorrelationFieldMapping(
                mapping_id="query-id",
                role="workflow_id",
                namespace="checkout",
                source="query",
                direction="request",
                name="workflow_id",
            ),
        ),
    )
    query_result = analyze_workflows(
        load(
            [entry(url="https://api.invalid/orders/7?workflow_id=person%40example.org")]
        ),
        profile=query_profile,
    )
    form_profile = WorkflowCorrelationProfile(
        tenant_policy="tenant_not_applicable",
        correlation_mappings=(
            CorrelationFieldMapping(
                mapping_id="form-id",
                role="workflow_id",
                namespace="checkout",
                source="form",
                direction="request",
                name="workflow_id",
            ),
        ),
    )
    form_result = analyze_workflows(
        load(
            [
                entry(
                    request_body="workflow_id=person%40example.org",
                    request_mime="application/x-www-form-urlencoded",
                    request_params=[
                        {
                            "name": "workflow_id",
                            "value": "person@example.org",
                        }
                    ],
                )
            ]
        ),
        profile=form_profile,
    )

    assert not query_result.observations
    assert not form_result.observations
    assert query_result.summary.sensitive_values_excluded == 1
    assert form_result.summary.sensitive_values_excluded == 1


def test_sensitive_location_header_value_is_not_used():
    result = analyze_workflows(
        load(
            [
                entry(
                    response_status=202,
                    response_headers=[
                        header("Location", "/operations/person@example.org")
                    ],
                )
            ]
        ),
        profile=WorkflowCorrelationProfile(tenant_policy="tenant_not_applicable"),
    )

    assert not result.async_operations
    assert result.summary.sensitive_values_excluded == 1


def test_parent_operation_link_respects_tenant_scope():
    profile = WorkflowCorrelationProfile(
        tenant_policy="require_known_match",
        tenant_mappings=(
            TenantScopeMapping(
                mapping_id="tenant-header",
                source="header",
                name="X-Tenant-ID",
            ),
        ),
        correlation_mappings=(
            CorrelationFieldMapping(
                mapping_id="async-id",
                role="async_operation_id",
                namespace="jobs",
                source="json",
                direction="response",
                name="async_operation_id",
            ),
            CorrelationFieldMapping(
                mapping_id="parent-id",
                role="parent_operation_id",
                namespace="jobs",
                source="json",
                direction="request",
                name="parent_operation_id",
            ),
        ),
    )
    result = analyze_workflows(
        load(
            [
                entry(
                    0,
                    request_headers=[header("X-Tenant-ID", "tenant-a")],
                    response_body='{"async_operation_id":"job-7","state":"queued"}',
                ),
                entry(
                    3,
                    request_headers=[header("X-Tenant-ID", "tenant-b")],
                    request_body='{"parent_operation_id":"job-7"}',
                ),
            ]
        ),
        profile=profile,
    )

    assert not result.links
    assert not result.workflows


def test_location_followup_matching_respects_tenant_scope():
    profile = WorkflowCorrelationProfile(
        tenant_policy="require_known_match",
        tenant_mappings=(
            TenantScopeMapping(
                mapping_id="tenant-header",
                source="header",
                name="X-Tenant-ID",
            ),
        ),
    )
    result = analyze_workflows(
        load(
            [
                entry(
                    0,
                    url="https://api.invalid/orders/7",
                    request_headers=[header("X-Tenant-ID", "tenant-a")],
                    response_status=202,
                    response_headers=[header("Location", "/operations/42")],
                ),
                entry(
                    3,
                    url="https://api.invalid/operations/42",
                    method="GET",
                    request_headers=[header("X-Tenant-ID", "tenant-b")],
                ),
            ]
        ),
        profile=profile,
    )

    assert not result.links
    assert result.async_operations[0].polling_observation == "ambiguous"


def test_overlapping_async_intervals_are_not_classified_as_polling():
    result = analyze_workflows(
        load(
            [
                entry(
                    0,
                    duration=5000,
                    url="https://api.invalid/orders/7",
                    response_status=202,
                    response_headers=[header("Location", "/operations/42")],
                ),
                entry(
                    3,
                    url="https://api.invalid/operations/42",
                    method="GET",
                ),
            ]
        ),
        profile=WorkflowCorrelationProfile(tenant_policy="tenant_not_applicable"),
    )

    assert result.links[0].relation_type == ("async_followup_target_match_candidate")
    assert result.links[0].temporal_relation == "overlapping_intervals"
    assert result.async_operations[0].operation_outcome == "unknown"


def test_mapping_count_limits_disable_truncated_profiles():
    profile = WorkflowCorrelationProfile(
        tenant_policy="tenant_not_applicable",
        correlation_mappings=(
            CorrelationFieldMapping(
                mapping_id="workflow-header",
                role="workflow_id",
                namespace="checkout",
                source="header",
                direction="request",
                name="X-Workflow-ID",
            ),
            CorrelationFieldMapping(
                mapping_id="workflow-query",
                role="workflow_id",
                namespace="checkout",
                source="query",
                direction="request",
                name="workflow_id",
            ),
        ),
    )
    result = analyze_workflows(
        load(
            [
                entry(
                    request_headers=[header("X-Workflow-ID", "wf-1")],
                )
            ]
        ),
        options=WorkflowCorrelationOptions(max_correlation_mappings=1),
        profile=profile,
    )

    assert result.status == "partial"
    assert not result.observations
    assert result.summary.skipped_mappings == 1
    assert "correlation_mapping_limit" in {item.code for item in result.diagnostics}


def test_tenant_mapping_count_limit_fails_closed():
    profile = WorkflowCorrelationProfile(
        tenant_policy="require_known_match",
        tenant_mappings=(
            TenantScopeMapping(
                mapping_id="tenant-a",
                source="header",
                name="X-Tenant-A",
            ),
            TenantScopeMapping(
                mapping_id="tenant-b",
                source="header",
                name="X-Tenant-B",
            ),
        ),
    )
    result = analyze_workflows(
        load(
            [
                entry(
                    request_headers=[
                        header("X-Tenant-A", "a"),
                        header("X-Tenant-B", "b"),
                    ]
                )
            ]
        ),
        options=WorkflowCorrelationOptions(max_tenant_mappings=1),
        profile=profile,
    )

    assert result.events[0].tenant_scope_status == "unavailable"
    assert result.events[0].tenant_scope_id is None
    assert result.summary.skipped_mappings == 1
    assert "tenant_mapping_limit" in {item.code for item in result.diagnostics}


def test_max_header_query_and_form_limits_are_enforced():
    header_result = analyze_workflows(
        load(
            [
                entry(
                    request_headers=[
                        header("X-Workflow-ID", "wf-1"),
                        header("X-Other", "value"),
                    ]
                )
            ]
        ),
        options=WorkflowCorrelationOptions(max_headers_per_message=1),
        profile=header_profile(),
    )
    query_profile = WorkflowCorrelationProfile(
        tenant_policy="tenant_not_applicable",
        correlation_mappings=(
            CorrelationFieldMapping(
                mapping_id="query-id",
                role="workflow_id",
                namespace="checkout",
                source="query",
                direction="request",
                name="workflow_id",
            ),
        ),
    )
    query_result = analyze_workflows(
        load([entry(url="https://api.invalid/orders/7?workflow_id=wf-1&other=1")]),
        options=WorkflowCorrelationOptions(max_parameters_per_message=1),
        profile=query_profile,
    )
    form_profile = WorkflowCorrelationProfile(
        tenant_policy="tenant_not_applicable",
        correlation_mappings=(
            CorrelationFieldMapping(
                mapping_id="form-id",
                role="workflow_id",
                namespace="checkout",
                source="form",
                direction="request",
                name="workflow_id",
            ),
        ),
    )
    form_result = analyze_workflows(
        load(
            [
                entry(
                    request_body="workflow_id=wf-1&other=1",
                    request_mime="application/x-www-form-urlencoded",
                    request_params=[
                        {"name": "workflow_id", "value": "wf-1"},
                        {"name": "other", "value": "1"},
                    ],
                )
            ]
        ),
        options=WorkflowCorrelationOptions(max_parameters_per_message=1),
        profile=form_profile,
    )

    assert not header_result.observations
    assert not query_result.observations
    assert not form_result.observations
    assert header_result.status == "partial"
    assert query_result.status == "partial"
    assert form_result.status == "partial"


def test_json_byte_depth_and_node_limits_are_enforced():
    profile = WorkflowCorrelationProfile(
        tenant_policy="tenant_not_applicable",
        correlation_mappings=(
            CorrelationFieldMapping(
                mapping_id="json-id",
                role="workflow_id",
                namespace="checkout",
                source="json",
                direction="response",
                name="workflow_id",
            ),
        ),
    )
    too_large = analyze_workflows(
        load(
            [
                entry(
                    response_body='{"workflow_id":"a-very-long-workflow-identifier","state":"done"}'
                )
            ]
        ),
        options=WorkflowCorrelationOptions(max_json_bytes=20),
        profile=profile,
    )
    too_deep = analyze_workflows(
        load([entry(response_body='{"workflow_id":{"a":{"b":"c"}},"state":"done"}')]),
        options=WorkflowCorrelationOptions(max_json_depth=2),
        profile=profile,
    )
    too_many_nodes = analyze_workflows(
        load([entry(response_body='{"workflow_id":"wf-1","state":"done"}')]),
        options=WorkflowCorrelationOptions(max_json_nodes=2),
        profile=profile,
    )

    assert not too_large.observations
    assert not too_deep.observations
    assert not too_many_nodes.observations
    assert too_large.status == "partial"
    assert too_deep.status == "partial"
    assert too_many_nodes.status == "partial"


def test_total_json_and_comparison_byte_budgets_are_enforced():
    profile = WorkflowCorrelationProfile(
        tenant_policy="tenant_not_applicable",
        correlation_mappings=(
            CorrelationFieldMapping(
                mapping_id="json-id",
                role="workflow_id",
                namespace="checkout",
                source="json",
                direction="response",
                name="workflow_id",
            ),
        ),
    )
    json_result = analyze_workflows(
        load(
            [
                entry(response_body='{"workflow_id":"wf-1","state":"completed"}'),
                entry(3, response_body='{"workflow_id":"wf-1","state":"completed"}'),
            ]
        ),
        options=WorkflowCorrelationOptions(max_total_json_bytes=20),
        profile=profile,
    )
    value_result = analyze_workflows(
        load(
            [
                entry(0, request_headers=[header("X-Workflow-ID", "ab")]),
                entry(3, request_headers=[header("X-Workflow-ID", "ab")]),
            ]
        ),
        options=WorkflowCorrelationOptions(max_total_value_bytes=3),
        profile=header_profile(),
    )

    assert not json_result.observations
    assert json_result.status == "partial"
    assert len(value_result.observations) == 1
    assert not value_result.groups
    assert "comparison_byte_limit" in {item.code for item in value_result.diagnostics}


def test_group_link_workflow_and_diagnostic_limits_are_enforced():
    group_limited = analyze_workflows(
        load(
            [
                entry(0, request_headers=[header("X-Workflow-ID", "a")]),
                entry(3, request_headers=[header("X-Workflow-ID", "a")]),
                entry(6, request_headers=[header("X-Workflow-ID", "b")]),
                entry(9, request_headers=[header("X-Workflow-ID", "b")]),
            ]
        ),
        options=WorkflowCorrelationOptions(max_groups=1),
        profile=header_profile(),
    )
    workflow_limited = analyze_workflows(
        load(
            [
                entry(0, request_headers=[header("X-Workflow-ID", "a")]),
                entry(3, request_headers=[header("X-Workflow-ID", "a")]),
                entry(6, request_headers=[header("X-Workflow-ID", "b")]),
                entry(9, request_headers=[header("X-Workflow-ID", "b")]),
            ]
        ),
        options=WorkflowCorrelationOptions(max_workflows=1),
        profile=header_profile(),
    )
    diagnostics_limited = analyze_workflows(
        load(
            [
                entry(
                    0,
                    request_headers=[
                        header("X-Workflow-ID", "a"),
                        header("X-Workflow-ID", "b"),
                    ],
                ),
                entry(
                    3,
                    request_headers=[
                        header("X-Workflow-ID", "a"),
                        header("X-Workflow-ID", "b"),
                    ],
                ),
            ]
        ),
        options=WorkflowCorrelationOptions(max_diagnostics=1),
        profile=header_profile(),
    )

    assert len(group_limited.groups) == 1
    assert group_limited.summary.skipped_groups == 1
    assert len(workflow_limited.workflows) == 1
    assert workflow_limited.summary.skipped_workflows == 1
    assert len(diagnostics_limited.diagnostics) == 1
    assert diagnostics_limited.diagnostics[0].code == "diagnostic_limit"
    assert diagnostics_limited.summary.diagnostic_count > 1


def test_link_workflow_event_and_location_limits_are_enforced():
    records = [
        entry(
            0,
            url="https://api.invalid/orders/7",
            response_status=202,
            response_headers=[header("Location", "/operations/42")],
        ),
        entry(3, url="https://api.invalid/operations/42", method="GET"),
        entry(5, url="https://api.invalid/operations/42", method="GET"),
    ]
    link_limited = analyze_workflows(
        load(records),
        options=WorkflowCorrelationOptions(max_links=1),
        profile=WorkflowCorrelationProfile(tenant_policy="tenant_not_applicable"),
    )
    event_limited = analyze_workflows(
        load(
            [
                entry(second, request_headers=[header("X-Workflow-ID", "wf-1")])
                for second in range(3)
            ]
        ),
        options=WorkflowCorrelationOptions(max_workflow_events=2),
        profile=header_profile(),
    )
    location_limited = analyze_workflows(
        load(
            [
                entry(
                    response_status=202,
                    response_headers=[header("Location", "/operations/42")],
                )
            ]
        ),
        options=WorkflowCorrelationOptions(max_location_bytes=8),
        profile=WorkflowCorrelationProfile(tenant_policy="tenant_not_applicable"),
    )

    assert len(link_limited.links) == 1
    assert link_limited.summary.skipped_links == 1
    assert link_limited.async_operations[0].polling_observation == "ambiguous"
    assert event_limited.workflows[0].member_count == 3
    assert event_limited.workflows[0].truncated
    assert len(event_limited.workflows[0].event_ids) == 2
    assert not location_limited.async_operations
    assert "invalid_location_target" in {
        item.code for item in location_limited.diagnostics
    }


def test_partial_import_status_is_preserved():
    result = analyze_workflows(
        load(
            [
                entry(0, request_headers=[header("X-Workflow-ID", "wf-1")]),
                entry(3, request_headers=[header("X-Workflow-ID", "wf-1")]),
            ],
            import_options=ImportOptions(max_entries=1, source="partial import test"),
        ),
        profile=header_profile(),
    )

    assert result.import_status == "partial"
    assert result.status == "partial"
    assert result.summary.emitted_events == 1


def test_same_import_and_profile_produce_byte_identical_analysis():
    imported = load(
        [
            entry(0, request_headers=[header("X-Workflow-ID", "wf-1")]),
            entry(3, request_headers=[header("X-Workflow-ID", "wf-1")]),
        ]
    )
    profile = header_profile()

    first = analyze_workflows(imported, profile=profile)
    second = analyze_workflows(imported, profile=profile)

    assert first.model_dump_json() == second.model_dump_json()


def test_default_profile_never_infers_workflow_keys_from_traffic():
    result = analyze_workflows(
        load(
            [
                entry(0, request_headers=[header("X-Workflow-ID", "wf-1")]),
                entry(3, request_headers=[header("X-Workflow-ID", "wf-1")]),
            ]
        )
    )

    assert not result.observations
    assert not result.groups
    assert not result.workflows


def test_analysis_performs_no_network_or_dns_operations(monkeypatch):
    import socket

    def blocked(*_args, **_kwargs):
        raise AssertionError("workflow analysis must remain offline")

    monkeypatch.setattr(socket, "socket", blocked)
    monkeypatch.setattr(socket, "create_connection", blocked)
    monkeypatch.setattr(socket, "getaddrinfo", blocked)
    result = analyze_workflows(
        load([entry()]),
        profile=WorkflowCorrelationProfile(tenant_policy="tenant_not_applicable"),
    )

    assert result.status == "complete"


def test_json_top_level_malformed_body_is_not_correlated():
    profile = WorkflowCorrelationProfile(
        tenant_policy="tenant_not_applicable",
        correlation_mappings=(
            CorrelationFieldMapping(
                mapping_id="json-id",
                role="workflow_id",
                namespace="checkout",
                source="json",
                direction="response",
                name="workflow_id",
            ),
        ),
    )
    result = analyze_workflows(
        load([entry(response_body='{"workflow_id":')]),
        profile=profile,
    )

    assert not result.observations
    assert "json_parse_error" in {item.code for item in result.diagnostics}


def test_json_total_budget_and_value_budget_report_partial_coverage():
    profile = WorkflowCorrelationProfile(
        tenant_policy="tenant_not_applicable",
        correlation_mappings=(
            CorrelationFieldMapping(
                mapping_id="json-id",
                role="workflow_id",
                namespace="checkout",
                source="json",
                direction="response",
                name="workflow_id",
            ),
        ),
    )
    total_json = analyze_workflows(
        load(
            [
                entry(response_body='{"workflow_id":"first","state":"done"}'),
                entry(3, response_body='{"workflow_id":"second","state":"done"}'),
            ]
        ),
        options=WorkflowCorrelationOptions(max_total_json_bytes=40),
        profile=profile,
    )
    total_value = analyze_workflows(
        load(
            [
                entry(0, request_headers=[header("X-Workflow-ID", "abc")]),
                entry(3, request_headers=[header("X-Workflow-ID", "abc")]),
            ]
        ),
        options=WorkflowCorrelationOptions(max_total_value_bytes=5),
        profile=header_profile(),
    )

    assert total_json.status == "partial"
    assert len(total_json.observations) < 2
    assert total_value.status == "partial"
    assert len(total_value.observations) == 1
    assert "comparison_byte_limit" in {item.code for item in total_value.diagnostics}


def test_url_length_limit_prevents_query_extraction():
    profile = WorkflowCorrelationProfile(
        tenant_policy="tenant_not_applicable",
        correlation_mappings=(
            CorrelationFieldMapping(
                mapping_id="query-id",
                role="workflow_id",
                namespace="checkout",
                source="query",
                direction="request",
                name="workflow_id",
            ),
        ),
    )
    result = analyze_workflows(
        load([entry(url="https://api.invalid/a/very/long/path?workflow_id=wf-1")]),
        options=WorkflowCorrelationOptions(max_url_bytes=24),
        profile=profile,
    )

    assert not result.observations
    assert result.status == "partial"


def test_max_links_does_not_claim_all_repeated_polls_were_observed():
    result = analyze_workflows(
        load(
            [
                entry(
                    0,
                    url="https://api.invalid/orders/7",
                    response_status=202,
                    response_headers=[header("Location", "/operations/42")],
                ),
                entry(3, url="https://api.invalid/operations/42", method="GET"),
                entry(5, url="https://api.invalid/operations/42", method="GET"),
            ]
        ),
        options=WorkflowCorrelationOptions(max_links=1),
        profile=WorkflowCorrelationProfile(tenant_policy="tenant_not_applicable"),
    )

    assert len(result.links) == 1
    assert result.async_operations[0].polling_observation == "ambiguous"
    assert result.summary.skipped_links == 1


def test_workflow_component_uses_full_group_membership_when_group_output_is_truncated():
    result = analyze_workflows(
        load(
            [
                entry(
                    second,
                    request_headers=[header("X-Workflow-ID", "wf-1")],
                )
                for second in range(3)
            ]
        ),
        options=WorkflowCorrelationOptions(max_group_members=2),
        profile=header_profile(),
    )

    assert result.groups[0].member_count == 3
    assert len(result.groups[0].event_ids) == 2
    assert result.workflows[0].member_count == 3
    assert len(result.workflows[0].event_ids) == 3


def test_profile_mapping_order_does_not_change_fingerprint():
    first_mapping = CorrelationFieldMapping(
        mapping_id="workflow-header",
        role="workflow_id",
        namespace="checkout",
        source="header",
        direction="request",
        name="X-Workflow-ID",
    )
    second_mapping = CorrelationFieldMapping(
        mapping_id="workflow-query",
        role="workflow_id",
        namespace="checkout",
        source="query",
        direction="request",
        name="workflow_id",
    )
    first = WorkflowCorrelationProfile(
        tenant_policy="tenant_not_applicable",
        correlation_mappings=(first_mapping, second_mapping),
    )
    second = WorkflowCorrelationProfile(
        tenant_policy="tenant_not_applicable",
        correlation_mappings=(second_mapping, first_mapping),
    )
    records = [entry()]

    assert analyze_workflows(load(records), profile=first).profile_id == (
        analyze_workflows(load(records), profile=second).profile_id
    )


@pytest.mark.parametrize(
    "name",
    [
        "tenant_id",
        "organization_id",
        "workspace_id",
        "traceparent",
        "tracestate",
        "resource_id",
        "X-Tenant-ID",
        "X-Org-ID",
        "X-Workspace-ID",
        "X-Trace-ID",
        "X-Span-ID",
        "X-Traceparent",
        "X-Tracestate",
        "X-Resource-ID",
        "X-Object-ID",
        "X-Entity-ID",
        "X-UUID",
        "X-ID",
        "X-User-ID",
        "X-Customer-ID",
        "X-Account-ID",
        "X-Access-Key",
        "X-Private-Key",
        "X-Signature",
        "X-API-Key",
        "X-Auth",
        "X-Nonce",
        "X-OAuth-State",
        "X-OAuth-Code",
        "X-CSRF",
        "X-XSRF",
    ],
)
def test_reserved_tenant_trace_and_generic_resource_names_are_rejected(name):
    with pytest.raises(ValidationError):
        CorrelationFieldMapping(
            mapping_id="reserved",
            role="workflow_id",
            namespace="checkout",
            source="header",
            direction="request",
            name=name,
        )


def test_sensitive_mapping_metadata_is_not_echoed():
    with pytest.raises(ValidationError):
        CorrelationFieldMapping(
            mapping_id="api-key",
            role="workflow_id",
            namespace="checkout",
            source="header",
            direction="request",
            name="X-Workflow-ID",
        )
    with pytest.raises(ValidationError):
        CorrelationFieldMapping(
            mapping_id="workflow-header",
            role="workflow_id",
            namespace="secret",
            source="header",
            direction="request",
            name="X-Workflow-ID",
        )
    with pytest.raises(ValidationError):
        TenantScopeMapping(mapping_id="session-token", source="tenant_path")


def test_shared_canonical_protocol_message_keeps_occurrence_specific_selectors():
    imported = load(
        [
            entry(0, request_headers=[header("X-Workflow-ID", "wf-shared")]),
            entry(3, request_headers=[header("X-Workflow-ID", "wf-shared")]),
        ]
    )
    first, second = imported.exchanges
    first_request, second_request = first.messages[0], second.messages[0]
    shared_core = first_request.core.model_copy(
        update={
            "occurrence_ids": tuple(
                sorted(
                    set(
                        first_request.core.occurrence_ids
                        + second_request.core.occurrence_ids
                    )
                )
            )
        }
    )
    shared_first = first_request.model_copy(update={"core": shared_core})
    shared_second = second_request.model_copy(update={"core": shared_core})
    first_exchange = first.model_copy(
        update={"messages": (shared_first, first.messages[1])}
    )
    second_exchange = second.model_copy(
        update={"messages": (shared_second, second.messages[1])}
    )
    case_messages = tuple(
        shared_core
        if message.id in {first_request.core.id, second_request.core.id}
        else message
        for message in imported.case.messages
    )
    case = imported.case.model_copy(update={"messages": case_messages})
    shared_import = imported.model_copy(
        update={"case": case, "exchanges": (first_exchange, second_exchange)}
    )

    result = analyze_workflows(shared_import, profile=header_profile())

    assert result.status == "complete"
    assert len(result.events) == 2
    assert len(result.groups) == 1
    assert result.events[0].request_message_id == result.events[1].request_message_id


def test_shared_canonical_message_with_conflicting_normalized_content_fails_closed():
    imported = load(
        [
            entry(0, request_headers=[header("X-Workflow-ID", "wf-shared")]),
            entry(3, request_headers=[header("X-Workflow-ID", "wf-shared")]),
        ]
    )
    first, second = imported.exchanges
    first_request, second_request = first.messages[0], second.messages[0]
    shared_core = first_request.core.model_copy(
        update={
            "occurrence_ids": tuple(
                sorted(
                    set(
                        first_request.core.occurrence_ids
                        + second_request.core.occurrence_ids
                    )
                )
            )
        }
    )
    shared_first = first_request.model_copy(update={"core": shared_core})
    changed_header = second_request.headers[0].model_copy(
        update={"value": "different-normalized-value"}
    )
    shared_second = second_request.model_copy(
        update={"core": shared_core, "headers": (changed_header,)}
    )
    first_exchange = first.model_copy(
        update={"messages": (shared_first, first.messages[1])}
    )
    second_exchange = second.model_copy(
        update={"messages": (shared_second, second.messages[1])}
    )
    case_messages = tuple(
        shared_core
        if message.id in {first_request.core.id, second_request.core.id}
        else message
        for message in imported.case.messages
    )
    case = imported.case.model_copy(update={"messages": case_messages})
    shared_import = imported.model_copy(
        update={"case": case, "exchanges": (first_exchange, second_exchange)}
    )

    result = analyze_workflows(shared_import, profile=header_profile())

    assert result.status == "partial"
    assert not result.events
    assert not result.groups
    assert "message_provenance_mismatch" in {item.code for item in result.diagnostics}


def test_shared_canonical_json_message_with_conflicting_bodies_fails_closed():
    imported = load(
        [
            entry(0, response_body='{"workflow_id":"wf-a"}'),
            entry(3, response_body='{"workflow_id":"wf-a"}'),
        ]
    )
    first, second = imported.exchanges
    first_response, second_response = first.messages[1], second.messages[1]
    shared_core = first_response.core.model_copy(
        update={
            "occurrence_ids": tuple(
                sorted(
                    set(
                        first_response.core.occurrence_ids
                        + second_response.core.occurrence_ids
                    )
                )
            )
        }
    )
    shared_first = first_response.model_copy(update={"core": shared_core})
    changed_body = second_response.body.model_copy(
        update={"text": '{"workflow_id":"wf-b"}'}
    )
    shared_second = second_response.model_copy(
        update={"core": shared_core, "body": changed_body}
    )
    first_exchange = first.model_copy(
        update={"messages": (first.messages[0], shared_first)}
    )
    second_exchange = second.model_copy(
        update={"messages": (second.messages[0], shared_second)}
    )
    case_messages = tuple(
        shared_core
        if message.id in {first_response.core.id, second_response.core.id}
        else message
        for message in imported.case.messages
    )
    case = imported.case.model_copy(update={"messages": case_messages})
    shared_import = imported.model_copy(
        update={"case": case, "exchanges": (first_exchange, second_exchange)}
    )
    profile = WorkflowCorrelationProfile(
        tenant_policy="tenant_not_applicable",
        correlation_mappings=(
            CorrelationFieldMapping(
                mapping_id="workflow-json",
                role="workflow_id",
                namespace="checkout",
                source="json",
                direction="response",
                name="workflow_id",
            ),
        ),
    )

    result = analyze_workflows(shared_import, profile=profile)

    assert result.status == "partial"
    assert not result.events
    assert not result.observations
    assert not result.groups
    assert "message_provenance_mismatch" in {item.code for item in result.diagnostics}


@pytest.mark.parametrize("tamper", ["selector", "canonical_message", "receipt_link"])
def test_invalid_occurrence_provenance_fails_closed(tamper):
    imported = load([entry()])
    exchange = imported.exchanges[0]
    request = exchange.messages[0]
    if tamper == "selector":
        changed_request = request.model_copy(update={"selector": "/invalid/selector"})
        changed_case = imported.case
    elif tamper == "canonical_message":
        changed_core = request.core.model_copy(update={"exchange": "tampered"})
        changed_request = request.model_copy(update={"core": changed_core})
        changed_case = imported.case
    else:
        changed_request = request
        changed_case = imported.case.model_copy(update={"receipt_occurrence_links": ()})
    changed_exchange = exchange.model_copy(
        update={"messages": (changed_request, exchange.messages[1])}
    )
    changed_import = imported.model_copy(
        update={"case": changed_case, "exchanges": (changed_exchange,)}
    )

    result = analyze_workflows(changed_import, profile=header_profile())

    assert result.status in {"partial", "failed"}
    assert not result.events
    assert result.stateful_analysis_status in {"partial", "failed"}


def test_malformed_url_diagnostics_never_echo_userinfo_values():
    secret = "synthetic-url-secret"
    result = analyze_workflows(
        load(
            [
                entry(
                    url=f"https://researcher:{secret}@api.invalid/orders/7",
                    request_headers=[header("X-Workflow-ID", "wf-1")],
                )
            ]
        ),
        profile=header_profile(),
    )

    assert result.status == "partial"
    assert "origin_scope_unknown" in {item.code for item in result.diagnostics}
    assert secret not in result.model_dump_json()


def test_tenant_mapping_from_truncated_json_is_unavailable_not_assumed():
    profile = WorkflowCorrelationProfile(
        tenant_policy="single_tenant_capture",
        tenant_mappings=(
            TenantScopeMapping(
                mapping_id="tenant-json",
                source="json",
                direction="response",
                name="tenant_id",
            ),
        ),
    )
    result = analyze_workflows(
        load(
            [entry(response_body='{"tenant_id":"tenant-a","state":"done"}')],
            import_options=ImportOptions(max_body=8, source="tenant json truncation"),
        ),
        profile=profile,
    )

    assert result.events[0].tenant_scope_status == "unavailable"
    assert result.events[0].tenant_scope_id is None
    assert result.events[0].tenant_scope_basis is None


def test_whitespace_only_correlation_values_are_ignored():
    query_profile = WorkflowCorrelationProfile(
        tenant_policy="tenant_not_applicable",
        correlation_mappings=(
            CorrelationFieldMapping(
                mapping_id="query-id",
                role="workflow_id",
                namespace="checkout",
                source="query",
                direction="request",
                name="workflow_id",
            ),
        ),
    )
    json_profile = WorkflowCorrelationProfile(
        tenant_policy="tenant_not_applicable",
        correlation_mappings=(
            CorrelationFieldMapping(
                mapping_id="json-id",
                role="workflow_id",
                namespace="checkout",
                source="json",
                direction="response",
                name="workflow_id",
            ),
        ),
    )
    query_result = analyze_workflows(
        load([entry(url="https://api.invalid/orders/7?workflow_id=+++")]),
        profile=query_profile,
    )
    json_result = analyze_workflows(
        load([entry(response_body='{"workflow_id":"   "} ')]),
        profile=json_profile,
    )

    assert not query_result.observations
    assert not json_result.observations


def test_form_parent_and_query_mappings_are_request_only():
    with pytest.raises(ValidationError):
        CorrelationFieldMapping(
            mapping_id="response-form",
            role="workflow_id",
            namespace="checkout",
            source="form",
            direction="response",
            name="workflow_id",
        )
    with pytest.raises(ValidationError):
        CorrelationFieldMapping(
            mapping_id="response-parent",
            role="parent_operation_id",
            namespace="jobs",
            source="json",
            direction="response",
            name="parent_operation_id",
        )
    with pytest.raises(ValidationError):
        TenantScopeMapping(
            mapping_id="response-tenant-form",
            source="form",
            direction="response",
            name="tenant_id",
        )
    with pytest.raises(ValidationError):
        CorrelationFieldMapping(
            mapping_id="response-query",
            role="workflow_id",
            namespace="checkout",
            source="query",
            direction="response",
            name="workflow_id",
        )
    with pytest.raises(ValidationError):
        TenantScopeMapping(
            mapping_id="response-tenant-query",
            source="query",
            direction="response",
            name="tenant_id",
        )


def test_sensitive_value_counter_deduplicates_one_source_across_mappings():
    profile = WorkflowCorrelationProfile(
        tenant_policy="tenant_not_applicable",
        correlation_mappings=(
            CorrelationFieldMapping(
                mapping_id="workflow-header",
                role="workflow_id",
                namespace="checkout",
                source="header",
                direction="request",
                name="X-Workflow-ID",
            ),
            CorrelationFieldMapping(
                mapping_id="async-header",
                role="async_operation_id",
                namespace="checkout",
                source="header",
                direction="request",
                name="X-Workflow-ID",
            ),
        ),
    )
    result = analyze_workflows(
        load([entry(request_headers=[header("X-Workflow-ID", "person@example.org")])]),
        profile=profile,
    )

    assert not result.observations
    assert result.summary.sensitive_values_excluded == 1
    assert result.summary.skipped_observations == 2


@pytest.mark.parametrize(
    "name",
    [
        "traceparent",
        "tracestate",
        "trace_id",
        "X-Trace-ID",
        "X-Span-ID",
        "X-Parent-Span-ID",
    ],
)
def test_trace_context_fields_cannot_define_tenant_scope(name):
    with pytest.raises(ValidationError):
        TenantScopeMapping(
            mapping_id="tenant-trace",
            source="header",
            direction="request",
            name=name,
        )


@pytest.mark.parametrize(
    "name",
    ["id", "uuid", "resource_id", "object_id", "entity_id", "X-Resource-ID", "X-ID"],
)
def test_generic_resource_identifiers_cannot_define_tenant_scope(name):
    with pytest.raises(ValidationError):
        TenantScopeMapping(
            mapping_id="generic-tenant-id",
            source="header",
            direction="request",
            name=name,
        )


def test_tenant_scope_header_is_allowed_but_cannot_be_reused_as_correlation_key():
    tenant_mapping = TenantScopeMapping(
        mapping_id="tenant-header",
        source="header",
        direction="request",
        name="X-Tenant-ID",
    )
    assert tenant_mapping.name == "X-Tenant-ID"

    overlapping_tenant_mapping = TenantScopeMapping(
        mapping_id="tenant-workflow-header",
        source="header",
        direction="request",
        name="X-Workflow-ID",
    )
    with pytest.raises(ValidationError):
        WorkflowCorrelationProfile(
            tenant_policy="require_known_match",
            tenant_mappings=(overlapping_tenant_mapping,),
            correlation_mappings=(
                CorrelationFieldMapping(
                    mapping_id="workflow-header",
                    role="workflow_id",
                    namespace="checkout",
                    source="header",
                    direction="request",
                    name="X-Workflow-ID",
                ),
            ),
        )


@pytest.mark.parametrize(
    "tamper",
    ["receipt_id", "blob_id", "selector", "message_ids"],
)
def test_stateful_event_provenance_is_revalidated(monkeypatch, tamper):
    imported = load([entry(request_headers=[header("X-Workflow-ID", "wf-1")])])
    original = workflow_correlation_module.analyze_business_logic

    def tampered_analyzer(*args, **kwargs):
        analysis = original(*args, **kwargs)
        event = analysis.events[0]
        updates = {
            "receipt_id": identity("unrelated-receipt"),
            "blob_id": identity("unrelated-blob"),
            "selector": "/log/entries/999",
            "message_ids": (identity("unrelated-message"),),
        }
        changed = event.model_copy(update={tamper: updates[tamper]})
        return analysis.model_copy(update={"events": (changed, *analysis.events[1:])})

    monkeypatch.setattr(
        workflow_correlation_module, "analyze_business_logic", tampered_analyzer
    )
    result = analyze_workflows(imported, profile=header_profile())

    assert result.status == "partial"
    assert not result.events
    assert any(
        item.code in {"exchange_provenance_mismatch", "message_provenance_mismatch"}
        for item in result.diagnostics
    )


def test_control_characters_in_correlation_values_are_not_used():
    result = analyze_workflows(
        load(
            [
                entry(
                    request_headers=[header("X-Workflow-ID", "wf-1\r\nX-Injected: yes")]
                ),
                entry(
                    3,
                    request_headers=[
                        header("X-Workflow-ID", "wf-1\r\nX-Injected: yes")
                    ],
                ),
            ]
        ),
        profile=header_profile(),
    )

    assert not result.observations
    assert not result.groups
    assert "correlation_value_invalid" in {item.code for item in result.diagnostics}


def test_self_referential_parent_operation_is_preserved_as_cycle():
    profile = WorkflowCorrelationProfile(
        tenant_policy="tenant_not_applicable",
        correlation_mappings=(
            CorrelationFieldMapping(
                mapping_id="async-id",
                role="async_operation_id",
                namespace="jobs",
                source="json",
                direction="response",
                name="async_operation_id",
            ),
            CorrelationFieldMapping(
                mapping_id="parent-id",
                role="parent_operation_id",
                namespace="jobs",
                source="json",
                direction="request",
                name="parent_operation_id",
            ),
        ),
    )
    result = analyze_workflows(
        load(
            [
                entry(
                    request_body='{"parent_operation_id":"job-self"}',
                    response_body='{"async_operation_id":"job-self"}',
                )
            ]
        ),
        profile=profile,
    )

    assert len(result.links) == 1
    assert result.links[0].source_event_id == result.links[0].target_event_id
    assert "workflow_cycle_observed" in {item.code for item in result.diagnostics}


def test_non_get_location_followup_is_not_reported_as_polling():
    result = analyze_workflows(
        load(
            [
                entry(
                    0,
                    url="https://api.invalid/orders/7",
                    response_status=202,
                    response_headers=[header("Location", "/operations/42")],
                ),
                entry(3, url="https://api.invalid/operations/42", method="POST"),
            ]
        ),
        profile=WorkflowCorrelationProfile(tenant_policy="tenant_not_applicable"),
    )

    assert result.links[0].relation_type == "async_followup_target_match_candidate"
    assert result.async_operations[0].followup_event_ids
    assert result.async_operations[0].polling_observation == "not_observed_in_capture"


def test_partial_dependency_analysis_has_a_safe_diagnostic():
    result = analyze_workflows(
        load(
            [entry(response_body='{"state":"completed"}')],
            import_options=ImportOptions(
                max_body=8, source="workflow dependency partial"
            ),
        ),
        profile=WorkflowCorrelationProfile(tenant_policy="tenant_not_applicable"),
    )

    assert result.status == "partial"
    assert any(item.stage == "dependency" for item in result.diagnostics)


def test_operation_intent_reference_requires_request_message_provenance(monkeypatch):
    imported = load([entry()])
    original = workflow_correlation_module.analyze_business_logic

    def tampered_analyzer(*args, **kwargs):
        analysis = original(*args, **kwargs)
        intent = analysis.intents[0].model_copy(
            update={"selector": "/log/entries/0/response/method"}
        )
        return analysis.model_copy(update={"intents": (intent,)})

    monkeypatch.setattr(
        workflow_correlation_module, "analyze_business_logic", tampered_analyzer
    )
    result = analyze_workflows(imported, profile=header_profile())

    assert result.status == "partial"
    assert result.events[0].intent_id is None
    assert "intent_provenance_mismatch" in {item.code for item in result.diagnostics}


def test_trace_context_respects_global_privacy_coverage_block(monkeypatch):
    monkeypatch.setattr(
        workflow_correlation_module,
        "_privacy_blocks",
        lambda sensitive, contexts: (True, set()),
    )
    traceparent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
    result = analyze_workflows(
        load(
            [
                entry(request_headers=[header("traceparent", traceparent)]),
                entry(3, request_headers=[header("traceparent", traceparent)]),
            ]
        ),
        profile=WorkflowCorrelationProfile(tenant_policy="tenant_not_applicable"),
    )

    assert result.status == "partial"
    assert not result.trace_observations
    assert "privacy_coverage_unknown" in {item.code for item in result.diagnostics}


def test_json_mapping_refuses_content_type_scan_over_header_limit():
    result = analyze_workflows(
        load(
            [
                entry(
                    response_headers=[
                        header("Content-Type", "application/json"),
                        header("Content-Type", "application/json"),
                    ]
                )
            ]
        ),
        options=WorkflowCorrelationOptions(max_headers_per_message=1),
        profile=WorkflowCorrelationProfile(
            tenant_policy="tenant_not_applicable",
            correlation_mappings=(
                CorrelationFieldMapping(
                    mapping_id="workflow-json",
                    role="workflow_id",
                    namespace="checkout",
                    source="json",
                    direction="response",
                    name="workflow_id",
                ),
            ),
        ),
    )

    assert not result.observations
    assert "header_limit" in {item.code for item in result.diagnostics}


def test_form_media_type_is_not_scanned_over_header_limit():
    result = analyze_workflows(
        load(
            [
                entry(
                    request_body="workflow_id=wf-1",
                    request_mime="application/x-www-form-urlencoded",
                    request_headers=[
                        header("Content-Type", "application/x-www-form-urlencoded"),
                        header("X-Extra", "ignored"),
                    ],
                )
            ]
        ),
        options=WorkflowCorrelationOptions(max_headers_per_message=1),
        profile=WorkflowCorrelationProfile(
            tenant_policy="tenant_not_applicable",
            correlation_mappings=(
                CorrelationFieldMapping(
                    mapping_id="workflow-form",
                    role="workflow_id",
                    namespace="checkout",
                    source="form",
                    direction="request",
                    name="workflow_id",
                ),
            ),
        ),
    )

    assert not result.observations
    assert "header_limit" in {item.code for item in result.diagnostics}
