"""Final contract review: independent regression cases for PHASE 13.1."""

import json

import pytest
from test_coverage_sources import imported, request_for, shared
from test_sensitive_data import entry
from test_source_coverage import MARKER, RESOURCE, inspect, proof, setup_case

from srf.analyzers import source_coverage as sc
from srf.integrations.http.models import ImportDiagnostic, ImportOptions


@pytest.mark.parametrize(
    "text",
    [
        "phase=ready",
        "phase=%72eady",
    ],
)
def test_form_representations_agree(text):
    result = imported(
        [entry(params=[{"name": "phase", "value": "ready"}], request_body=text)]
    )
    c = request_for(result, kind="request_form_param", usage=RESOURCE)
    proof(inspect(c).records[0], c[1])


@pytest.mark.parametrize(
    "text",
    [
        "phase=other",
        "phase=ready&phase=other",
        "phase=ready&extra=1",
        "phase=%ZZ",
        "phase",
        "phase=%FF",
        "",
    ],
)
def test_form_representations_conflict(text):
    result = imported(
        [entry(params=[{"name": "phase", "value": "ready"}], request_body=text)]
    )
    report = inspect(request_for(result, kind="request_form_param", usage=RESOURCE))
    assert report.summary.allowed == 0
    assert report.records[0].reason == "representation_conflict"


def test_json_and_structured_form_representations_conflict():
    result = imported(
        [
            entry(
                params=[{"name": "phase", "value": "other"}],
                request_body='{"phase":"ready"}',
                request_mime="application/json",
            )
        ]
    )
    report = inspect(request_for(result, kind="request_json_member"))
    assert report.records[0].reason == "representation_conflict"
    assert report.summary.allowed == 0


def test_repeated_shared_failure_preserves_root_diagnostic():
    result = shared()
    _, a, policy = request_for(result)
    _, b, _ = request_for(result, position=1)
    report = sc.inspect_source_coverage(
        result, (a, b), policy=policy, limits=sc.CoverageLimits(max_comparison_bytes=0)
    )
    assert report.summary.allowed == 0
    assert [r.reason for r in report.records] == ["payload_comparison_limit"] * 2
    assert "comparison_bytes" in report.summary.exhausted


def test_closed_output_codes_and_full_proof():
    record = inspect(setup_case()).records[0]
    values = dict(record)
    values["reason"] = MARKER
    with pytest.raises(ValueError):
        sc.SourceCoverageV1(**values)
    values["reason"] = "checked_for_usage"
    values["proof"] = record.proof.model_copy(
        update={"name_checks": ("name_semantics",)}
    )
    with pytest.raises(ValueError):
        sc.SourceCoverageV1(**values)
    with pytest.raises(ValueError):
        sc.CoverageDiagnostic(code=MARKER)
    with pytest.raises(ValueError):
        sc.CoverageProof(name_checks=(MARKER,), value_checks=("string_encoding",))
    # A model-copy bypass is still not authority: context owns its own result.
    c = setup_case()
    ctx = sc.CoverageContext(c[0], (), policy=c[2], limits=sc.CoverageLimits())
    assert not ctx.permits(c[0], c[1], policy=c[2], limits=sc.CoverageLimits())


@pytest.mark.parametrize(
    "body,expected",
    [
        ("{}", "source_missing"),
        ('{"phase":"ready","phase":"other"}', "duplicate_key"),
        ('{"phase":"ready","tail":{"x":1,"x":2}}', "duplicate_key"),
        ('{"phase":"ready"} trailing', "invalid_json"),
    ],
)
def test_exact_json_denial_reasons(body, expected):
    record = inspect(setup_case(body=body)).records[0]
    assert record.decision == "unknown" and record.reason == expected
    assert record.proof is None


def test_truncated_body_has_specific_import_reason():
    result = imported(
        [entry(response_body='{"phase":"ready"}')],
        ImportOptions(max_body=4, registration_key="truncated-review"),
    )
    report = inspect(request_for(result))
    assert report.records[0].reason == "source_truncated"


@pytest.mark.parametrize(
    "cap,counter,reason",
    [
        ("max_core_refs", "core_refs", "core_refs_limit"),
        ("max_exchanges", "exchanges", "exchanges_limit"),
        ("max_messages", "messages", "messages_limit"),
        ("max_source_bytes", "source_bytes", "source_limit"),
        ("max_total_source_bytes", "source_bytes", "source_limit"),
        ("max_comparison_bytes", "comparison_bytes", "payload_comparison_limit"),
        ("max_value_bytes", "value_bytes", "value_limit"),
        ("max_json_depth", "json_depth", "json_depth_limit"),
        ("max_json_nodes", "json_nodes", "json_nodes_limit"),
        ("max_detector_invocations", "detector_invocations", "detector_limit"),
        ("max_match_enumerations", "match_enumerations", "match_enumeration_limit"),
    ],
)
def test_limit_reason_and_counter_even_without_diagnostics(cap, counter, reason):
    report = inspect(setup_case(), **{cap: 0, "max_diagnostics": 0})
    assert report.summary.allowed == 0
    assert counter in report.summary.exhausted
    assert report.summary.suppressed_diagnostics > 0
    # The same reason is recoverable when there is room in the diagnostic sink.
    report = inspect(setup_case(), **{cap: 0})
    assert reason in {d.code for d in report.diagnostics}


def test_record_limit_is_explicit_unserved_unknown():
    result, req, policy = setup_case()
    batch = sc.inspect_source_coverage(
        result, (req, req), policy=policy, limits=sc.CoverageLimits(max_records=1)
    )
    assert batch.summary.allowed == 1
    assert batch.summary.unknown == batch.summary.unserved == 1
    assert batch.summary.suppressed_records == 1
    assert batch.status == "partial"
    assert "record_limit" in {d.code for d in batch.diagnostics}


def test_exhaustion_at_last_detector_cannot_issue_proof():
    c = setup_case()
    baseline = inspect(c)
    assert baseline.summary.allowed == 1
    batch = inspect(
        c, max_detector_invocations=baseline.summary.detector_invocations - 1
    )
    assert batch.summary.allowed == 0 and batch.records[0].proof is None
    assert batch.records[0].reason == "detector_limit"


def test_unknown_local_diagnostic_dependency_is_not_isolated():
    result, req, policy = setup_case()
    bad = result.model_copy(
        update={
            "status": "partial",
            "run": result.run.model_copy(update={"status": "partial"}),
            "diagnostics": (
                ImportDiagnostic(
                    code="diagnostic_limit", stage="message", position=0, slot=0
                ),
            ),
        }
    )
    report = inspect((bad, req, policy))
    assert report.status == "failed"
    assert report.summary.allowed == 0
    assert report.diagnostics[0].code == "diagnostic_loss_unknown"


def test_missing_linked_row_even_with_forged_summary_denied():
    result = imported([entry(response_body='{"phase":"ready"}')] * 2)
    result = result.model_copy(
        update={
            "exchanges": result.exchanges[:1],
            "summary": result.summary.model_copy(
                update={
                    "discovered_records": 1,
                    "processed_records": 1,
                    "extracted_messages": 2,
                }
            ),
        }
    )
    assert inspect(request_for(result)).summary.allowed == 0


def test_context_rejects_unvalidated_limit_before_request_copy():
    result, req, policy = setup_case()
    bad = sc.CoverageLimits().model_copy(update={"max_requests": 2**31})
    with pytest.raises(ValueError):
        sc.CoverageContext(result, (req,), policy=policy, limits=bad)


def test_same_blob_new_receipt_requires_fresh_coverage():
    result, req, policy = setup_case(registry_key="synthetic-receipt-a")
    other, other_req, other_policy = setup_case(registry_key="synthetic-receipt-b")
    assert result.receipt.blob_id == other.receipt.blob_id
    assert result.receipt.id != other.receipt.id
    limits = sc.CoverageLimits()
    ctx = sc.CoverageContext(result, (req,), policy=policy, limits=limits)
    assert ctx.permits(result, req, policy=policy, limits=limits)
    assert not ctx.permits(other, other_req, policy=other_policy, limits=limits)
    proof(inspect((other, other_req, other_policy)).records[0], other_req)


def test_no_raw_or_arbitrary_metadata_in_public_dump():
    c = setup_case(value=MARKER, tenant="synthetic-case-" + MARKER)
    batch = inspect(c)
    assert batch.records[0].decision == "block"
    for text in (
        repr(batch),
        str(batch),
        json.dumps(batch.model_dump(mode="json")),
        batch.model_dump_json(),
    ):
        assert MARKER not in text


def test_invalid_unchecked_payload_container_cannot_gain_clearance():
    from test_coverage_sources import change_message

    result, req, policy = setup_case()
    # A list is not the immutable normalized header representation.
    msg = result.exchanges[0].messages[1]
    bad = change_message(result, 0, 1, headers=list(msg.headers))
    assert inspect((bad, req, policy)).summary.allowed == 0


def test_invalid_output_model_error_does_not_expose_extra_field_name():
    with pytest.raises(ValueError) as error:
        sc.CoverageDiagnostic(**{"code": "checked_for_usage", MARKER: "synthetic"})
    assert MARKER not in str(error.value)


def test_truncated_representation_with_visible_scalar_is_not_complete():
    from test_coverage_sources import change_message

    result, req, policy = setup_case()
    body = (
        result.exchanges[0]
        .messages[1]
        .body.model_copy(
            update={
                "state": "truncated",
                "limit_reason": "text_limit",
            }
        )
    )
    bad = change_message(result, 0, 1, body=body)
    record = inspect((bad, req, policy)).records[0]
    assert record.reason == "source_truncated"
    assert record.decision == "unknown" and record.proof is None


def test_exact_header_form_and_ordinal_denials():
    result = imported(
        [
            entry(
                request_headers=[
                    {"name": "Phase", "value": "ready"},
                    {"name": "phase", "value": "other"},
                ]
            )
        ]
    )
    c = request_for(result, kind="request_header", usage=RESOURCE)
    assert inspect(c).records[0].reason == "duplicate_name"
    result = imported([entry(params=[{"name": "phase"}])])
    c = request_for(result, kind="request_form_param", usage=RESOURCE)
    assert inspect(c).records[0].reason == "value_missing"
    result = imported(
        [
            entry(
                request_headers=[
                    {"name": "other", "value": "ready"},
                    {"name": "phase", "value": "ready"},
                ]
            )
        ]
    )
    c = request_for(result, kind="request_header", usage=RESOURCE, ordinal=0)
    assert inspect(c).records[0].reason == "ordinal_mismatch"


def test_conflicting_shared_payload_denies_both_records_with_same_reason():
    from test_coverage_sources import change_message

    result = shared()
    body = (
        result.exchanges[1]
        .messages[1]
        .body.model_copy(update={"text": '{"phase":"other"}'})
    )
    result = change_message(result, 1, 1, body=body)
    _, a, policy = request_for(result)
    _, b, _ = request_for(result, position=1)
    report = sc.inspect_source_coverage(
        result, (a, b), policy=policy, limits=sc.CoverageLimits()
    )
    assert report.summary.allowed == 0
    assert [r.reason for r in report.records] == ["payload_conflict"] * 2


def test_wrong_blob_occurrence_link_is_denied():
    result, req, policy = setup_case()
    occurrence = result.case.occurrences[0].model_copy(update={"blob_id": "0" * 64})
    case = result.case.model_copy(update={"occurrences": (occurrence,)})
    bad = result.model_copy(update={"case": case})
    report = inspect((bad, req, policy))
    assert report.status == "failed"
    assert report.diagnostics[0].code == "link_invalid"


def test_distinct_individually_permitted_usages_require_separate_clearance():
    result, a, policy = setup_case()
    mapping = policy.mappings[0].model_copy(update={"usage": RESOURCE})
    policy = policy.model_copy(update={"mappings": (*policy.mappings, mapping)})
    b = a.model_copy(update={"usage": RESOURCE, "mapping_ref": 1})
    limits = sc.CoverageLimits()
    ctx = sc.CoverageContext(result, (a,), policy=policy, limits=limits)
    assert ctx.permits(result, a, policy=policy, limits=limits)
    assert not ctx.permits(result, b, policy=policy, limits=limits)
    proof(inspect((result, b, policy)).records[0], b)


def test_validation_budget_stops_between_rejected_and_positive_match():
    c = setup_case("4000000000000001 / 4111111111111111")
    report = inspect(c, max_match_validations=1)
    assert report.summary.match_validations == 1
    assert report.records[0].reason == "match_validation_limit"
    assert report.records[0].decision == "unknown"
    assert report.records[0].proof is None
    assert inspect(c).records[0].decision == "block"


def test_same_body_null_and_empty_sensitive_names_without_legacy_evidence():
    from srf.analyzers.sensitive_data import analyze_sensitive_data

    result = imported([entry(response_body='{"password":null,"api_key":""}')])
    _, a, policy = request_for(result, name="password")
    _, b, other_policy = request_for(result, name="api_key", ordinal=1)
    policy = policy.model_copy(
        update={
            "mappings": (
                policy.mappings[0],
                other_policy.mappings[0],
            )
        }
    )
    b = b.model_copy(update={"mapping_ref": 1})
    assert not any(
        e.source_field == "body" for e in analyze_sensitive_data(result).evidence
    )
    report = sc.inspect_source_coverage(
        result, (a, b), policy=policy, limits=sc.CoverageLimits()
    )
    assert report.summary.blocked == 2
    assert [r.reason for r in report.records] == ["sensitive_name"] * 2


def test_public_error_paths_do_not_log_sensitive_metadata(caplog):
    c = setup_case(label=MARKER)
    report = inspect(c)
    assert report.summary.allowed == 0
    assert MARKER not in caplog.text
    assert MARKER not in report.model_dump_json()


def test_coverage_body_byte_limit_before_decode():
    c = setup_case("a" * 200)
    report = inspect(c, max_source_bytes=128)
    assert report.records[0].reason == "source_limit"
    assert report.summary.allowed == 0
    assert "source_bytes" in report.summary.exhausted
