import io
import json

import pytest

from srf.analyzers.semantic_response import (
    SemanticOptions,
    analyze_semantic_responses,
)
from srf.core.validation import ResearchCase
from srf.integrations.http.har import import_artifact
from srf.integrations.http.models import ImportDiagnostic, ImportOptions


def entry(
    body='{"success":true}',
    *,
    mime="application/json",
    status=200,
    headers=None,
    redirect=None,
    include_text=True,
):
    response_headers = list(headers or [])
    if mime is not None and not any(
        item["name"].lower() == "content-type" for item in response_headers
    ):
        response_headers.append({"name": "Content-Type", "value": mime})
    content = {"size": len(body.encode("utf-8")), "mimeType": mime}
    if include_text:
        content["text"] = body
    response = {
        "status": status,
        "statusText": "Observed",
        "httpVersion": "HTTP/1.1",
        "headers": response_headers,
        "content": content,
        "bodySize": len(body.encode("utf-8")),
        "redirectURL": redirect or "",
    }
    request = {
        "method": "POST",
        "url": "https://example.invalid/api/operation",
        "httpVersion": "HTTP/1.1",
        "headers": [],
        "bodySize": 0,
    }
    return {
        "startedDateTime": "2026-01-01T00:00:00Z",
        "time": 1,
        "request": request,
        "response": response,
        "timings": {},
    }


def raw_har(entries):
    return json.dumps(
        {"log": {"version": "1.2", "entries": entries}},
        ensure_ascii=False,
    ).encode("utf-8")


def imported(entries, options=None):
    return import_artifact(
        ResearchCase(case="semantic-test"),
        io.BytesIO(raw_har(entries)),
        options or ImportOptions(source="synthetic HAR"),
    )


def analyze(entries, options=None, import_options=None):
    return analyze_semantic_responses(
        imported(entries, import_options), options or SemanticOptions()
    )


def test_http_200_and_explicit_success_flag_never_prove_business_success():
    result = analyze([entry('{"success":true,"status":"failed","code":500}')])
    response = result.responses[0]

    assert result.status == "complete"
    assert response.transport.status_code == 200
    assert response.transport.status_class == "2xx"
    assert response.application_status == "explicit_success_flag"
    assert response.application_confidence == "high"
    assert response.business_operation_status == "unknown"
    assert response.business_status_reason == "no_endpoint_specific_business_contract"
    assert [item.field_name for item in response.evidence] == ["success"]
    assert "failed" not in response.model_dump_json()
    assert '"500"' not in response.model_dump_json()


def test_explicit_false_flag_is_only_an_application_level_failure_signal():
    result = analyze([entry('{"success":false}')])
    response = result.responses[0]

    assert response.application_status == "explicit_failure_signal"
    assert response.application_confidence == "high"
    assert response.business_operation_status == "unknown"
    assert response.evidence[0].signal_kind == "negative_flag"
    assert response.evidence[0].value_shape == "false"


def test_nonempty_error_field_is_a_medium_confidence_signal_without_value_leak():
    result = analyze([entry('{"error":"PRIVATE_ERROR_DETAIL"}')])
    response = result.responses[0]
    serialized = result.model_dump_json()

    assert response.application_status == "explicit_failure_signal"
    assert response.application_confidence == "medium"
    assert response.evidence[0].field_name == "error"
    assert response.evidence[0].value_shape == "non_empty"
    assert "PRIVATE_ERROR_DETAIL" not in serialized


def test_conflicting_success_and_error_signals_are_not_resolved_by_precedence():
    result = analyze([entry('{"success":true,"error":"rejected"}')])
    response = result.responses[0]

    assert response.application_status == "conflicting_signals"
    assert response.application_confidence == "medium"
    assert {item.field_name for item in response.evidence} == {"success", "error"}


def test_unknown_json_keys_are_not_interpreted_as_application_signals():
    result = analyze(
        [entry('{"status":"error","code":500,"message":"failed","data":{"ok":false}}')]
    )
    response = result.responses[0]

    assert response.application_status == "no_recognized_signal"
    assert not response.evidence
    assert response.business_operation_status == "unknown"


@pytest.mark.parametrize(
    "body",
    [
        '{"error":null,"errors":[],"success":false}',
        '{"error":"","errors":{},"ok":true}',
        '{"success":"true","ok":1}',
        '{"error":0}',
    ],
)
def test_empty_and_ambiguous_values_are_not_guessed(body):
    result = analyze([entry(body)])
    response = result.responses[0]

    if '"success":false' in body:
        assert response.application_status == "explicit_failure_signal"
    elif '"ok":true' in body:
        assert response.application_status == "explicit_success_flag"
    else:
        assert response.application_status == "unknown"


def test_ambiguous_flag_type_does_not_override_or_confirm_another_signal():
    result = analyze([entry('{"success":true,"error":17}')])
    response = result.responses[0]

    assert response.application_status == "unknown"
    assert response.application_confidence == "not_assessed"
    assert {item.field_name for item in response.evidence} == {"success"}
    assert "ambiguous_error_field_type" in {item.code for item in result.diagnostics}


def test_error_object_and_array_are_recorded_without_serializing_values():
    result = analyze([entry('{"errors":[{"secret":"PRIVATE"},{"code":"denied"}]}')])
    response = result.responses[0]

    assert response.application_status == "explicit_failure_signal"
    assert response.evidence[0].value_type == "array"
    assert response.evidence[0].value_shape == "non_empty"
    assert "PRIVATE" not in result.model_dump_json()
    assert "denied" not in result.model_dump_json()


def test_problem_json_media_type_is_supported():
    result = analyze([entry('{"error":"not found"}', mime="application/problem+json")])
    assert result.responses[0].application_status == "explicit_failure_signal"


def test_missing_or_non_json_content_type_is_not_sniffed():
    no_type = analyze([entry('{"success":false}', mime=None)])
    html = analyze([entry('{"success":false}', mime="text/html")])

    assert no_type.responses[0].json_state == "unsupported_media_type"
    assert html.responses[0].json_state == "unsupported_media_type"
    assert no_type.responses[0].application_status == "unknown"
    assert html.responses[0].application_status == "unknown"


def test_conflicting_content_type_declarations_are_not_parsed():
    result = analyze(
        [
            entry(
                '{"success":false}',
                mime="application/json",
                headers=[{"name": "Content-Type", "value": "text/html"}],
            )
        ]
    )
    response = result.responses[0]

    assert result.status == "partial"
    assert response.json_state == "conflicting_media_type"
    assert response.application_status == "unknown"


def test_empty_body_is_observed_but_has_unknown_application_status():
    result = analyze([entry("", include_text=True)])
    response = result.responses[0]

    assert response.transport.body_state == "empty"
    assert response.json_state == "empty_body"
    assert response.application_status == "unknown"
    assert result.status == "complete"


def test_missing_body_is_not_classified():
    result = analyze([entry(include_text=False)])
    response = result.responses[0]

    assert response.json_state == "body_unavailable"
    assert response.application_status == "unknown"
    assert "body_visibility_limited" in response.alternative_explanations
    assert result.status == "partial"


@pytest.mark.parametrize(
    ("body", "state"),
    [
        ('{"success":', "malformed_json"),
        ('{"success":true,"success":false}', "duplicate_json_key"),
        ('{"success":NaN}', "malformed_json"),
    ],
)
def test_malformed_duplicate_and_non_json_constants_are_rejected(body, state):
    result = analyze([entry(body)])
    response = result.responses[0]

    assert result.status == "partial"
    assert response.json_state == state
    assert response.application_status == "unknown"
    assert not response.evidence


def test_invalid_utf8_from_base64_body_is_not_decoded_with_replacement():
    body = {
        "size": 1,
        "mimeType": "application/json",
        "encoding": "base64",
        "text": "/w==",
    }
    item = entry(include_text=False)
    item["response"]["content"] = body
    result = analyze([item])
    response = result.responses[0]

    assert response.json_state == "invalid_encoding"
    assert response.application_status == "unknown"


def test_analyzer_body_size_limit_prevents_partial_json_classification():
    result = analyze(
        [entry('{"success":false}')],
        SemanticOptions(max_json_bytes=4),
    )
    response = result.responses[0]

    assert result.status == "partial"
    assert response.json_state == "body_limit"
    assert response.application_status == "unknown"
    assert not response.evidence


def test_import_truncated_body_is_not_parsed():
    result = analyze(
        [entry('{"success":false}')],
        import_options=ImportOptions(source="synthetic HAR", max_body=4),
    )
    response = result.responses[0]

    assert result.status == "partial"
    assert response.transport.body_state == "truncated"
    assert response.json_state == "body_limit"
    assert response.application_status == "unknown"


def test_json_depth_and_node_limits_are_enforced():
    deep = '{"a":{"b":{"c":{"d":{"success":false}}}}}'
    too_deep = analyze([entry(deep)], SemanticOptions(max_json_depth=3))
    too_many = analyze(
        [entry('{"a":1,"b":2,"c":3,"d":4}')],
        SemanticOptions(max_json_nodes=3),
    )

    assert too_deep.responses[0].json_state == "json_resource_limit"
    assert too_many.responses[0].json_state == "json_resource_limit"
    assert too_deep.responses[0].application_status == "unknown"
    assert too_many.responses[0].application_status == "unknown"


def test_redirect_metadata_is_observed_but_target_is_not_followed_or_disclosed():
    target = "https://redirect.invalid/path?token=REDIRECT_SECRET"
    result = analyze(
        [
            entry(
                '{"success":true}',
                status=302,
                redirect=target,
                headers=[{"name": "Location", "value": target}],
            )
        ]
    )
    response = result.responses[0]
    serialized = result.model_dump_json()

    assert response.transport.status_class == "3xx"
    assert response.transport.redirect_metadata_present
    assert not response.transport.redirect_metadata_conflict
    assert "redirect_target_not_followed" in response.alternative_explanations
    assert "REDIRECT_SECRET" not in serialized
    assert target not in serialized


def test_conflicting_redirect_metadata_is_reported_without_selecting_a_target():
    result = analyze(
        [
            entry(
                '{"success":false}',
                status=302,
                redirect="https://one.invalid/",
                headers=[{"name": "Location", "value": "https://two.invalid/"}],
            )
        ]
    )
    response = result.responses[0]

    assert response.transport.redirect_metadata_conflict
    assert "redirect_metadata_conflict" in {item.code for item in result.diagnostics}
    assert "https://one.invalid" not in result.model_dump_json()
    assert "https://two.invalid" not in result.model_dump_json()


def test_ambiguous_request_pairing_does_not_choose_a_request():
    result = imported([entry()])
    exchange = result.exchanges[0]
    request = exchange.messages[0]
    second = request.model_copy(
        update={
            "core": request.core.model_copy(update={"position": 2}),
            "selector": request.selector,
        }
    )
    second_core = second.core
    case = result.case.model_copy(
        update={"messages": (*result.case.messages, second_core)}
    )
    changed_exchange = exchange.model_copy(
        update={"messages": (request, second, exchange.messages[1])}
    )
    changed = result.model_copy(update={"case": case, "exchanges": (changed_exchange,)})
    analysis = analyze_semantic_responses(changed)
    response = analysis.responses[0]

    assert response.request_message_id is None
    assert response.application_status == "explicit_success_flag"
    assert "ambiguous_request_pairing" in {item.code for item in analysis.diagnostics}


def test_receipt_occurrence_provenance_is_required():
    result = imported([entry()])
    changed_case = result.case.model_copy(update={"receipt_occurrence_links": ()})
    changed = result.model_copy(update={"case": changed_case})
    analysis = analyze_semantic_responses(changed)

    assert analysis.status == "partial"
    assert not analysis.responses
    assert "exchange_provenance_mismatch" in {
        item.code for item in analysis.diagnostics
    }


def test_import_partial_propagates_to_semantic_analysis():
    item = entry()
    item["response"] = None
    result = analyze([item])

    assert result.import_status == "partial"
    assert result.status == "partial"
    assert not result.responses


def test_failed_import_propagates_without_semantic_assessments():
    failed = imported([entry()])
    changed = failed.model_copy(update={"status": "failed", "exchanges": ()})
    analysis = analyze_semantic_responses(changed)

    assert analysis.status == "failed"
    assert not analysis.responses


def test_total_signal_and_exchange_limits_are_explicit_and_partial():
    result = imported(
        [
            entry('{"success":true}'),
            entry('{"success":false}'),
        ]
    )
    signal_limited = analyze_semantic_responses(
        result, SemanticOptions(max_total_signals=1)
    )
    exchange_limited = analyze_semantic_responses(
        result, SemanticOptions(max_exchanges=1)
    )

    assert signal_limited.status == "partial"
    assert signal_limited.summary.evidence_count == 1
    assert signal_limited.responses[1].application_status == "unknown"
    assert "total_signal_limit" in {item.code for item in signal_limited.diagnostics}
    assert exchange_limited.status == "partial"
    assert exchange_limited.summary.skipped_exchanges == 1
    assert "exchange_limit" in {item.code for item in exchange_limited.diagnostics}


def test_total_json_byte_budget_stops_later_response_parsing():
    result = imported(
        [
            entry('{"success":true}'),
            entry('{"success":false}'),
        ]
    )
    analysis = analyze_semantic_responses(
        result, SemanticOptions(max_total_json_bytes=20)
    )

    assert analysis.status == "partial"
    assert analysis.responses[0].application_status == "explicit_success_flag"
    assert analysis.responses[1].json_state == "total_body_limit"
    assert analysis.responses[1].application_status == "unknown"
    assert "json_total_body_limit" in {item.code for item in analysis.diagnostics}


def test_analyzer_does_not_use_network_or_resolve_redirect_targets(monkeypatch):
    import socket

    def forbidden(*args, **kwargs):
        pytest.fail("semantic analysis attempted network I/O")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    result = imported(
        [
            entry(
                '{"success":false}',
                status=302,
                redirect="https://redirect.invalid/private",
            )
        ]
    )
    analysis = analyze_semantic_responses(result)

    assert analysis.responses[0].transport.redirect_metadata_present
    assert analysis.responses[0].business_operation_status == "unknown"


def test_analysis_is_deterministic_and_does_not_store_raw_values():
    result = imported(
        [
            entry('{"success":true,"error":"PRIVATE_VALUE"}'),
            entry('{"success":false}'),
        ]
    )
    first = analyze_semantic_responses(result)
    second = analyze_semantic_responses(result)

    assert first == second
    assert first.model_dump_json() == second.model_dump_json()
    assert "PRIVATE_VALUE" not in first.model_dump_json()
    assert all(item.business_operation_status == "unknown" for item in first.responses)


def test_semantic_import_diagnostics_are_allowlisted():
    imported_result = imported([entry()])
    tampered = imported_result.model_copy(
        update={
            "diagnostics": (
                ImportDiagnostic(
                    code="RAW_IMPORT_SECRET",
                    stage="SECRET_EXCEPTION_TEXT",
                    position=0,
                ),
            )
        }
    )
    result = analyze_semantic_responses(tampered)
    output = result.model_dump_json()

    assert result.status == "partial"
    assert "RAW_IMPORT_SECRET" not in output
    assert "SECRET_EXCEPTION_TEXT" not in output
    assert result.diagnostics[0].code == "import_diagnostic"
    assert result.diagnostics[0].stage == "import"


def test_semantic_tampered_selector_is_rejected_without_echo():
    imported_result = imported([entry()])
    exchange = imported_result.exchanges[0]
    messages = tuple(
        message.model_copy(update={"selector": "/log/entries/0/SECRET_SELECTOR"})
        if message.core.direction == "response"
        else message
        for message in exchange.messages
    )
    tampered = imported_result.model_copy(
        update={"exchanges": (exchange.model_copy(update={"messages": messages}),)}
    )
    result = analyze_semantic_responses(tampered)

    assert result.status == "partial"
    assert not result.responses
    assert "exchange_provenance_mismatch" in {item.code for item in result.diagnostics}
    assert "SECRET_SELECTOR" not in result.model_dump_json()
    assert result.summary.skipped_exchanges == 1


def test_semantic_unknown_and_conflicting_charsets_are_not_parsed():
    unsupported = analyze(
        [
            entry(
                '{"success":false}',
                mime="application/json; charset=unknown-legacy",
            )
        ]
    )
    conflicting = analyze(
        [
            entry(
                '{"success":false}',
                mime="application/json; charset=utf-8",
                headers=[
                    {
                        "name": "Content-Type",
                        "value": "application/json; charset=windows-1251",
                    }
                ],
            )
        ]
    )

    assert unsupported.status == "partial"
    assert unsupported.responses[0].json_state == "unsupported_charset"
    assert unsupported.responses[0].application_status == "unknown"
    assert conflicting.status == "partial"
    assert conflicting.responses[0].json_state == "conflicting_charset"
    assert conflicting.responses[0].application_status == "unknown"


def test_semantic_untrusted_http_version_is_not_echoed():
    imported_result = imported([entry()])
    exchange = imported_result.exchanges[0]
    messages = tuple(
        message.model_copy(update={"version": "HTTP/1.1?VERSION_SECRET"})
        if message.core.direction == "response"
        else message
        for message in exchange.messages
    )
    tampered = imported_result.model_copy(
        update={"exchanges": (exchange.model_copy(update={"messages": messages}),)}
    )
    result = analyze_semantic_responses(tampered)

    assert result.status == "complete"
    assert result.responses[0].transport.http_version is None
    assert "VERSION_SECRET" not in result.model_dump_json()


def test_semantic_evidence_tracks_current_occurrence_for_shared_response():
    imported_result = imported(
        [
            entry('{"success":true}'),
            entry('{"success":false}'),
        ]
    )
    first, second = imported_result.exchanges
    first_response = next(
        message for message in first.messages if message.core.direction == "response"
    )
    second_response = next(
        message for message in second.messages if message.core.direction == "response"
    )
    shared_core = first_response.core.model_copy(
        update={"occurrence_ids": (first.occurrence_id, second.occurrence_id)}
    )
    exchanges = []
    for exchange in (first, second):
        messages = tuple(
            message.model_copy(update={"core": shared_core})
            if message.core.direction == "response"
            else message
            for message in exchange.messages
        )
        exchanges.append(exchange.model_copy(update={"messages": messages}))

    replaced_ids = {first_response.core.id, second_response.core.id}
    canonical_messages = tuple(
        shared_core if message.id == first_response.core.id else message
        for message in imported_result.case.messages
        if message.id not in replaced_ids or message.id == first_response.core.id
    )
    case = imported_result.case.model_copy(update={"messages": canonical_messages})
    shared_result = imported_result.model_copy(
        update={"case": case, "exchanges": tuple(exchanges)}
    )
    result = analyze_semantic_responses(shared_result)

    assert result.status == "complete"
    assert result.summary.processed_exchanges == 2
    assert len(result.responses) == 2
    assert {item.occurrence_id for item in result.responses} == {
        first.occurrence_id,
        second.occurrence_id,
    }
    assert len({item.id for item in result.responses}) == 2
    assert {item.application_status for item in result.responses} == {
        "explicit_success_flag",
        "explicit_failure_signal",
    }
    evidence = [item for response in result.responses for item in response.evidence]
    assert len(evidence) == 2
    assert {item.occurrence_id for item in evidence} == {
        first.occurrence_id,
        second.occurrence_id,
    }
