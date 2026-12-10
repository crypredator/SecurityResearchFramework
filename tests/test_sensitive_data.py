import base64
import io
import json
import socket

from srf.analyzers.sensitive_data import (
    SensitiveOptions,
    analyze_sensitive_data,
)
from srf.core.validation import ResearchCase
from srf.integrations.http.har import import_artifact
from srf.integrations.http.models import ImportDiagnostic, ImportOptions


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def jwt(payload, *, header=None):
    header_raw = json.dumps(header or {"alg": "none"}).encode("utf-8")
    payload_raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    return f"{b64url(header_raw)}.{b64url(payload_raw)}."


def entry(
    *,
    url="https://api.invalid/api/operation",
    request_headers=None,
    response_headers=None,
    request_cookies=None,
    response_cookies=None,
    params=None,
    request_body=None,
    request_mime=None,
    response_body="",
    response_mime="application/json",
    response_status=200,
    response_include_body=True,
):
    request = {
        "method": "POST",
        "url": url,
        "httpVersion": "HTTP/1.1",
        "headers": list(request_headers or []),
        "cookies": list(request_cookies or []),
        "bodySize": 0,
    }
    if params is not None or request_body is not None:
        post_data = {
            "mimeType": request_mime or "application/x-www-form-urlencoded",
        }
        if params is not None:
            post_data["params"] = list(params)
        if request_body is not None:
            post_data["text"] = request_body
        request["postData"] = post_data

    content = {"size": len(response_body.encode("utf-8")), "mimeType": response_mime}
    if response_include_body:
        content["text"] = response_body
    response = {
        "status": response_status,
        "statusText": "Observed",
        "httpVersion": "HTTP/1.1",
        "headers": list(response_headers or []),
        "cookies": list(response_cookies or []),
        "content": content,
        "bodySize": len(response_body.encode("utf-8")),
        "redirectURL": "",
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
        ResearchCase(case="sensitive-test"),
        io.BytesIO(raw_har(entries)),
        options or ImportOptions(source="synthetic HAR"),
    )


def analyze(entries, options=None, import_options=None):
    return analyze_sensitive_data(
        imported(entries, import_options),
        options or SensitiveOptions(),
    )


def kinds(result):
    return {item.sensitive_kind for item in result.evidence}


def serialized(result):
    return result.model_dump_json()


def test_sensitive_headers_and_known_api_token_formats_are_masked():
    github = "ghp_" + "A" * 36
    google = "AIza" + "B" * 35
    aws = "AKIA" + "C" * 16
    result = analyze(
        [
            entry(
                request_headers=[
                    {"name": "Authorization", "value": "Bearer opaque-private-token"},
                    {"name": "X-API-Key", "value": "synthetic-api-key-value"},
                    {"name": "X-Debug-Token", "value": github},
                    {"name": "X-Cloud", "value": google},
                    {"name": "X-Aws", "value": aws},
                ]
            )
        ]
    )
    output = serialized(result)

    assert result.status == "complete"
    assert {"named_secret_field", "bearer_token", "api_token", "api_key"} <= kinds(
        result
    )
    for value in (
        "opaque-private-token",
        "synthetic-api-key-value",
        github,
        google,
        aws,
    ):
        assert value not in output
    assert all(item.redaction == "[REDACTED]" for item in result.evidence)


def test_jwt_is_recognized_but_never_verified_or_disclosed():
    token = jwt({"sub": "private-user", "role": "admin"})
    result = analyze(
        [entry(request_headers=[{"name": "Authorization", "value": f"Bearer {token}"}])]
    )

    assert "jwt" in kinds(result)
    assert "private-user" not in serialized(result)
    assert "admin" not in serialized(result)
    assert token not in serialized(result)


def test_nested_json_secret_fields_and_duplicate_keys_are_preserved():
    body = '{"account":{"password":"FIRST_PRIVATE","password":"SECOND_PRIVATE"}}'
    result = analyze([entry(response_body=body, response_mime="application/json")])

    password_items = [
        item
        for item in result.evidence
        if item.detector_code == "sensitive_field_name"
        and item.field_name == "password"
    ]
    assert len(password_items) == 2
    assert result.status == "partial"
    assert "duplicate_json_key" in {item.code for item in result.diagnostics}
    assert "FIRST_PRIVATE" not in serialized(result)
    assert "SECOND_PRIVATE" not in serialized(result)


def test_json_pointer_is_safe_and_does_not_disclose_values():
    result = analyze(
        [
            entry(
                response_body='{"user":{"email":"person@example.org"}}',
                response_mime="application/json",
            )
        ]
    )
    email = next(item for item in result.evidence if item.sensitive_kind == "email")

    assert email.json_pointer == "/user/email"
    assert email.source_field == "body"
    assert "person@example.org" not in serialized(result)


def test_pii_and_financial_detectors_validate_formats():
    result = analyze(
        [
            entry(
                response_body=(
                    "Contact alice@example.org or +7 (921) 555-12-34. "
                    "Card 4111 1111 1111 1111 IBAN GB82WEST12345698765432"
                ),
                response_mime="text/plain",
            )
        ]
    )

    assert {"email", "phone", "payment_card", "iban"} <= kinds(result)
    assert "alice@example.org" not in serialized(result)
    assert "4111 1111 1111 1111" not in serialized(result)
    assert "GB82WEST12345698765432" not in serialized(result)


def test_invalid_card_number_is_not_reported_by_luhn_detector():
    result = analyze(
        [
            entry(
                response_body="reference 1234 5678 9012 3456",
                response_mime="text/plain",
            )
        ]
    )

    assert "payment_card" not in kinds(result)


def test_named_pii_fields_are_detected_without_echoing_values():
    result = analyze(
        [
            entry(
                response_body=(
                    '{"first_name":"Alice","last_name":"Example",'
                    '"birth_date":"1990-01-01","passport_number":"AB1234567"}'
                ),
                response_mime="application/json",
            )
        ]
    )

    assert (
        sum(
            item.sensitive_kind == "named_personal_data_field"
            for item in result.evidence
        )
        == 4
    )
    for value in ("Alice", "Example", "1990-01-01", "AB1234567"):
        assert value not in serialized(result)


def test_private_key_pem_material_is_detected_without_outputting_key():
    pem = (
        "-----BEGIN PRIVATE KEY-----\n"
        "SYNTHETIC_PRIVATE_KEY_MATERIAL\n"
        "-----END PRIVATE KEY-----"
    )
    result = analyze([entry(response_body=pem, response_mime="text/plain")])

    assert "private_key" in kinds(result)
    assert "SYNTHETIC_PRIVATE_KEY_MATERIAL" not in serialized(result)
    assert "-----BEGIN PRIVATE KEY-----" not in serialized(result)


def test_url_userinfo_query_and_fragment_secrets_are_detected():
    result = analyze(
        [
            entry(
                url=(
                    "https://private-user:private-pass@api.invalid/path"
                    "?access_token=QUERY_PRIVATE&email=alice%40example.org"
                    "#refresh_token=FRAGMENT_PRIVATE"
                )
            )
        ]
    )
    output = serialized(result)

    assert "url_credential" in kinds(result)
    assert any(item.source_field == "url.query" for item in result.evidence)
    assert any(item.source_field == "url.fragment" for item in result.evidence)
    for value in (
        "private-user",
        "private-pass",
        "QUERY_PRIVATE",
        "alice@example.org",
        "FRAGMENT_PRIVATE",
    ):
        assert value not in output
    assert "api.invalid" not in output


def test_request_and_response_cookies_are_scanned_without_values():
    result = analyze(
        [
            entry(
                request_cookies=[
                    {"name": "SESSIONID", "value": "SESSION_PRIVATE"},
                    {"name": "preference", "value": "ordinary"},
                ],
                response_cookies=[
                    {"name": "access_token", "value": "COOKIE_TOKEN_PRIVATE"}
                ],
            )
        ]
    )

    assert "named_secret_field" in kinds(result)
    assert "SESSION_PRIVATE" not in serialized(result)
    assert "COOKIE_TOKEN_PRIVATE" not in serialized(result)


def test_har_form_parameters_and_request_body_are_scanned():
    result = analyze(
        [
            entry(
                params=[
                    {"name": "password", "value": "FORM_PASSWORD_PRIVATE"},
                    {"name": "email", "value": "form@example.org"},
                ],
                request_body='{"client_secret":"BODY_SECRET_PRIVATE"}',
                request_mime="application/json",
            )
        ]
    )

    assert any(item.source_field == "form" for item in result.evidence)
    assert any(item.source_field == "body" for item in result.evidence)
    for value in ("FORM_PASSWORD_PRIVATE", "form@example.org", "BODY_SECRET_PRIVATE"):
        assert value not in serialized(result)


def test_plain_text_named_secret_assignment_is_detected():
    result = analyze(
        [
            entry(
                response_body="configuration: api_key=PLAINTEXT_SECRET_VALUE",
                response_mime="text/plain",
            )
        ]
    )

    assert "named_secret" in kinds(result)
    assert "PLAINTEXT_SECRET_VALUE" not in serialized(result)


def test_invalid_json_falls_back_to_bounded_pattern_scan():
    result = analyze(
        [
            entry(
                response_body='{"unfinished": "api_key=INVALID_JSON_SECRET',
                response_mime="application/json",
            )
        ]
    )

    assert result.status == "partial"
    assert "json_parse_error" in {item.code for item in result.diagnostics}
    assert "named_secret" in kinds(result)
    assert "INVALID_JSON_SECRET" not in serialized(result)


def test_binary_and_unsupported_body_is_not_decoded_as_text():
    result = analyze(
        [
            entry(
                response_body="BINARY_SECRET_SHOULD_NOT_BE_SCANNED",
                response_mime="application/octet-stream",
            )
        ]
    )

    assert not result.evidence
    assert result.status == "partial"
    assert "body_media_type_unsupported" in {item.code for item in result.diagnostics}


def test_truncated_body_is_not_scanned():
    import_options = ImportOptions(
        source="synthetic HAR",
        max_body=8,
    )
    result = analyze(
        [
            entry(
                response_body="password=TRUNCATED_SECRET_VALUE",
                response_mime="text/plain",
            )
        ],
        import_options=import_options,
    )

    assert result.status == "partial"
    assert not result.evidence
    assert "body_truncated" in {item.code for item in result.diagnostics}


def test_candidate_and_exchange_limits_produce_partial_results():
    candidate = analyze(
        [
            entry(
                request_headers=[
                    {"name": "X-API-Key", "value": "THIS_VALUE_IS_TOO_LONG"}
                ]
            )
        ],
        SensitiveOptions(max_candidate_bytes=8),
    )
    limited = analyze(
        [entry(), entry()],
        SensitiveOptions(max_exchanges=1),
    )

    assert candidate.status == "partial"
    assert "candidate_value_limit" in {item.code for item in candidate.diagnostics}
    assert limited.status == "partial"
    assert "exchange_limit" in {item.code for item in limited.diagnostics}


def test_provenance_mismatch_skips_exchange():
    imported_result = imported([entry(response_body='{"password":"PRIVATE"}')])
    bad_exchange = imported_result.exchanges[0].model_copy(
        update={"occurrence_id": "0" * 64}
    )
    tampered = imported_result.model_copy(update={"exchanges": (bad_exchange,)})
    result = analyze_sensitive_data(tampered)

    assert result.status == "partial"
    assert not result.evidence
    assert "exchange_provenance_mismatch" in {item.code for item in result.diagnostics}


def test_missing_receipt_fails_closed():
    imported_result = imported([entry()])
    tampered = imported_result.model_copy(update={"receipt": None})
    result = analyze_sensitive_data(tampered)

    assert result.status == "failed"
    assert not result.evidence
    assert "receipt_provenance_mismatch" in {item.code for item in result.diagnostics}


def test_output_is_deterministic_and_contains_no_raw_values_or_hashes():
    token = "ghp_" + "Z" * 36
    imported_result = imported(
        [
            entry(
                request_headers=[{"name": "X-GitHub-Token", "value": token}],
                response_body='{"email":"secret.person@example.org"}',
            )
        ]
    )
    first = analyze_sensitive_data(imported_result)
    second = analyze_sensitive_data(imported_result)

    assert first.model_dump_json() == second.model_dump_json()
    assert token not in serialized(first)
    assert "secret.person@example.org" not in serialized(first)
    assert "start_offset" in serialized(first)
    assert all(len(item.id) == 64 for item in first.evidence)


def test_unknown_generic_identifier_and_invalid_iban_are_not_reported():
    result = analyze(
        [
            entry(
                response_body=(
                    '{"id":"12345678901234567890","reference":"DE00000000000000000000"}'
                ),
                response_mime="application/json",
            )
        ]
    )

    assert not result.evidence


def test_ip_address_is_only_classified_under_explicit_ip_field_name():
    result = analyze(
        [
            entry(
                response_body='{"ip_address":"192.0.2.10","note":"192.0.2.11"}',
                response_mime="application/json",
            )
        ]
    )

    ip_items = [item for item in result.evidence if item.sensitive_kind == "ip_address"]
    assert len(ip_items) == 1
    assert ip_items[0].json_pointer == "/ip_address"


def test_response_header_secrets_are_detected():
    result = analyze(
        [
            entry(
                response_headers=[
                    {
                        "name": "Set-Cookie",
                        "value": "SESSIONID=RESPONSE_SESSION_PRIVATE; HttpOnly",
                    },
                    {"name": "X-API-Key", "value": "RESPONSE_HEADER_SECRET"},
                ]
            )
        ]
    )

    assert result.status == "complete"
    assert "RESPONSE_SESSION_PRIVATE" not in serialized(result)
    assert "RESPONSE_HEADER_SECRET" not in serialized(result)
    assert any(item.source_field == "cookie" for item in result.evidence)
    assert any(item.source_field == "header" for item in result.evidence)


def test_sensitive_analyzer_does_not_mutate_research_case():
    imported_result = imported(
        [
            entry(
                request_headers=[
                    {"name": "Authorization", "value": "Bearer MUTATION_PRIVATE"}
                ]
            )
        ]
    )
    before = imported_result.case.model_dump(mode="python")
    analyze_sensitive_data(imported_result)

    assert imported_result.case.model_dump(mode="python") == before
    assert "MUTATION_PRIVATE" not in serialized(analyze_sensitive_data(imported_result))


def test_phone_like_dates_are_not_reported_without_phone_context():
    result = analyze(
        [
            entry(
                response_body="Observed event timestamp: 2026-12-02 21:54:00",
                response_mime="text/plain",
            )
        ]
    )

    assert "phone" not in kinds(result)


def test_numeric_secret_field_is_detected_without_returning_value():
    result = analyze(
        [
            entry(
                response_body='{"credentials":{"password":123456,"cvv":123}}',
                response_mime="application/json",
            )
        ]
    )

    assert (
        sum(item.detector_code == "sensitive_field_name" for item in result.evidence)
        == 2
    )
    assert "123456" not in serialized(result)
    assert '"123"' not in serialized(result)


def test_query_and_form_parameter_budget_is_combined():
    result = analyze(
        [
            entry(
                url=(
                    "https://api.invalid/action?password=QUERY_PRIVATE"
                    "&password=QUERY_PRIVATE_2&password=QUERY_PRIVATE_3"
                ),
                params=[
                    {"name": "password", "value": "FORM_PRIVATE_1"},
                    {"name": "password", "value": "FORM_PRIVATE_2"},
                ],
            )
        ],
        SensitiveOptions(max_parameters_per_message=4),
    )

    query_items = [item for item in result.evidence if item.source_field == "url.query"]
    form_items = [item for item in result.evidence if item.source_field == "form"]
    assert len(query_items) == 3
    assert len(form_items) == 1
    assert result.status == "partial"
    assert "form_parameter_limit" in {item.code for item in result.diagnostics}
    for value in (
        "QUERY_PRIVATE",
        "QUERY_PRIVATE_2",
        "QUERY_PRIVATE_3",
        "FORM_PRIVATE_1",
        "FORM_PRIVATE_2",
    ):
        assert value not in serialized(result)


def test_large_text_body_is_scanned_with_body_budget_not_candidate_budget():
    token = "ghp_" + "Q" * 36
    body = "A" * 100 + " token=" + token + " " + "B" * 100
    result = analyze(
        [entry(response_body=body, response_mime="text/plain")],
        SensitiveOptions(max_candidate_bytes=32, max_body_bytes=1024),
    )

    assert "api_token" in kinds(result)
    assert token not in serialized(result)
    assert result.status == "complete"


def test_decoded_body_with_unsupported_charset_is_not_guessed():
    har_entry = entry(
        response_body="password=CHARSET_SECRET",
        response_mime="text/plain; charset=unknown-legacy",
    )
    content = har_entry["response"]["content"]
    content["text"] = base64.b64encode(b"password=CHARSET_SECRET").decode("ascii")
    content["encoding"] = "base64"
    result = analyze_sensitive_data(imported([har_entry]))

    assert result.status == "partial"
    assert not result.evidence
    assert "body_charset_unsupported" in {item.code for item in result.diagnostics}
    assert "CHARSET_SECRET" not in serialized(result)


def test_oversize_named_secret_still_emits_safe_field_evidence():
    oversized = "S" * 100
    result = analyze(
        [
            entry(
                response_body=json.dumps({"password": oversized}),
                response_mime="application/json",
            )
        ],
        SensitiveOptions(max_candidate_bytes=16),
    )

    assert any(item.field_name == "password" for item in result.evidence)
    assert result.status == "partial"
    assert "candidate_value_limit" in {item.code for item in result.diagnostics}
    assert oversized not in serialized(result)


def test_sensitive_analysis_performs_no_network_io(monkeypatch):
    def blocked(*args, **kwargs):
        raise AssertionError("network access is forbidden")

    monkeypatch.setattr(socket, "create_connection", blocked)
    monkeypatch.setattr(socket, "getaddrinfo", blocked)
    monkeypatch.setattr(socket.socket, "connect", blocked)
    monkeypatch.setattr(socket.socket, "connect_ex", blocked)
    result = analyze(
        [
            entry(
                response_body='{"password":"OFFLINE_SECRET"}',
                response_mime="application/json",
            )
        ]
    )

    assert result.status == "complete"
    assert "OFFLINE_SECRET" not in serialized(result)


def test_csrf_headers_are_classified_as_credentials():
    result = analyze(
        [
            entry(
                request_headers=[
                    {"name": "X-CSRF-Token", "value": "CSRF_TOKEN_PRIVATE"},
                    {"name": "X-XSRF-Token", "value": "XSRF_TOKEN_PRIVATE"},
                ]
            )
        ]
    )

    assert (
        sum(item.detector_code == "sensitive_field_name" for item in result.evidence)
        == 2
    )
    assert "CSRF_TOKEN_PRIVATE" not in serialized(result)
    assert "XSRF_TOKEN_PRIVATE" not in serialized(result)


def test_percent_encoded_pii_in_url_path_is_detected():
    result = analyze([entry(url="https://api.invalid/users/alice%40example.org")])

    assert any(
        item.source_field == "url.path" and item.sensitive_kind == "email"
        for item in result.evidence
    )
    assert "alice@example.org" not in serialized(result)


def test_text_body_with_unsupported_charset_is_not_scanned():
    result = analyze(
        [
            entry(
                response_body='{"password":"CHARSET_SECRET"}',
                response_mime="text/plain; charset=unknown-legacy",
            )
        ]
    )

    assert result.status == "partial"
    assert not result.evidence
    assert "body_charset_unsupported" in {item.code for item in result.diagnostics}
    assert "CHARSET_SECRET" not in serialized(result)


def test_conflicting_body_charsets_are_not_scanned():
    result = analyze(
        [
            entry(
                response_headers=[
                    {
                        "name": "Content-Type",
                        "value": "text/plain; charset=utf-8",
                    }
                ],
                response_body="password=CHARSET_CONFLICT_SECRET",
                response_mime="text/plain; charset=windows-1251",
            )
        ]
    )

    assert result.status == "partial"
    assert not result.evidence
    assert "content_type_charset_conflict" in {item.code for item in result.diagnostics}
    assert "CHARSET_CONFLICT_SECRET" not in serialized(result)


def test_total_candidate_byte_budget_is_enforced():
    token = "ghp_" + "T" * 36
    result = analyze(
        [
            entry(
                request_headers=[
                    {"name": "X-Noise", "value": "N" * 16},
                    {"name": "X-API-Key", "value": token},
                ]
            )
        ],
        SensitiveOptions(max_total_candidate_bytes=16),
    )

    assert result.status == "partial"
    assert any(
        item.detector_code == "sensitive_field_name" and item.field_name == "x-api-key"
        for item in result.evidence
    )
    assert "api_token" not in kinds(result)
    assert "total_candidate_limit" in {item.code for item in result.diagnostics}
    assert token not in serialized(result)


def test_url_and_path_segment_limits_are_explicit():
    long_url = analyze(
        [entry(url="https://api.invalid/" + "A" * 200)],
        SensitiveOptions(max_url_bytes=64),
    )
    many_segments = analyze(
        [
            entry(
                url="https://api.invalid/" + "/".join(f"segment{i}" for i in range(12))
            )
        ],
        SensitiveOptions(max_path_segments=4),
    )

    assert long_url.status == "partial"
    assert "url_limit" in {item.code for item in long_url.diagnostics}
    assert many_segments.status == "partial"
    assert "url_path_segment_limit" in {item.code for item in many_segments.diagnostics}


def test_cookie_header_parsing_obeys_combined_cookie_limit():
    result = analyze(
        [
            entry(
                request_headers=[
                    {
                        "name": "Cookie",
                        "value": (
                            "session=COOKIE_ONE_PRIVATE; "
                            "access_token=COOKIE_TWO_PRIVATE; "
                            "refresh_token=COOKIE_THREE_PRIVATE"
                        ),
                    }
                ]
            )
        ],
        SensitiveOptions(max_cookies_per_message=2),
    )

    assert result.status == "partial"
    assert "cookie_limit" in {item.code for item in result.diagnostics}
    assert "COOKIE_ONE_PRIVATE" not in serialized(result)
    assert "COOKIE_TWO_PRIVATE" not in serialized(result)
    assert "COOKIE_THREE_PRIVATE" not in serialized(result)
    assert sum(item.source_field == "cookie" for item in result.evidence) == 2


def test_mismatched_private_key_pem_markers_are_not_reported():
    pem = (
        "-----BEGIN RSA PRIVATE KEY-----\\n"
        "SYNTHETIC_PRIVATE_KEY_MATERIAL\\n"
        "-----END PRIVATE KEY-----"
    )
    result = analyze([entry(response_body=pem, response_mime="text/plain")])

    assert "private_key" not in kinds(result)
    assert "SYNTHETIC_PRIVATE_KEY_MATERIAL" not in serialized(result)


def test_import_diagnostic_text_is_allowlisted_before_output():
    imported_result = imported([entry()])
    tampered = imported_result.model_copy(
        update={
            "diagnostics": (
                ImportDiagnostic(
                    code="RAW_IMPORT_SECRET_VALUE",
                    stage="SECRET_EXCEPTION_TEXT",
                    position=0,
                ),
            )
        }
    )
    result = analyze_sensitive_data(tampered)
    output = serialized(result)

    assert result.status == "partial"
    assert "RAW_IMPORT_SECRET_VALUE" not in output
    assert "SECRET_EXCEPTION_TEXT" not in output
    assert result.diagnostics[0].code == "import_diagnostic"
    assert result.diagnostics[0].stage == "import"


def test_tampered_message_selector_is_never_returned():
    imported_result = imported(
        [
            entry(
                request_headers=[
                    {"name": "X-API-Key", "value": "SELECTOR_SECRET_VALUE"}
                ]
            )
        ]
    )
    exchange = imported_result.exchanges[0]
    messages = tuple(
        message.model_copy(update={"selector": "/log/entries/0/SELECTOR_SECRET_VALUE"})
        if message.core.direction == "request"
        else message
        for message in exchange.messages
    )
    tampered = imported_result.model_copy(
        update={"exchanges": (exchange.model_copy(update={"messages": messages}),)}
    )
    result = analyze_sensitive_data(tampered)

    assert result.status == "partial"
    assert not result.evidence
    assert "message_selector_mismatch" in {item.code for item in result.diagnostics}
    assert "SELECTOR_SECRET_VALUE" not in serialized(result)
    assert result.summary.skipped_exchanges == 1


def test_evidence_tracks_the_exchange_occurrence_when_message_is_shared():
    imported_result = imported(
        [
            entry(
                request_headers=[{"name": "X-API-Key", "value": "SHARED_TOKEN_PRIVATE"}]
            ),
            entry(
                request_headers=[{"name": "X-API-Key", "value": "SHARED_TOKEN_PRIVATE"}]
            ),
        ]
    )
    first, second = imported_result.exchanges
    first_request = next(
        message for message in first.messages if message.core.direction == "request"
    )
    second_request = next(
        message for message in second.messages if message.core.direction == "request"
    )
    shared_core = first_request.core.model_copy(
        update={"occurrence_ids": (first.occurrence_id, second.occurrence_id)}
    )
    exchanges = []
    for exchange in (first, second):
        messages = tuple(
            message.model_copy(update={"core": shared_core})
            if message.core.direction == "request"
            else message
            for message in exchange.messages
        )
        exchanges.append(exchange.model_copy(update={"messages": messages}))

    replaced_ids = {first_request.core.id, second_request.core.id}
    canonical_messages = tuple(
        shared_core if message.id == first_request.core.id else message
        for message in imported_result.case.messages
        if message.id not in replaced_ids or message.id == first_request.core.id
    )
    case = imported_result.case.model_copy(update={"messages": canonical_messages})
    shared_result = imported_result.model_copy(
        update={"case": case, "exchanges": tuple(exchanges)}
    )
    result = analyze_sensitive_data(shared_result)
    evidence = [
        item for item in result.evidence if item.detector_code == "sensitive_field_name"
    ]

    assert result.status == "complete"
    assert result.summary.processed_exchanges == 2
    assert len(evidence) == 2
    assert {item.occurrence_id for item in evidence} == {
        first.occurrence_id,
        second.occurrence_id,
    }
    assert len({item.id for item in evidence}) == 2
    assert "SHARED_TOKEN_PRIVATE" not in serialized(result)


def test_sensitive_looking_parameter_names_are_not_echoed():
    token_name = "ghp_" + "N" * 36
    result = analyze(
        [
            entry(
                url=(
                    "https://api.invalid/action?" + token_name + "=alice%40example.org"
                )
            )
        ]
    )

    assert token_name not in serialized(result)
    email = next(item for item in result.evidence if item.sensitive_kind == "email")
    assert email.field_name == "field"


def test_secret_assignment_requires_a_field_name_boundary():
    result = analyze(
        [
            entry(
                response_body="notpassword=ORDINARY_REFERENCE_VALUE",
                response_mime="text/plain",
            )
        ]
    )

    assert "named_secret" not in kinds(result)
    assert not result.evidence


def test_header_and_structured_cookie_ordinals_do_not_collide():
    result = analyze(
        [
            entry(
                request_headers=[
                    {
                        "name": "Cookie",
                        "value": (
                            "session=HEADER_SESSION_SECRET; "
                            "access_token=HEADER_TOKEN_SECRET"
                        ),
                    }
                ],
                request_cookies=[
                    {"name": "other", "value": "ordinary"},
                    {"name": "access_token", "value": "STRUCTURED_TOKEN_SECRET"},
                ],
            )
        ]
    )
    cookie_evidence = [
        item for item in result.evidence if item.source_field == "cookie"
    ]

    assert len(cookie_evidence) == 3
    assert len({item.ordinal for item in cookie_evidence}) == 3
    for value in (
        "HEADER_SESSION_SECRET",
        "HEADER_TOKEN_SECRET",
        "STRUCTURED_TOKEN_SECRET",
    ):
        assert value not in serialized(result)


def test_unavailable_body_is_partial_but_omitted_body_is_expected():
    unavailable_entry = entry(
        response_body="BODY_UNAVAILABLE",
        response_mime="application/json",
        response_include_body=False,
    )
    unavailable = analyze([unavailable_entry])
    omitted = analyze([entry()])

    assert unavailable.status == "partial"
    assert "body_unavailable" in {item.code for item in unavailable.diagnostics}
    assert omitted.status == "complete"
    assert not omitted.evidence


def test_oversized_pem_and_jwt_candidates_are_partial_not_silent():
    pem = (
        "-----BEGIN PRIVATE KEY-----\\n" + "P" * 17_000 + "\\n-----END PRIVATE KEY-----"
    )
    jwt_header = b64url(b'{"alg":"none"}')
    oversized_jwt = f"{jwt_header}.{'A' * 12_001}.{'S' * 8}"
    pem_result = analyze([entry(response_body=pem, response_mime="text/plain")])
    jwt_result = analyze(
        [entry(response_body=oversized_jwt, response_mime="text/plain")]
    )

    assert pem_result.status == "partial"
    assert "pem_candidate_limit" in {item.code for item in pem_result.diagnostics}
    assert "private_key" not in kinds(pem_result)
    assert jwt_result.status == "partial"
    assert "jwt_candidate_limit" in {item.code for item in jwt_result.diagnostics}
    assert "jwt" not in kinds(jwt_result)
    assert "P" * 17_000 not in serialized(pem_result)
    assert oversized_jwt not in serialized(jwt_result)


def test_percent_encoded_pii_in_raw_url_fragment_is_detected():
    result = analyze([entry(url="https://api.invalid/action#alice%40example.org")])

    assert any(
        item.source_field == "url.fragment" and item.sensitive_kind == "email"
        for item in result.evidence
    )
    assert "alice@example.org" not in serialized(result)


def test_named_secret_assignment_in_url_path_is_detected():
    result = analyze(
        [entry(url="https://api.invalid/action/password=PATH_SECRET_PRIVATE")]
    )

    assert "named_secret" in kinds(result)
    assert "PATH_SECRET_PRIVATE" not in serialized(result)


def test_percent_encoded_pii_and_secret_assignment_in_raw_query_are_detected():
    pii = analyze([entry(url="https://api.invalid/action?alice%40example.org")])
    secret = analyze(
        [entry(url="https://api.invalid/action?access_token%3DQUERY_RAW_PRIVATE")]
    )

    assert any(item.sensitive_kind == "email" for item in pii.evidence)
    assert "alice@example.org" not in serialized(pii)
    assert "named_secret" in kinds(secret)
    assert "QUERY_RAW_PRIVATE" not in serialized(secret)


def test_raw_fragment_obeys_combined_parameter_budget():
    result = analyze(
        [
            entry(
                url=("https://api.invalid/action?first=value#alice%40example.org"),
                params=[{"name": "password", "value": "FORM_SHOULD_BE_SKIPPED"}],
            )
        ],
        SensitiveOptions(max_parameters_per_message=1),
    )

    assert result.status == "partial"
    assert "url_parameter_limit" in {item.code for item in result.diagnostics}
    assert "alice@example.org" not in serialized(result)
    assert "FORM_SHOULD_BE_SKIPPED" not in serialized(result)
    assert not any(item.sensitive_kind == "email" for item in result.evidence)


def test_named_pii_financial_and_valid_ip_assignments_in_text_are_detected():
    source = imported(
        [
            entry(
                response_body=(
                    "first_name=Alice cvv=123 "
                    "ip_address=192.0.2.10 invalid_ip_address=999.999.999.999"
                ),
                response_mime="text/plain",
            )
        ]
    )
    result = analyze_sensitive_data(source, SensitiveOptions())

    assert "named_personal_data_field" in kinds(result)
    assert "financial_value_assignment" in kinds(result)
    assert "ip_address" in kinds(result)
    assert "phone" not in kinds(result)
    assert sum(item.sensitive_kind == "ip_address" for item in result.evidence) == 1
    for value in ("Alice", "192.0.2.10", "999.999.999.999"):
        assert value not in serialized(result)

    # A generated receipt digest can coincidentally contain the three digits.
    # Exempt only the exact independently obtained receipt ID, not arbitrary
    # hashes, selectors, evidence fields or diagnostic text.
    projection = json.loads(serialized(result))
    assert projection.pop("source_receipt_id") == source.receipt.id
    assert len(source.receipt.id) == 64
    assert all(c in "0123456789abcdef" for c in source.receipt.id)
    assert "123" not in json.dumps(projection)
