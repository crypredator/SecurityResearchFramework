import base64
import io
import json
import socket

import pytest

from srf.analyzers.identity_authorization import (
    IdentityOptions,
    analyze_identity_authorization,
)
from srf.core.validation import ResearchCase
from srf.integrations.http.har import import_artifact
from srf.integrations.http.models import ImportOptions


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def jwt(payload, *, header=None, raw_payload=None):
    header_raw = json.dumps(header or {"alg": "none"}).encode("utf-8")
    payload_raw = (
        raw_payload
        if raw_payload is not None
        else json.dumps(payload, separators=(",", ":")).encode("utf-8")
    )
    return f"{b64url(header_raw)}.{b64url(payload_raw)}."


def entry(
    *,
    url="https://api.invalid/api/operation",
    headers=None,
    cookies=None,
    params=None,
    status=200,
):
    request = {
        "method": "GET",
        "url": url,
        "httpVersion": "HTTP/1.1",
        "headers": list(headers or []),
        "cookies": list(cookies or []),
        "bodySize": 0,
    }
    if params is not None:
        request["postData"] = {
            "mimeType": "application/x-www-form-urlencoded",
            "params": list(params),
        }
    response = {
        "status": status,
        "statusText": "Observed",
        "httpVersion": "HTTP/1.1",
        "headers": [],
        "content": {"size": 0, "mimeType": "application/json", "text": ""},
        "bodySize": 0,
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
        ResearchCase(case="identity-test"),
        io.BytesIO(raw_har(entries)),
        options or ImportOptions(source="synthetic HAR"),
    )


def analyze(entries, options=None, import_options=None):
    return analyze_identity_authorization(
        imported(entries, import_options), options or IdentityOptions()
    )


def roles_of(group, analysis):
    signals = {item.id: item for item in analysis.signals}
    return {signals[item].semantic_role for item in group.member_signal_ids}


def test_jwt_subject_equal_to_user_path_is_only_a_candidate_relation():
    token = jwt({"sub": "99999999999999999999", "role": "admin"})
    result = analyze(
        [
            entry(
                url="https://api.invalid/api/users/99999999999999999999",
                headers=[{"name": "Authorization", "value": f"Bearer {token}"}],
            )
        ]
    )
    serialized = result.model_dump_json()

    assert result.status == "complete"
    assert result.requests[0].authorization_schemes == ("bearer",)
    assert result.requests[0].authentication_status == "unknown"
    assert result.requests[0].authorization_status == "unknown"
    assert {item.semantic_role for item in result.signals} == {
        "credential",
        "subject",
        "role",
        "user_reference",
    }
    assert len(result.equality_groups) == 1
    assert roles_of(result.equality_groups[0], result) == {
        "subject",
        "user_reference",
    }
    assert result.candidate_relations[0].relation == "subject_equals_user_reference"
    assert (
        result.candidate_relations[0].interpretation
        == "value_equality_only_not_ownership"
    )
    assert "99999999999999999999" not in serialized
    assert token not in serialized
    assert "admin" not in serialized


def test_http_status_and_role_claim_do_not_establish_authentication_or_authorization():
    token = jwt({"sub": "user-1", "roles": ["admin", "billing"]})
    result = analyze(
        [
            entry(
                headers=[{"name": "Authorization", "value": f"Bearer {token}"}],
                status=403,
            )
        ]
    )
    profile = result.requests[0]

    assert profile.authentication_status == "unknown"
    assert profile.authorization_status == "unknown"
    assert {item.semantic_role for item in result.signals} >= {"subject", "role"}
    assert "admin" not in result.model_dump_json()
    assert "billing" not in result.model_dump_json()


def test_identity_headers_are_assertions_and_values_are_not_returned():
    result = analyze(
        [
            entry(
                headers=[
                    {"name": "X-User-ID", "value": "alice-private"},
                    {"name": "X-Tenant-ID", "value": "tenant-private"},
                    {"name": "X-Role", "value": "superuser-private"},
                ]
            )
        ]
    )

    assert {item.semantic_role for item in result.signals} == {
        "subject",
        "tenant",
        "role",
    }
    assert all(
        item.trust_label == "request_header_assertion" for item in result.signals
    )
    serialized = result.model_dump_json()
    for secret in ("alice-private", "tenant-private", "superuser-private"):
        assert secret not in serialized


def test_query_and_form_parameters_create_only_allowlisted_hints():
    result = analyze(
        [
            entry(
                url=(
                    "https://api.invalid/action?user_id=alice-private"
                    "&resource_id=order-private&access_token=TOKEN_PRIVATE"
                    "&id=generic-private"
                ),
                params=[
                    {"name": "tenant_id", "value": "tenant-private"},
                    {"name": "password", "value": "PASSWORD_PRIVATE"},
                ],
            )
        ]
    )

    assert {item.semantic_role for item in result.signals} == {
        "user_reference",
        "resource_reference",
        "tenant_reference",
    }
    serialized = result.model_dump_json()
    for secret in (
        "alice-private",
        "order-private",
        "TOKEN_PRIVATE",
        "generic-private",
        "tenant-private",
        "PASSWORD_PRIVATE",
    ):
        assert secret not in serialized


def test_subject_header_equals_query_user_reference_without_disclosing_value():
    result = analyze(
        [
            entry(
                url="https://api.invalid/action?user_id=shared-private-value",
                headers=[{"name": "X-User-ID", "value": "shared-private-value"}],
            )
        ]
    )

    assert len(result.equality_groups) == 1
    assert roles_of(result.equality_groups[0], result) == {
        "subject",
        "user_reference",
    }
    assert result.candidate_relations[0].relation == "subject_equals_user_reference"
    assert "shared-private-value" not in result.model_dump_json()


def test_path_candidates_require_allowlisted_collection_and_strict_id_shape():
    result = analyze(
        [
            entry(
                url=(
                    "https://api.invalid/api/users/99999999999999999999/orders/"
                    "550e8400-e29b-41d4-a716-446655440000/"
                    "version/7/slug/abc"
                )
            )
        ]
    )

    path_signals = [
        item for item in result.signals if item.source_field == "url.path_segment"
    ]
    assert [(item.collection_name, item.semantic_role) for item in path_signals] == [
        ("users", "user_reference"),
        ("orders", "resource_reference"),
    ]
    assert "99999999999999999999" not in result.model_dump_json()
    assert "550e8400" not in result.model_dump_json()


def test_subject_equal_to_resource_path_is_not_reported_as_bola():
    token = jwt({"sub": "700"})
    result = analyze(
        [
            entry(
                url="https://api.invalid/api/orders/700",
                headers=[{"name": "Authorization", "value": f"Bearer {token}"}],
            )
        ]
    )

    assert len(result.candidate_relations) == 1
    relation = result.candidate_relations[0]
    assert relation.relation == "subject_equals_resource_reference"
    assert relation.interpretation == "value_equality_only_not_ownership"
    assert not hasattr(result, "findings")
    assert result.requests[0].authorization_status == "unknown"


def test_integer_and_string_values_are_not_coerced_for_equality():
    token = jwt({"sub": 42})
    result = analyze(
        [
            entry(
                url="https://api.invalid/api/users/42",
                headers=[{"name": "Authorization", "value": f"Bearer {token}"}],
            )
        ]
    )

    assert not result.equality_groups
    assert not result.candidate_relations
    assert {item.value_type for item in result.signals} == {"integer", "string"}


def test_jwt_claims_are_unverified_even_for_alg_none_token():
    token = jwt({"sub": "not-verified"}, header={"alg": "none"})
    result = analyze(
        [entry(headers=[{"name": "Authorization", "value": f"Bearer {token}"}])]
    )
    claims = [item for item in result.signals if item.source_field == "jwt.claim"]

    assert claims
    assert all(item.trust_label == "unverified_jwt_claim" for item in claims)
    assert all(item.semantic_role != "credential" for item in claims)
    assert "not-verified" not in result.model_dump_json()


def test_opaque_bearer_credential_reuse_is_detected_without_token_output():
    credential = "OPAQUE_PRIVATE_BEARER_CREDENTIAL"
    result = analyze(
        [
            entry(headers=[{"name": "Authorization", "value": f"Bearer {credential}"}]),
            entry(headers=[{"name": "Authorization", "value": f"Bearer {credential}"}]),
        ]
    )

    groups = [
        group
        for group in result.equality_groups
        if "credential" in group.semantic_roles
    ]
    assert len(groups) == 1
    assert len(groups[0].member_signal_ids) == 2
    assert not result.candidate_relations
    assert credential not in result.model_dump_json()


def test_session_cookie_values_correlate_only_with_same_cookie_name():
    result = analyze(
        [
            entry(
                cookies=[
                    {"name": "SESSIONID", "value": "COOKIE_SECRET_A"},
                    {"name": "other", "value": "COOKIE_SECRET_B"},
                ]
            ),
            entry(cookies=[{"name": "SESSIONID", "value": "COOKIE_SECRET_A"}]),
            entry(cookies=[{"name": "JSESSIONID", "value": "COOKIE_SECRET_A"}]),
        ]
    )

    session_groups = [
        group for group in result.equality_groups if "session" in group.semantic_roles
    ]
    assert len(session_groups) == 1
    assert len(session_groups[0].member_signal_ids) == 2
    assert "COOKIE_SECRET_A" not in result.model_dump_json()
    assert "COOKIE_SECRET_B" not in result.model_dump_json()


def test_jwt_in_authorization_and_cookie_has_distinct_source_identity():
    token = jwt({"sub": "same-subject-private"})
    result = analyze(
        [
            entry(
                headers=[{"name": "Authorization", "value": f"Bearer {token}"}],
                cookies=[{"name": "access_token", "value": token}],
            )
        ]
    )
    claims = [item for item in result.signals if item.source_field == "jwt.claim"]

    assert len(claims) == 2
    assert len({item.id for item in claims}) == 2
    assert {item.source_namespace for item in claims} == {
        "authorization.bearer",
        "cookie.access_token",
    }
    assert "same-subject-private" not in result.model_dump_json()
    assert token not in result.model_dump_json()


def test_duplicate_jwt_claim_keys_fail_closed_without_exposing_payload():
    raw_payload = b'{"sub":"DUPLICATE_SECRET","sub":"OTHER_SECRET"}'
    token = jwt({}, raw_payload=raw_payload)
    result = analyze(
        [entry(headers=[{"name": "Authorization", "value": f"Bearer {token}"}])]
    )

    assert not [item for item in result.signals if item.source_field == "jwt.claim"]
    assert "jwt_payload_duplicate_key" in {item.code for item in result.diagnostics}
    serialized = result.model_dump_json()
    assert "DUPLICATE_SECRET" not in serialized
    assert "OTHER_SECRET" not in serialized
    assert token not in serialized


@pytest.mark.parametrize(
    "token",
    [
        "a.!invalid!.c",
        "a.b.c.extra",
        "a..c",
        "a." + ("A" * 20000) + ".c",
    ],
)
def test_malformed_or_oversized_jwt_does_not_create_claim_signals(token):
    result = analyze(
        [entry(headers=[{"name": "Authorization", "value": f"Bearer {token}"}])]
    )

    assert not [item for item in result.signals if item.source_field == "jwt.claim"]
    assert any(
        item.code.startswith(("jwt_", "credential_")) for item in result.diagnostics
    )
    assert token not in result.model_dump_json()


def test_secret_parameter_names_are_excluded_even_when_other_fields_are_allowed():
    result = analyze(
        [
            entry(
                url=(
                    "https://api.invalid/action?access_token=SECRET_A"
                    "&refresh_token=SECRET_B&user_id=user-1"
                )
            )
        ]
    )

    assert [item.field_name for item in result.signals] == ["user_id"]
    assert "SECRET_A" not in result.model_dump_json()
    assert "SECRET_B" not in result.model_dump_json()


def test_repeated_query_parameters_keep_distinct_source_ordinals():
    result = analyze(
        [
            entry(
                url=(
                    "https://api.invalid/action?user_id=repeat-private"
                    "&user_id=repeat-private"
                )
            )
        ]
    )

    signals = [item for item in result.signals if item.field_name == "user_id"]
    assert [item.ordinal for item in signals] == [0, 1]
    assert len(result.equality_groups) == 1
    assert "repeat-private" not in result.model_dump_json()


def test_invalid_utf8_query_value_is_not_decoded_with_replacement():
    result = analyze([entry(url="https://api.invalid/action?user_id=%FF")])

    assert not result.signals
    assert "query_parse_or_limit" in {item.code for item in result.diagnostics}
    assert result.status == "partial"


def test_cookie_names_are_reported_but_unrecognized_cookie_values_are_ignored():
    result = analyze(
        [
            entry(
                cookies=[
                    {"name": "SESSIONID", "value": "SESSION_SECRET"},
                    {"name": "tracking", "value": "TRACKING_SECRET"},
                ]
            )
        ]
    )

    assert result.requests[0].recognized_auth_cookie_names == ("SESSIONID",)
    assert len(result.signals) == 1
    assert result.signals[0].semantic_role == "session"
    assert "SESSION_SECRET" not in result.model_dump_json()
    assert "TRACKING_SECRET" not in result.model_dump_json()


def test_multiple_authorization_headers_are_preserved_without_credential_values():
    result = analyze(
        [
            entry(
                headers=[
                    {"name": "Authorization", "value": "Basic BASIC_SECRET"},
                    {"name": "Authorization", "value": "Bearer BEARER_SECRET"},
                ]
            )
        ]
    )

    assert result.requests[0].authorization_schemes == ("basic", "bearer")
    assert [item.ordinal for item in result.signals] == [0, 1]
    assert "BASIC_SECRET" not in result.model_dump_json()
    assert "BEARER_SECRET" not in result.model_dump_json()


def test_message_signal_limit_returns_partial_without_raw_values():
    result = analyze(
        [
            entry(
                headers=[
                    {"name": "X-User-ID", "value": "USER_SECRET"},
                    {"name": "X-Tenant-ID", "value": "TENANT_SECRET"},
                ]
            )
        ],
        IdentityOptions(max_signals_per_message=1),
    )

    assert result.status == "partial"
    assert len(result.signals) == 1
    assert "message_signal_limit" in {item.code for item in result.diagnostics}
    assert "USER_SECRET" not in result.model_dump_json()
    assert "TENANT_SECRET" not in result.model_dump_json()


def test_total_exchange_limit_returns_partial():
    result = analyze([entry(), entry()], IdentityOptions(max_exchanges=1))

    assert result.status == "partial"
    assert result.summary.discovered_exchanges == 2
    assert result.summary.processed_exchanges == 1
    assert result.summary.skipped_exchanges == 1


def test_receipt_occurrence_provenance_is_required():
    original = imported([entry(headers=[{"name": "X-User-ID", "value": "PRIVATE"}])])
    changed_case = original.case.model_copy(update={"receipt_occurrence_links": ()})
    changed = original.model_copy(update={"case": changed_case})
    result = analyze_identity_authorization(changed)

    assert result.status == "partial"
    assert not result.requests
    assert not result.signals
    assert "exchange_provenance_mismatch" in {item.code for item in result.diagnostics}


def test_failed_import_propagates_without_profiles():
    original = imported([entry()])
    failed = original.model_copy(update={"status": "failed", "exchanges": ()})
    result = analyze_identity_authorization(failed)

    assert result.status == "failed"
    assert not result.requests


def test_import_partial_propagates_to_identity_analysis():
    original = imported([entry()])
    partial = original.model_copy(update={"status": "partial"})
    result = analyze_identity_authorization(partial)

    assert result.status == "partial"


def test_analyzer_is_deterministic_for_identical_import_result():
    original = imported(
        [
            entry(
                url="https://api.invalid/users/user-1",
                headers=[{"name": "X-User-ID", "value": "user-1"}],
            ),
            entry(cookies=[{"name": "SESSIONID", "value": "COOKIE_PRIVATE"}]),
        ]
    )

    first = analyze_identity_authorization(original)
    second = analyze_identity_authorization(original)

    assert first == second
    assert first.model_dump_json() == second.model_dump_json()
    assert "COOKIE_PRIVATE" not in first.model_dump_json()


def test_analyzer_performs_no_network_io(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("identity analyzer attempted network I/O")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    token = jwt({"sub": "offline-user"})
    result = analyze(
        [
            entry(
                url="https://api.invalid/users/offline-user",
                headers=[{"name": "Authorization", "value": f"Bearer {token}"}],
            )
        ]
    )

    assert result.status == "complete"
    assert result.summary.jwt_tokens_examined == 1
    assert "offline-user" not in result.model_dump_json()


def test_token_cookie_is_credential_not_a_verified_session():
    token = "OPAQUE_ACCESS_TOKEN_PRIVATE"
    result = analyze(
        [
            entry(
                cookies=[{"name": "access_token", "value": token}],
            )
        ]
    )
    signal = result.signals[0]

    assert signal.semantic_role == "credential"
    assert signal.trust_label == "cookie_credential"
    assert result.requests[0].recognized_auth_cookie_names == ("access_token",)
    assert token not in result.model_dump_json()


def test_opaque_bearer_is_not_counted_as_a_jwt():
    result = analyze(
        [
            entry(
                headers=[
                    {
                        "name": "Authorization",
                        "value": "Bearer OPAQUE_TOKEN_WITHOUT_DOTS",
                    }
                ]
            )
        ]
    )

    assert result.summary.jwt_tokens_examined == 0


def test_candidate_value_byte_limit_skips_long_identity_value():
    result = analyze(
        [
            entry(
                headers=[
                    {
                        "name": "X-User-ID",
                        "value": "LONG_PRIVATE_USER_VALUE",
                    }
                ]
            )
        ],
        IdentityOptions(max_candidate_value_bytes=8),
    )

    assert result.status == "partial"
    assert not result.signals
    assert "candidate_value_limit" in {item.code for item in result.diagnostics}
    assert "LONG_PRIVATE_USER_VALUE" not in result.model_dump_json()


def test_query_and_form_parameter_budget_is_combined():
    result = analyze(
        [
            entry(
                url=("https://api.invalid/action?user_id=u1&user_id=u2&user_id=u3"),
                params=[
                    {"name": "resource_id", "value": "r1"},
                    {"name": "resource_id", "value": "r2"},
                ],
            )
        ],
        IdentityOptions(max_parameters_per_request=4),
    )

    assert (
        len([item for item in result.signals if item.source_field == "url.query"]) == 3
    )
    assert (
        len([item for item in result.signals if item.source_field == "postData.params"])
        == 1
    )
    assert result.status == "partial"
    assert "form_parameter_limit" in {item.code for item in result.diagnostics}


def test_total_signal_limit_is_reported_once_and_partial():
    result = analyze(
        [
            entry(
                headers=[
                    {"name": "X-User-ID", "value": "user-a"},
                    {"name": "X-Tenant-ID", "value": "tenant-a"},
                ]
            ),
            entry(
                headers=[
                    {"name": "X-User-ID", "value": "user-b"},
                ]
            ),
        ],
        IdentityOptions(max_total_signals=1),
    )

    assert result.status == "partial"
    assert len(result.signals) == 1
    assert "total_signal_limit" in {item.code for item in result.diagnostics}


def test_duplicate_jwt_header_keys_fail_closed():
    raw_header = b'{"alg":"none","alg":"HS256"}'
    token = f"{b64url(raw_header)}.{b64url(b'{\\"sub\\":\\"HEADER_SECRET\\"}')}."
    result = analyze(
        [entry(headers=[{"name": "Authorization", "value": f"Bearer {token}"}])]
    )

    assert not [item for item in result.signals if item.source_field == "jwt.claim"]
    assert "jwt_header_duplicate_key" in {item.code for item in result.diagnostics}
    assert "HEADER_SECRET" not in result.model_dump_json()
    assert token not in result.model_dump_json()


def test_invalid_or_non_http_url_does_not_create_path_or_query_candidates():
    result = analyze(
        [
            entry(
                url="file:///api/users/123?user_id=PRIVATE",
            )
        ]
    )

    assert not result.signals
    assert result.status == "partial"
    assert "request_url_invalid_or_unsupported" in {
        item.code for item in result.diagnostics
    }


def test_identity_analysis_never_returns_original_url_or_query_string():
    url = "https://api.invalid/users/98765432109876543210?user_id=PRIVATE_QUERY"
    result = analyze([entry(url=url)])

    serialized = result.model_dump_json()
    assert url not in serialized
    assert "98765432109876543210" not in serialized
    assert "PRIVATE_QUERY" not in serialized


def test_jwt_token_count_is_bounded_per_request():
    tokens = [jwt({"sub": f"user-{index}"}) for index in range(3)]
    result = analyze(
        [
            entry(
                headers=[
                    {"name": "Authorization", "value": f"Bearer {token}"}
                    for token in tokens
                ]
            )
        ],
        IdentityOptions(max_jwt_tokens_per_request=1),
    )

    assert result.summary.jwt_tokens_examined == 1
    assert "jwt_token_limit" in {item.code for item in result.diagnostics}
    assert result.status == "partial"
    assert all(token not in result.model_dump_json() for token in tokens)


def test_diagnostic_output_has_a_hard_limit():
    result = analyze(
        [
            entry(
                url="file:///api/users/123?user_id=PRIVATE",
                headers=[{"name": "Authorization", "value": "Bearer a.!bad!.c"}],
            )
        ],
        IdentityOptions(max_diagnostics=1),
    )

    assert len(result.diagnostics) == 1
    assert result.diagnostics[0].code == "diagnostic_limit"
    assert result.status == "partial"
    assert "PRIVATE" not in result.model_dump_json()


def test_invalid_query_decoding_does_not_suppress_valid_path_candidate():
    result = analyze(
        [entry(url=("https://api.invalid/api/users/99999999999999999999?user_id=%FF"))]
    )

    assert len(result.signals) == 1
    assert result.signals[0].semantic_role == "user_reference"
    assert result.signals[0].source_field == "url.path_segment"
    assert "query_parse_or_limit" in {item.code for item in result.diagnostics}
    assert "99999999999999999999" not in result.model_dump_json()


def test_analysis_does_not_mutate_core_research_case():
    original = imported(
        [
            entry(
                headers=[{"name": "X-User-ID", "value": "USER_VALUE_PRIVATE"}],
                cookies=[{"name": "SESSIONID", "value": "SESSION_VALUE_PRIVATE"}],
            )
        ]
    )
    case_before = original.case.model_dump(mode="python")
    analysis = analyze_identity_authorization(original)

    assert analysis.status == "complete"
    assert original.case.model_dump(mode="python") == case_before
    assert "USER_VALUE_PRIVATE" not in analysis.model_dump_json()
    assert "SESSION_VALUE_PRIVATE" not in analysis.model_dump_json()


def test_tampered_request_selector_is_rejected_without_echo():
    imported_result = imported(
        [entry(headers=[{"name": "X-User-ID", "value": "PRIVATE_ID"}])]
    )
    exchange = imported_result.exchanges[0]
    messages = tuple(
        message.model_copy(update={"selector": "/log/entries/0/SECRET_SELECTOR"})
        if message.core.direction == "request"
        else message
        for message in exchange.messages
    )
    tampered = imported_result.model_copy(
        update={"exchanges": (exchange.model_copy(update={"messages": messages}),)}
    )
    result = analyze_identity_authorization(tampered)

    assert result.status == "partial"
    assert not result.requests
    assert not result.signals
    assert "exchange_provenance_mismatch" in {item.code for item in result.diagnostics}
    assert "SECRET_SELECTOR" not in result.model_dump_json()
    assert result.summary.skipped_exchanges == 1


def test_shared_request_message_tracks_each_current_occurrence():
    imported_result = imported(
        [
            entry(headers=[{"name": "X-User-ID", "value": "SHARED_PRIVATE_ID"}]),
            entry(headers=[{"name": "X-User-ID", "value": "SHARED_PRIVATE_ID"}]),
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
    result = analyze_identity_authorization(shared_result)

    assert result.status == "complete"
    assert result.summary.processed_exchanges == 2
    assert len(result.requests) == 2
    assert len(result.signals) == 2
    assert {item.occurrence_id for item in result.requests} == {
        first.occurrence_id,
        second.occurrence_id,
    }
    assert {item.occurrence_id for item in result.signals} == {
        first.occurrence_id,
        second.occurrence_id,
    }
    assert len({item.id for item in result.requests}) == 2
    assert len({item.id for item in result.signals}) == 2
    assert {item.selector for item in result.requests} == {
        "/log/entries/0/request",
        "/log/entries/1/request",
    }
    assert "SHARED_PRIVATE_ID" not in result.model_dump_json()


def test_total_candidate_budget_limits_retained_equality_values():
    result = analyze(
        [entry(headers=[{"name": "X-User-ID", "value": "PRIVATE_VALUE"}])],
        IdentityOptions(max_total_candidate_bytes=4),
    )

    assert result.status == "partial"
    assert not result.signals
    assert "total_candidate_limit" in {item.code for item in result.diagnostics}
    assert "PRIVATE_VALUE" not in result.model_dump_json()


def test_oversized_url_consumes_parameter_budget_and_skips_form_hints():
    result = analyze(
        [
            entry(
                url="https://api.invalid/" + "a" * 200 + "?user_id=URL_PRIVATE",
                params=[{"name": "user_id", "value": "FORM_PRIVATE"}],
            )
        ],
        IdentityOptions(max_url_bytes=128, max_parameters_per_request=1),
    )

    assert result.status == "partial"
    assert not result.signals
    assert "url_limit" in {item.code for item in result.diagnostics}
    assert "form_parameter_limit" in {item.code for item in result.diagnostics}
    assert "URL_PRIVATE" not in result.model_dump_json()
    assert "FORM_PRIVATE" not in result.model_dump_json()


def test_oversized_authorization_header_is_rejected_before_encoding():
    result = analyze(
        [entry(headers=[{"name": "Authorization", "value": "Bearer " + "A" * 128}])],
        IdentityOptions(max_credential_bytes=32),
    )

    assert result.status == "partial"
    assert not result.signals
    assert "credential_limit" in {item.code for item in result.diagnostics}
    assert "A" * 128 not in result.model_dump_json()


def test_path_segment_splitting_is_bounded():
    path = "/".join(["unknown", *[str(index) for index in range(300)]])
    result = analyze(
        [entry(url="https://api.invalid/" + path)],
        IdentityOptions(max_path_segments=8),
    )

    assert result.status == "partial"
    assert "path_segment_limit" in {item.code for item in result.diagnostics}
    assert all(item.source_field != "url.path_segment" for item in result.signals)
