"""Conservative offline correlation of identity and authorization hints."""

import base64
import binascii
import json
import re
from collections import defaultdict
from typing import Annotated, Literal
from urllib.parse import parse_qsl, unquote, urlsplit

from pydantic import Field

from srf.core.models import Digest, DomainModel, identity
from srf.integrations.http.models import (
    ImportResult,
    NormalizedExchange,
    NormalizedMessage,
)

_ANALYZER = "identity-authorization-correlation"
_ANALYZER_VERSION = "1"
_RULESET_VERSION = "1"

_AUTH_SCHEMES = frozenset({"basic", "bearer", "digest", "negotiate", "ntlm"})
_SESSION_COOKIES = frozenset(
    {
        "sid",
        "session",
        "sessionid",
        "session_id",
        "jsessionid",
        "phpsessid",
        "asp.net_sessionid",
        "connect.sid",
        "laravel_session",
        "auth_token",
        "access_token",
        "id_token",
        "jwt",
    }
)
_JWT_COOKIES = frozenset({"auth_token", "access_token", "id_token", "jwt"})
_TOKEN_COOKIES = _JWT_COOKIES
_SECRET_PARAMETER_NAMES = frozenset(
    {
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "api_key",
        "apikey",
        "key",
        "password",
        "passwd",
        "client_secret",
        "secret",
        "code",
        "authorization",
    }
)
_HEADER_ROLES = {
    "x-user-id": "subject",
    "x-user": "subject",
    "x-actor-id": "subject",
    "x-authenticated-user": "subject",
    "x-impersonated-user": "subject",
    "x-tenant-id": "tenant",
    "x-org-id": "tenant",
    "x-organization-id": "tenant",
    "x-role": "role",
    "x-roles": "role",
    "x-session-id": "session",
    "x-resource-owner-id": "resource_owner_hint",
}
_PARAMETER_ROLES = {
    "user_id": "user_reference",
    "userid": "user_reference",
    "user": "user_reference",
    "subject": "subject",
    "sub": "subject",
    "actor_id": "subject",
    "owner_id": "resource_owner_hint",
    "account_id": "user_reference",
    "customer_id": "user_reference",
    "member_id": "user_reference",
    "tenant_id": "tenant_reference",
    "tenant": "tenant_reference",
    "org_id": "tenant_reference",
    "organization_id": "tenant_reference",
    "workspace_id": "tenant_reference",
    "role": "role",
    "roles": "role",
    "session_id": "session",
    "sid": "session",
    "resource_id": "resource_reference",
    "object_id": "resource_reference",
    "document_id": "resource_reference",
    "order_id": "resource_reference",
    "project_id": "resource_reference",
    "invoice_id": "resource_reference",
    "file_id": "resource_reference",
    "record_id": "resource_reference",
    "item_id": "resource_reference",
}
_JWT_ROLES = {
    "sub": "subject",
    "user_id": "subject",
    "sid": "session",
    "session_id": "session",
    "tenant_id": "tenant",
    "tenant": "tenant",
    "org_id": "tenant",
    "organization_id": "tenant",
    "workspace_id": "tenant",
    "role": "role",
    "roles": "role",
    "client_id": "client",
    "azp": "client",
    "scope": "scope_hint",
}
_USER_COLLECTIONS = frozenset({"users", "customers", "members"})
_TENANT_COLLECTIONS = frozenset({"tenants", "organizations", "workspaces"})
_RESOURCE_COLLECTIONS = frozenset(
    {
        "accounts",
        "orders",
        "documents",
        "projects",
        "invoices",
        "files",
        "records",
        "items",
        "resources",
    }
)
_UUID = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-"
    r"[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}\Z"
)
_DECIMAL_ID = re.compile(r"[0-9]{1,20}\Z")
_BASE64URL = re.compile(r"[A-Za-z0-9_-]+\Z")


class IdentityOptions(DomainModel):
    max_exchanges: Annotated[int, Field(gt=0, le=100_000)] = 100_000
    max_messages_per_exchange: Annotated[int, Field(gt=0, le=16)] = 4
    max_url_bytes: Annotated[int, Field(gt=0, le=1 << 20)] = 1 << 20
    max_total_candidate_bytes: Annotated[int, Field(gt=0, le=64 << 20)] = 64 << 20
    max_diagnostics: Annotated[int, Field(gt=0, le=100_000)] = 10_000
    max_jwt_tokens_per_request: Annotated[int, Field(gt=0, le=128)] = 16
    max_total_jwt_tokens: Annotated[int, Field(gt=0, le=100_000)] = 10_000
    max_signals_per_message: Annotated[int, Field(gt=0, le=256)] = 256
    max_total_signals: Annotated[int, Field(gt=0, le=100_000)] = 100_000
    max_credential_bytes: Annotated[int, Field(gt=0, le=16 << 10)] = 16 << 10
    max_candidate_value_bytes: Annotated[int, Field(gt=0, le=16 << 10)] = 4096
    max_jwt_header_bytes: Annotated[int, Field(gt=0, le=2 << 10)] = 2 << 10
    max_jwt_payload_bytes: Annotated[int, Field(gt=0, le=8 << 10)] = 8 << 10
    max_jwt_claims: Annotated[int, Field(gt=0, le=128)] = 128
    max_parameters_per_request: Annotated[int, Field(gt=0, le=4096)] = 4096
    max_cookies_per_request: Annotated[int, Field(gt=0, le=256)] = 256
    max_headers_per_request: Annotated[int, Field(gt=0, le=512)] = 512
    max_path_segments: Annotated[int, Field(gt=0, le=128)] = 128
    max_jwt_depth: Annotated[int, Field(gt=0, le=16)] = 16
    max_jwt_nodes: Annotated[int, Field(gt=0, le=2048)] = 2048


class IdentityDiagnostic(DomainModel):
    code: str
    stage: str
    position: int | None = None
    message_id: Digest | None = None
    severity: Literal["info", "warning", "error"] = "warning"


class _DiagnosticBuffer(list[IdentityDiagnostic]):
    def __init__(self, limit: int):
        super().__init__()
        self.limit = limit
        self.seen: set[tuple] = set()
        self.limit_reported = False

    def append(self, item: IdentityDiagnostic):
        key = (item.code, item.stage, item.position, item.message_id)
        if key in self.seen or len(self) >= self.limit:
            return
        if len(self) == self.limit - 1 and item.code != "diagnostic_limit":
            if not self.limit_reported:
                super().append(
                    IdentityDiagnostic(code="diagnostic_limit", stage="analysis")
                )
                self.seen.add(("diagnostic_limit", "analysis", None, None))
                self.limit_reported = True
            return
        super().append(item)
        self.seen.add(key)


class IdentitySignal(DomainModel):
    id: Digest
    message_id: Digest
    occurrence_id: Digest
    selector: str
    source_field: Literal[
        "authorization.credential",
        "jwt.claim",
        "request.header",
        "url.query",
        "postData.params",
        "url.path_segment",
        "request.cookie",
    ]
    field_name: str
    source_namespace: str | None = None
    ordinal: Annotated[int, Field(ge=0)]
    item_index: Annotated[int, Field(ge=0)] | None = None
    semantic_role: Literal[
        "subject",
        "user_reference",
        "resource_reference",
        "tenant",
        "tenant_reference",
        "resource_owner_hint",
        "role",
        "session",
        "client",
        "scope_hint",
        "credential",
    ]
    trust_label: Literal[
        "unverified_jwt_claim",
        "request_header_assertion",
        "request_parameter_assertion",
        "path_shape_heuristic",
        "session_cookie_credential",
        "cookie_credential",
        "authorization_credential",
    ]
    value_type: Literal["string", "integer"]
    collection_name: str | None = None


class RequestIdentityProfile(DomainModel):
    id: Digest
    message_id: Digest
    occurrence_id: Digest
    selector: str
    authorization_schemes: tuple[str, ...] = ()
    recognized_auth_cookie_names: tuple[str, ...] = ()
    signal_ids: tuple[Digest, ...] = ()
    authentication_status: Literal["unknown"] = "unknown"
    authorization_status: Literal["unknown"] = "unknown"


class IdentityEqualityGroup(DomainModel):
    id: Digest
    relation: Literal["exact_value_equality"] = "exact_value_equality"
    value_type: Literal["string", "integer"]
    semantic_roles: tuple[str, ...]
    member_signal_ids: tuple[Digest, ...]


class IdentityCandidateRelation(DomainModel):
    id: Digest
    equality_group_id: Digest
    relation: Literal[
        "subject_equals_user_reference",
        "subject_equals_resource_reference",
        "tenant_equals_tenant_reference",
        "resource_owner_hint_equals_resource_reference",
    ]
    member_signal_ids: tuple[Digest, ...]
    interpretation: Literal["value_equality_only_not_ownership"] = (
        "value_equality_only_not_ownership"
    )


class IdentitySummary(DomainModel):
    discovered_exchanges: Annotated[int, Field(ge=0)] = 0
    processed_exchanges: Annotated[int, Field(ge=0)] = 0
    skipped_exchanges: Annotated[int, Field(ge=0)] = 0
    request_messages: Annotated[int, Field(ge=0)] = 0
    signals: Annotated[int, Field(ge=0)] = 0
    equality_groups: Annotated[int, Field(ge=0)] = 0
    candidate_relations: Annotated[int, Field(ge=0)] = 0
    jwt_tokens_examined: Annotated[int, Field(ge=0)] = 0


class IdentityAuthorizationAnalysis(DomainModel):
    analyzer: str = _ANALYZER
    analyzer_version: str = _ANALYZER_VERSION
    ruleset_version: str = _RULESET_VERSION
    case: str
    source_blob_id: Digest | None = None
    source_receipt_id: Digest | None = None
    import_status: Literal["complete", "partial", "failed"]
    status: Literal["complete", "partial", "failed"]
    summary: IdentitySummary
    requests: tuple[RequestIdentityProfile, ...] = ()
    signals: tuple[IdentitySignal, ...] = ()
    equality_groups: tuple[IdentityEqualityGroup, ...] = ()
    candidate_relations: tuple[IdentityCandidateRelation, ...] = ()
    diagnostics: tuple[IdentityDiagnostic, ...] = ()


class _DuplicateJsonKey(ValueError):
    pass


class _JsonLimit(ValueError):
    pass


class _UrlLimit(ValueError):
    pass


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateJsonKey
        result[key] = value
    return result


def _reject_constant(_value):
    raise ValueError("non_json_constant")


def _check_json_limits(root, options: IdentityOptions):
    stack = [(root, 1)]
    count = 0
    while stack:
        value, depth = stack.pop()
        count += 1
        if count > options.max_jwt_nodes or depth > options.max_jwt_depth:
            raise _JsonLimit
        if isinstance(value, dict):
            stack.extend((child, depth + 1) for child in value.values())
        elif isinstance(value, list):
            stack.extend((child, depth + 1) for child in value)


def _decode_jwt_payload(token: str, options: IdentityOptions):
    if len(token) > options.max_credential_bytes:
        return None, "credential_limit"
    try:
        if len(token.encode("utf-8")) > options.max_credential_bytes:
            return None, "credential_limit"
    except UnicodeError:
        return None, "invalid_credential"
    parts = token.split(".")
    if len(parts) != 3:
        return (
            (None, "jwt_compact_format_invalid")
            if token.count(".") >= 2
            else (None, None)
        )
    header_segment, payload_segment, signature_segment = parts
    if not header_segment or not _BASE64URL.fullmatch(header_segment):
        return None, "jwt_header_invalid"
    if len(header_segment) > ((options.max_jwt_header_bytes + 2) // 3) * 4:
        return None, "jwt_header_limit"
    header_padded = header_segment + "=" * (-len(header_segment) % 4)
    try:
        header_raw = base64.b64decode(header_padded, altchars=b"-_", validate=True)
    except (binascii.Error, ValueError):
        return None, "jwt_header_invalid"
    if len(header_raw) > options.max_jwt_header_bytes:
        return None, "jwt_header_limit"
    try:
        header = json.loads(
            header_raw.decode("utf-8", errors="strict"),
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
        _check_json_limits(header, options)
    except _DuplicateJsonKey:
        return None, "jwt_header_duplicate_key"
    except _JsonLimit:
        return None, "jwt_header_resource_limit"
    except (UnicodeError, ValueError, RecursionError):
        return None, "jwt_header_invalid"
    if not isinstance(header, dict) or not isinstance(header.get("alg"), str):
        return None, "jwt_header_invalid"
    if signature_segment and not _BASE64URL.fullmatch(signature_segment):
        return None, "jwt_signature_encoding_invalid"

    if not payload_segment or not _BASE64URL.fullmatch(payload_segment):
        return None, "jwt_payload_invalid"
    if len(payload_segment) > ((options.max_jwt_payload_bytes + 2) // 3) * 4:
        return None, "jwt_payload_limit"
    padded = payload_segment + "=" * (-len(payload_segment) % 4)
    try:
        raw = base64.b64decode(padded, altchars=b"-_", validate=True)
    except (binascii.Error, ValueError):
        return None, "jwt_payload_invalid"
    if len(raw) > options.max_jwt_payload_bytes:
        return None, "jwt_payload_limit"
    try:
        text = raw.decode("utf-8", errors="strict")
        payload = json.loads(
            text,
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
        _check_json_limits(payload, options)
    except _DuplicateJsonKey:
        return None, "jwt_payload_duplicate_key"
    except _JsonLimit:
        return None, "jwt_payload_resource_limit"
    except (UnicodeError, ValueError, RecursionError):
        return None, "jwt_payload_invalid"
    if not isinstance(payload, dict):
        return None, "jwt_payload_not_object"
    if len(payload) > options.max_jwt_claims:
        return None, "jwt_claim_limit"
    return payload, None


def _scalar(value):
    if isinstance(value, str) and value:
        return value, "string"
    if type(value) is int:
        return value, "integer"
    return None


def _path_role(collection: str):
    if collection in _USER_COLLECTIONS:
        return "user_reference"
    if collection in _TENANT_COLLECTIONS:
        return "tenant_reference"
    if collection in _RESOURCE_COLLECTIONS:
        return "resource_reference"
    return None


def _parameter_role(name: str):
    lowered = name.lower()
    if lowered in _SECRET_PARAMETER_NAMES:
        return None
    return _PARAMETER_ROLES.get(lowered)


def _valid_exchange(
    exchange: NormalizedExchange,
    receipt_blob_id: str,
    linked_occurrences: set[str],
    occurrences: dict[str, object],
    canonical_messages: dict[str, object],
    max_messages_per_exchange: int,
):
    occurrence = occurrences.get(exchange.occurrence_id)
    if (
        occurrence is None
        or occurrence.position != exchange.position
        or occurrence.blob_id != receipt_blob_id
        or occurrence.id not in linked_occurrences
        or not exchange.messages
        or len(exchange.messages) > max_messages_per_exchange
    ):
        return False
    seen_message_ids = set()
    for message in exchange.messages:
        direction = message.core.direction
        expected_selector = f"/log/entries/{exchange.position}/{direction}"
        if (
            message.core.id in seen_message_ids
            or canonical_messages.get(message.core.id) != message.core
            or occurrence.id not in message.core.occurrence_ids
            or message.core.protocol != "HTTP"
            or direction not in {"request", "response"}
            or message.selector != expected_selector
        ):
            return False
        seen_message_ids.add(message.core.id)
    return True


def analyze_identity_authorization(
    result: ImportResult, options: IdentityOptions = IdentityOptions()
) -> IdentityAuthorizationAnalysis:
    """Correlate allowlisted identity hints without asserting auth or ownership."""
    source_blob_id = result.receipt.blob_id if result.receipt else None
    source_receipt_id = result.receipt.id if result.receipt else None
    diagnostics = _DiagnosticBuffer(options.max_diagnostics)
    empty_summary = IdentitySummary()

    if result.status == "failed":
        return IdentityAuthorizationAnalysis(
            case=result.case.case,
            source_blob_id=source_blob_id,
            source_receipt_id=source_receipt_id,
            import_status="failed",
            status="failed",
            summary=empty_summary,
        )

    receipts = {item.id: item for item in result.case.receipts}
    if result.receipt is None or receipts.get(result.receipt.id) != result.receipt:
        diagnostics.append(
            IdentityDiagnostic(code="receipt_provenance_mismatch", stage="validation")
        )
        return IdentityAuthorizationAnalysis(
            case=result.case.case,
            import_status=result.status,
            status="failed",
            summary=empty_summary,
            diagnostics=tuple(diagnostics),
        )

    linked_occurrences = {
        item.occurrence_id
        for item in result.case.receipt_occurrence_links
        if item.receipt_id == result.receipt.id
    }
    occurrences = {item.id: item for item in result.case.occurrences}
    canonical_messages = {item.id: item for item in result.case.messages}

    exchanges = result.exchanges
    process_count = min(len(exchanges), options.max_exchanges)
    skipped_exchanges = len(exchanges) - process_count
    if skipped_exchanges:
        diagnostics.append(
            IdentityDiagnostic(
                code="exchange_limit", stage="analysis", position=process_count
            )
        )

    signals: list[IdentitySignal] = []
    profiles: list[RequestIdentityProfile] = []
    # Raw values exist only as temporary dictionary keys during this call.
    # They are never attached to a returned model or diagnostic.
    value_buckets: dict[tuple, list[IdentitySignal]] = defaultdict(list)
    seen_occurrences: set[str] = set()
    seen_messages: set[tuple[str, str]] = set()
    jwt_tokens_examined = 0
    jwt_token_counts: dict[tuple[str, str], int] = defaultdict(int)
    request_count = 0
    total_signal_limit_reported = False
    reported_message_signal_limits: set[tuple[str, str]] = set()
    message_signal_counts: dict[tuple[str, str], int] = defaultdict(int)
    total_candidate_bytes = 0
    exchange_position_by_message: dict[tuple[str, str], int] = {}

    def add_signal(
        *,
        message: NormalizedMessage,
        occurrence_id: str,
        source_field: str,
        field_name: str,
        ordinal: int,
        item_index: int | None,
        role: str,
        trust: str,
        value: str | int,
        comparison_scope: str = "identity",
        collection_name: str | None = None,
        source_namespace: str | None = None,
    ):
        nonlocal total_signal_limit_reported, total_candidate_bytes
        message_key = (occurrence_id, message.core.id)
        candidate_size = 0
        if isinstance(value, str):
            candidate_limit = (
                options.max_credential_bytes
                if source_field in {"authorization.credential", "request.cookie"}
                else options.max_jwt_payload_bytes
                if source_field == "jwt.claim"
                else options.max_candidate_value_bytes
            )
            if len(value) > candidate_limit:
                diagnostics.append(
                    IdentityDiagnostic(
                        code="candidate_value_limit",
                        stage="signals",
                        position=exchange_position_by_message.get(message_key),
                        message_id=message.core.id,
                    )
                )
                return None
        if message_signal_counts[message_key] >= options.max_signals_per_message:
            if message_key not in reported_message_signal_limits:
                diagnostics.append(
                    IdentityDiagnostic(
                        code="message_signal_limit",
                        stage="signals",
                        position=exchange_position_by_message.get(message_key),
                        message_id=message.core.id,
                    )
                )
                reported_message_signal_limits.add(message_key)
            return None
        if len(signals) >= options.max_total_signals:
            if not total_signal_limit_reported:
                diagnostics.append(
                    IdentityDiagnostic(
                        code="total_signal_limit",
                        stage="signals",
                        position=exchange_position_by_message.get(message_key),
                        message_id=message.core.id,
                    )
                )
                total_signal_limit_reported = True
            return None
        if isinstance(value, str):
            try:
                candidate_size = len(value.encode("utf-8", errors="strict"))
            except UnicodeError:
                diagnostics.append(
                    IdentityDiagnostic(
                        code="candidate_encoding_invalid",
                        stage="signals",
                        position=exchange_position_by_message.get(message_key),
                        message_id=message.core.id,
                    )
                )
                return None
            if candidate_size > candidate_limit:
                diagnostics.append(
                    IdentityDiagnostic(
                        code="candidate_value_limit",
                        stage="signals",
                        position=exchange_position_by_message.get(message_key),
                        message_id=message.core.id,
                    )
                )
                return None
            if (
                candidate_size
                > options.max_total_candidate_bytes - total_candidate_bytes
            ):
                diagnostics.append(
                    IdentityDiagnostic(
                        code="total_candidate_limit",
                        stage="signals",
                        position=exchange_position_by_message.get(message_key),
                        message_id=message.core.id,
                    )
                )
                return None
        position = exchange_position_by_message.get(message_key)
        if position is None:
            return None
        selector = f"/log/entries/{position}/{message.core.direction}"
        value_type = "integer" if type(value) is int else "string"
        signal_id = identity(
            "identity-signal",
            result.case.case,
            occurrence_id,
            message.core.id,
            source_field,
            field_name,
            source_namespace or "",
            ordinal,
            -1 if item_index is None else item_index,
            role,
            trust,
            version=1,
        )
        signal = IdentitySignal(
            id=signal_id,
            message_id=message.core.id,
            occurrence_id=occurrence_id,
            selector=selector,
            source_field=source_field,
            field_name=field_name,
            source_namespace=source_namespace,
            ordinal=ordinal,
            item_index=item_index,
            semantic_role=role,
            trust_label=trust,
            value_type=value_type,
            collection_name=collection_name,
        )
        signals.append(signal)
        message_signal_counts[message_key] += 1
        total_candidate_bytes += candidate_size
        value_key = (comparison_scope, value_type, value)
        value_buckets[value_key].append(signal)
        return signal

    def add_jwt_claims(
        message: NormalizedMessage,
        occurrence_id: str,
        token: str,
        source_ordinal: int,
        source_namespace: str,
    ):
        nonlocal jwt_tokens_examined
        if token.count(".") < 2:
            return []
        message_key = (occurrence_id, message.core.id)
        if (
            jwt_token_counts[message_key] >= options.max_jwt_tokens_per_request
            or jwt_tokens_examined >= options.max_total_jwt_tokens
        ):
            diagnostics.append(
                IdentityDiagnostic(
                    code="jwt_token_limit",
                    stage="jwt",
                    position=exchange_position_by_message.get(message_key),
                    message_id=message.core.id,
                )
            )
            return []
        jwt_token_counts[message_key] += 1
        jwt_tokens_examined += 1
        payload, error = _decode_jwt_payload(token, options)
        if error:
            diagnostics.append(
                IdentityDiagnostic(
                    code=error,
                    stage="jwt",
                    position=exchange_position_by_message.get(message_key),
                    message_id=message.core.id,
                )
            )
            return []
        if payload is None:
            return []

        created_ids = []
        for claim_name, role in _JWT_ROLES.items():
            if claim_name not in payload:
                continue
            claim_value = payload[claim_name]
            if claim_name == "roles" and isinstance(claim_value, list):
                for index, item in enumerate(claim_value):
                    scalar = _scalar(item)
                    if scalar is None:
                        continue
                    signal = add_signal(
                        message=message,
                        occurrence_id=occurrence_id,
                        source_field="jwt.claim",
                        field_name=claim_name,
                        ordinal=source_ordinal,
                        item_index=index,
                        role=role,
                        trust="unverified_jwt_claim",
                        value=scalar[0],
                        comparison_scope=f"jwt:{role}",
                        source_namespace=source_namespace,
                    )
                    if signal is not None:
                        created_ids.append(signal.id)
                continue
            scalar = _scalar(claim_value)
            if scalar is None:
                continue
            scope = f"jwt:{role}" if role in {"session", "credential"} else "identity"
            signal = add_signal(
                message=message,
                occurrence_id=occurrence_id,
                source_field="jwt.claim",
                field_name=claim_name,
                ordinal=source_ordinal,
                item_index=None,
                role=role,
                trust="unverified_jwt_claim",
                value=scalar[0],
                comparison_scope=scope,
                source_namespace=source_namespace,
            )
            if signal is not None:
                created_ids.append(signal.id)
        return created_ids

    valid_exchanges = 0
    for exchange in exchanges[:process_count]:
        if not _valid_exchange(
            exchange,
            result.receipt.blob_id,
            linked_occurrences,
            occurrences,
            canonical_messages,
            options.max_messages_per_exchange,
        ):
            diagnostics.append(
                IdentityDiagnostic(
                    code="exchange_provenance_mismatch",
                    stage="validation",
                    position=exchange.position,
                )
            )
            continue
        if exchange.occurrence_id in seen_occurrences:
            diagnostics.append(
                IdentityDiagnostic(
                    code="duplicate_exchange_reference",
                    stage="validation",
                    position=exchange.position,
                )
            )
            continue
        seen_occurrences.add(exchange.occurrence_id)
        valid_exchanges += 1

        for message in exchange.messages:
            if message.core.direction != "request":
                continue
            message_key = (exchange.occurrence_id, message.core.id)
            if message_key in seen_messages:
                diagnostics.append(
                    IdentityDiagnostic(
                        code="duplicate_request_reference",
                        stage="validation",
                        position=exchange.position,
                        message_id=message.core.id,
                    )
                )
                continue
            seen_messages.add(message_key)
            exchange_position_by_message[message_key] = exchange.position
            request_count += 1

            message_signal_ids: list[str] = []
            schemes: list[str] = []
            recognized_auth_cookie_names: list[str] = []

            def collect(**kwargs):
                signal = add_signal(
                    message=message, occurrence_id=exchange.occurrence_id, **kwargs
                )
                if signal is not None:
                    message_signal_ids.append(signal.id)

            headers = message.headers
            if len(headers) > options.max_headers_per_request:
                diagnostics.append(
                    IdentityDiagnostic(
                        code="header_limit",
                        stage="headers",
                        position=exchange.position,
                        message_id=message.core.id,
                    )
                )
                headers = headers[: options.max_headers_per_request]

            for header in headers:
                if len(header.name) > 128:
                    diagnostics.append(
                        IdentityDiagnostic(
                            code="header_name_limit",
                            stage="headers",
                            position=exchange.position,
                            message_id=message.core.id,
                        )
                    )
                    continue
                name = header.name.lower()
                if (
                    name == "authorization"
                    and len(header.value) > options.max_credential_bytes + 16
                ):
                    diagnostics.append(
                        IdentityDiagnostic(
                            code="credential_limit",
                            stage="authorization",
                            position=exchange.position,
                            message_id=message.core.id,
                        )
                    )
                    continue
                if (
                    name in _HEADER_ROLES
                    and len(header.value) > options.max_candidate_value_bytes
                ):
                    diagnostics.append(
                        IdentityDiagnostic(
                            code="candidate_value_limit",
                            stage="headers",
                            position=exchange.position,
                            message_id=message.core.id,
                        )
                    )
                    continue
                value = header.value.strip(" \t")
                if name == "authorization":
                    if not value:
                        continue
                    parts = re.split(r"[ \t]+", value, maxsplit=1)
                    scheme_raw = parts[0].lower()
                    scheme = scheme_raw if scheme_raw in _AUTH_SCHEMES else "other"
                    schemes.append(scheme)
                    if len(parts) != 2 or not parts[1]:
                        continue
                    credential = parts[1]
                    if len(credential) > options.max_credential_bytes:
                        diagnostics.append(
                            IdentityDiagnostic(
                                code="credential_limit",
                                stage="authorization",
                                position=exchange.position,
                                message_id=message.core.id,
                            )
                        )
                        continue
                    try:
                        credential_size = len(credential.encode("utf-8"))
                    except UnicodeError:
                        credential_size = options.max_credential_bytes + 1
                    if credential_size > options.max_credential_bytes:
                        diagnostics.append(
                            IdentityDiagnostic(
                                code="credential_limit",
                                stage="authorization",
                                position=exchange.position,
                                message_id=message.core.id,
                            )
                        )
                        continue
                    collect(
                        source_field="authorization.credential",
                        field_name=scheme,
                        ordinal=header.ordinal,
                        item_index=None,
                        role="credential",
                        trust="authorization_credential",
                        value=credential,
                        comparison_scope=f"authorization:{scheme}",
                    )
                    if scheme == "bearer":
                        message_signal_ids.extend(
                            add_jwt_claims(
                                message,
                                exchange.occurrence_id,
                                credential,
                                header.ordinal,
                                "authorization.bearer",
                            )
                        )

                role = _HEADER_ROLES.get(name)
                if role and value:
                    collect(
                        source_field="request.header",
                        field_name=name,
                        ordinal=header.ordinal,
                        item_index=None,
                        role=role,
                        trust="request_header_assertion",
                        value=value,
                        comparison_scope="identity",
                    )

            query_pairs = []
            parsed_url = None
            parameter_count = 0
            if message.url:
                try:
                    if len(message.url) > options.max_url_bytes:
                        raise _UrlLimit
                    if (
                        len(message.url.encode("utf-8", errors="strict"))
                        > options.max_url_bytes
                    ):
                        raise _UrlLimit
                    if any(
                        ord(char) <= 0x20 or ord(char) == 0x7F for char in message.url
                    ):
                        raise ValueError("invalid_url")
                    parsed_url = urlsplit(message.url)
                    if (
                        parsed_url.scheme.lower() not in {"http", "https"}
                        or not parsed_url.netloc
                    ):
                        raise ValueError("unsupported_url")
                except _UrlLimit:
                    parsed_url = None
                    parameter_count = options.max_parameters_per_request
                    diagnostics.append(
                        IdentityDiagnostic(
                            code="url_limit",
                            stage="url",
                            position=exchange.position,
                            message_id=message.core.id,
                        )
                    )
                except (ValueError, UnicodeError):
                    parsed_url = None
                    parameter_count = options.max_parameters_per_request
                    diagnostics.append(
                        IdentityDiagnostic(
                            code="request_url_invalid_or_unsupported",
                            stage="url",
                            position=exchange.position,
                            message_id=message.core.id,
                        )
                    )
                if parsed_url is not None:
                    try:
                        query_pairs = parse_qsl(
                            parsed_url.query,
                            keep_blank_values=True,
                            encoding="utf-8",
                            errors="strict",
                            max_num_fields=options.max_parameters_per_request,
                        )
                    except (ValueError, UnicodeError):
                        diagnostics.append(
                            IdentityDiagnostic(
                                code="query_parse_or_limit",
                                stage="query",
                                position=exchange.position,
                                message_id=message.core.id,
                            )
                        )
                        parameter_count = options.max_parameters_per_request
                        query_pairs = []
                    else:
                        parameter_count = len(query_pairs)
                        for ordinal, (name, value) in enumerate(query_pairs):
                            if len(name) > 128:
                                diagnostics.append(
                                    IdentityDiagnostic(
                                        code="parameter_name_limit",
                                        stage="query",
                                        position=exchange.position,
                                        message_id=message.core.id,
                                    )
                                )
                                continue
                            role = _parameter_role(name)
                            if role and value:
                                collect(
                                    source_field="url.query",
                                    field_name=name.lower(),
                                    ordinal=ordinal,
                                    item_index=None,
                                    role=role,
                                    trust="request_parameter_assertion",
                                    value=value,
                                    comparison_scope=(
                                        f"parameter:{role}"
                                        if role == "session"
                                        else "identity"
                                    ),
                                )

            segments = (
                parsed_url.path.split("/", options.max_path_segments)
                if parsed_url is not None
                else []
            )
            if len(segments) > options.max_path_segments:
                diagnostics.append(
                    IdentityDiagnostic(
                        code="path_segment_limit",
                        stage="path",
                        position=exchange.position,
                        message_id=message.core.id,
                    )
                )
                segments = segments[: options.max_path_segments]
            for index in range(1, len(segments)):
                if len(segments[index - 1]) > 128 or len(segments[index]) > 128:
                    diagnostics.append(
                        IdentityDiagnostic(
                            code="path_candidate_limit",
                            stage="path",
                            position=exchange.position,
                            message_id=message.core.id,
                        )
                    )
                    continue
                try:
                    collection = unquote(segments[index - 1], errors="strict").lower()
                    candidate = unquote(segments[index], errors="strict")
                except UnicodeError:
                    continue
                role = _path_role(collection)
                if role and (
                    _UUID.fullmatch(candidate) or _DECIMAL_ID.fullmatch(candidate)
                ):
                    collect(
                        source_field="url.path_segment",
                        field_name=collection,
                        ordinal=index,
                        item_index=None,
                        role=role,
                        trust="path_shape_heuristic",
                        value=candidate,
                        comparison_scope="identity",
                        collection_name=collection,
                    )

            form_params = message.post_data_params
            remaining_parameters = max(
                options.max_parameters_per_request - parameter_count, 0
            )
            if len(form_params) > remaining_parameters:
                diagnostics.append(
                    IdentityDiagnostic(
                        code="form_parameter_limit",
                        stage="form",
                        position=exchange.position,
                        message_id=message.core.id,
                    )
                )
                form_params = form_params[:remaining_parameters]
            for item in form_params:
                if len(item.name) > 128:
                    diagnostics.append(
                        IdentityDiagnostic(
                            code="parameter_name_limit",
                            stage="form",
                            position=exchange.position,
                            message_id=message.core.id,
                        )
                    )
                    continue
                role = _parameter_role(item.name)
                if role and item.value:
                    collect(
                        source_field="postData.params",
                        field_name=item.name.lower(),
                        ordinal=item.ordinal,
                        item_index=None,
                        role=role,
                        trust="request_parameter_assertion",
                        value=item.value,
                        comparison_scope=(
                            f"parameter:{role}" if role == "session" else "identity"
                        ),
                    )

            cookies = message.cookies
            if len(cookies) > options.max_cookies_per_request:
                diagnostics.append(
                    IdentityDiagnostic(
                        code="cookie_limit",
                        stage="cookies",
                        position=exchange.position,
                        message_id=message.core.id,
                    )
                )
                cookies = cookies[: options.max_cookies_per_request]
            for cookie in cookies:
                if len(cookie.name) > 128:
                    diagnostics.append(
                        IdentityDiagnostic(
                            code="cookie_name_limit",
                            stage="cookies",
                            position=exchange.position,
                            message_id=message.core.id,
                        )
                    )
                    continue
                cookie_name = cookie.name.lower()
                if cookie_name not in _SESSION_COOKIES:
                    continue
                recognized_auth_cookie_names.append(cookie.name)
                if not cookie.value:
                    continue
                if len(cookie.value) > options.max_credential_bytes:
                    diagnostics.append(
                        IdentityDiagnostic(
                            code="credential_limit",
                            stage="cookies",
                            position=exchange.position,
                            message_id=message.core.id,
                        )
                    )
                    continue
                try:
                    credential_size = len(cookie.value.encode("utf-8"))
                except UnicodeError:
                    credential_size = options.max_credential_bytes + 1
                if credential_size > options.max_credential_bytes:
                    diagnostics.append(
                        IdentityDiagnostic(
                            code="credential_limit",
                            stage="cookies",
                            position=exchange.position,
                            message_id=message.core.id,
                        )
                    )
                    continue
                is_token_cookie = cookie_name in _TOKEN_COOKIES
                collect(
                    source_field="request.cookie",
                    field_name=cookie.name,
                    ordinal=cookie.ordinal,
                    item_index=None,
                    role="credential" if is_token_cookie else "session",
                    trust=(
                        "cookie_credential"
                        if is_token_cookie
                        else "session_cookie_credential"
                    ),
                    value=cookie.value,
                    comparison_scope=f"cookie:{cookie.name}",
                )
                if cookie_name in _JWT_COOKIES:
                    message_signal_ids.extend(
                        add_jwt_claims(
                            message,
                            exchange.occurrence_id,
                            cookie.value,
                            cookie.ordinal,
                            f"cookie.{cookie.name}",
                        )
                    )

            profile_id = identity(
                "request-identity-profile",
                _ANALYZER_VERSION,
                exchange.occurrence_id,
                message.core.id,
                version=1,
            )
            profiles.append(
                RequestIdentityProfile(
                    id=profile_id,
                    message_id=message.core.id,
                    occurrence_id=exchange.occurrence_id,
                    selector=f"/log/entries/{exchange.position}/request",
                    authorization_schemes=tuple(schemes),
                    recognized_auth_cookie_names=tuple(recognized_auth_cookie_names),
                    signal_ids=tuple(message_signal_ids),
                )
            )

    equality_groups = []
    for (scope, value_type, _value), members in value_buckets.items():
        if len(members) < 2:
            continue
        member_ids = tuple(sorted(item.id for item in members))
        group_id = identity(
            "identity-equality-group",
            result.case.case,
            scope,
            value_type,
            *member_ids,
            version=1,
        )
        roles = tuple(sorted({item.semantic_role for item in members}))
        equality_groups.append(
            IdentityEqualityGroup(
                id=group_id,
                value_type=value_type,
                semantic_roles=roles,
                member_signal_ids=member_ids,
            )
        )
    relation_specs = (
        ("subject", "user_reference", "subject_equals_user_reference"),
        ("subject", "resource_reference", "subject_equals_resource_reference"),
        ("tenant", "tenant_reference", "tenant_equals_tenant_reference"),
        (
            "resource_owner_hint",
            "resource_reference",
            "resource_owner_hint_equals_resource_reference",
        ),
    )
    candidate_relations = []
    for group in equality_groups:
        role_set = set(group.semantic_roles)
        for left, right, relation in relation_specs:
            if left not in role_set or right not in role_set:
                continue
            relation_id = identity(
                "identity-candidate-relation",
                group.id,
                relation,
                version=1,
            )
            candidate_relations.append(
                IdentityCandidateRelation(
                    id=relation_id,
                    equality_group_id=group.id,
                    relation=relation,
                    member_signal_ids=group.member_signal_ids,
                )
            )

    skipped_exchanges = len(exchanges) - valid_exchanges
    status = (
        "partial"
        if result.status == "partial" or skipped_exchanges or diagnostics
        else "complete"
    )
    return IdentityAuthorizationAnalysis(
        case=result.case.case,
        source_blob_id=source_blob_id,
        source_receipt_id=source_receipt_id,
        import_status=result.status,
        status=status,
        summary=IdentitySummary(
            discovered_exchanges=len(exchanges),
            processed_exchanges=valid_exchanges,
            skipped_exchanges=skipped_exchanges,
            request_messages=request_count,
            signals=len(signals),
            equality_groups=len(equality_groups),
            candidate_relations=len(candidate_relations),
            jwt_tokens_examined=jwt_tokens_examined,
        ),
        requests=tuple(profiles),
        signals=tuple(signals),
        equality_groups=tuple(equality_groups),
        candidate_relations=tuple(candidate_relations),
        diagnostics=tuple(diagnostics),
    )
