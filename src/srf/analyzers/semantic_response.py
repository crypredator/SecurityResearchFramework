"""Conservative offline analysis of explicitly observed HTTP response signals."""

import json
import re
from typing import Annotated, Literal

from pydantic import Field

from srf.core.models import Digest, DomainModel, identity
from srf.integrations.http.models import (
    ImportResult,
    NormalizedExchange,
    NormalizedMessage,
)

_ANALYZER = "semantic-response"
_ANALYZER_VERSION = "1"
_RULESET_VERSION = "1"
_JSON_MEDIA_TYPES = frozenset({"json"})
_IMPORT_DIAGNOSTIC_CODES = frozenset(
    {
        "invalid_body",
        "invalid_compression",
        "text_limit",
        "encoded_limit",
        "unsupported_encoding",
        "invalid_base64",
        "decoded_limit",
        "invalid_post_data_params",
        "invalid_post_data_param",
        "invalid_cookies",
        "invalid_cookie",
        "invalid_field",
        "invalid_header",
        "time_limit",
        "invalid_stream",
        "read_failed",
        "artifact_limit",
        "registration_conflict",
        "invalid_container",
        "invalid_profile",
        "invalid_entries",
        "entry_hard_limit",
        "entry_limit",
        "invalid_entry",
        "message_conflict",
        "missing_or_invalid_message",
    }
)
_IMPORT_DIAGNOSTIC_STAGES = frozenset(
    {"read", "registration", "container", "record", "message"}
)


class SemanticOptions(DomainModel):
    max_exchanges: Annotated[int, Field(gt=0, le=100_000)] = 100_000
    max_diagnostics: Annotated[int, Field(gt=0, le=100_000)] = 10_000
    max_messages_per_exchange: Annotated[int, Field(gt=0, le=16)] = 4
    max_json_bytes: Annotated[int, Field(gt=0, le=1 << 20)] = 1 << 20
    max_total_json_bytes: Annotated[int, Field(gt=0, le=64 << 20)] = 16 << 20
    max_json_depth: Annotated[int, Field(gt=0, le=64)] = 64
    max_json_nodes: Annotated[int, Field(gt=0, le=20_000)] = 20_000
    max_signals_per_response: Annotated[int, Field(gt=0, le=128)] = 128
    max_total_signals: Annotated[int, Field(gt=0, le=100_000)] = 100_000


class SemanticDiagnostic(DomainModel):
    code: str
    stage: str
    position: int | None = None
    message_id: Digest | None = None
    severity: Literal["info", "warning", "error"] = "warning"


class TransportObservation(DomainModel):
    status_code: int | None = None
    status_class: Literal["1xx", "2xx", "3xx", "4xx", "5xx", "unknown"]
    http_version: str | None = None
    body_state: Literal[
        "present", "empty", "omitted", "unavailable", "truncated", "parse_error"
    ]
    redirect_metadata_present: bool
    location_header_count: Annotated[int, Field(ge=0)]
    redirect_metadata_conflict: bool


class SemanticEvidence(DomainModel):
    id: Digest
    response_message_id: Digest
    occurrence_id: Digest
    selector: str
    json_pointer: str
    field_name: Literal["error", "errors", "success", "ok"]
    signal_kind: Literal["error_indicator", "negative_flag", "positive_flag"]
    value_type: Literal["boolean", "string", "object", "array", "number", "null"]
    value_shape: Literal["true", "false", "empty", "non_empty", "not_applicable"]
    confidence: Literal["high", "medium"]
    alternative_explanations: tuple[str, ...] = ()


class ResponseAssessment(DomainModel):
    id: Digest
    exchange_position: Annotated[int, Field(ge=0)]
    request_message_id: Digest | None = None
    response_message_id: Digest
    occurrence_id: Digest
    selector: str
    transport: TransportObservation
    json_state: Literal[
        "parsed",
        "unsupported_media_type",
        "conflicting_media_type",
        "conflicting_charset",
        "unsupported_charset",
        "body_unavailable",
        "empty_body",
        "body_limit",
        "total_body_limit",
        "invalid_encoding",
        "malformed_json",
        "duplicate_json_key",
        "json_resource_limit",
    ]
    application_status: Literal[
        "explicit_failure_signal",
        "explicit_success_flag",
        "conflicting_signals",
        "no_recognized_signal",
        "unknown",
    ]
    application_confidence: Literal["high", "medium", "not_assessed"]
    business_operation_status: Literal["unknown"] = "unknown"
    business_status_reason: str = "no_endpoint_specific_business_contract"
    evidence: tuple[SemanticEvidence, ...] = ()
    alternative_explanations: tuple[str, ...] = ()


class SemanticSummary(DomainModel):
    discovered_exchanges: Annotated[int, Field(ge=0)] = 0
    processed_exchanges: Annotated[int, Field(ge=0)] = 0
    skipped_exchanges: Annotated[int, Field(ge=0)] = 0
    response_messages: Annotated[int, Field(ge=0)] = 0
    assessed_responses: Annotated[int, Field(ge=0)] = 0
    unknown_application_status: Annotated[int, Field(ge=0)] = 0
    explicit_failure_signals: Annotated[int, Field(ge=0)] = 0
    explicit_success_flags: Annotated[int, Field(ge=0)] = 0
    conflicting_signals: Annotated[int, Field(ge=0)] = 0
    evidence_count: Annotated[int, Field(ge=0)] = 0


class SemanticResponseAnalysis(DomainModel):
    analyzer: str = _ANALYZER
    analyzer_version: str = _ANALYZER_VERSION
    ruleset_version: str = _RULESET_VERSION
    case: str
    source_blob_id: Digest | None = None
    source_receipt_id: Digest | None = None
    import_status: Literal["complete", "partial", "failed"]
    status: Literal["complete", "partial", "failed"]
    summary: SemanticSummary
    responses: tuple[ResponseAssessment, ...] = ()
    diagnostics: tuple[SemanticDiagnostic, ...] = ()


class _DuplicateJsonKey(ValueError):
    pass


class _JsonLimit(ValueError):
    pass


class _DiagnosticBuffer(list[SemanticDiagnostic]):
    def __init__(self, limit: int):
        super().__init__()
        self.limit = limit
        self.seen: set[tuple] = set()
        self.limit_reported = False

    def append(self, item: SemanticDiagnostic):
        key = (item.code, item.stage, item.position, item.message_id)
        if key in self.seen or len(self) >= self.limit:
            return
        if len(self) == self.limit - 1 and item.code != "diagnostic_limit":
            if not self.limit_reported:
                super().append(
                    SemanticDiagnostic(code="diagnostic_limit", stage="analysis")
                )
                self.seen.add(("diagnostic_limit", "analysis", None, None))
                self.limit_reported = True
            return
        super().append(item)
        self.seen.add(key)


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateJsonKey
        result[key] = value
    return result


def _reject_constant(_value):
    raise ValueError("non_json_constant")


def _json_limits(root, options: SemanticOptions):
    stack = [(root, 1)]
    nodes = 0
    while stack:
        value, depth = stack.pop()
        nodes += 1
        if nodes > options.max_json_nodes or depth > options.max_json_depth:
            raise _JsonLimit
        if isinstance(value, dict):
            stack.extend((child, depth + 1) for child in value.values())
        elif isinstance(value, list):
            stack.extend((child, depth + 1) for child in value)


def _media_type(value: str | None) -> str | None:
    if not isinstance(value, str):
        return None
    if len(value) > 1024:
        return None
    media_type = value.split(";", 1)[0].strip().lower()
    if "/" not in media_type or any(char.isspace() for char in media_type):
        return None
    return media_type


def _charsets(value: str | None) -> tuple[str, ...]:
    if not isinstance(value, str):
        return ()
    return tuple(
        match.group(1).lower()
        for match in re.finditer(r"(?i)\bcharset\s*=\s*[\"']?([^;\"'\s]+)", value)
    )


def _is_json_media_type(value: str) -> bool:
    major, _, minor = value.partition("/")
    return major == "application" and (
        minor in _JSON_MEDIA_TYPES or minor.endswith("+json")
    )


def _json_body(
    message: NormalizedMessage,
    options: SemanticOptions,
    remaining_total_bytes: int,
):
    body = message.body
    if body.state == "truncated":
        return None, "body_limit", 0
    if body.state == "empty":
        return None, "empty_body", 0
    if body.state != "present":
        return None, "body_unavailable", 0

    header_values = [
        item.value for item in message.headers if item.name.lower() == "content-type"
    ]
    declared_types = []
    declared_charsets = []
    for value in header_values:
        media_type = _media_type(value)
        if media_type is None:
            return None, "conflicting_media_type", 0
        declared_types.append(media_type)
        declared_charsets.extend(_charsets(value))

    body_type = _media_type(body.mime_type)
    if body.mime_type is not None and body_type is None:
        return None, "conflicting_media_type", 0
    if body_type is not None:
        declared_types.append(body_type)
        declared_charsets.extend(_charsets(body.mime_type))

    if len(set(declared_types)) > 1:
        return None, "conflicting_media_type", 0
    if not declared_types or not _is_json_media_type(declared_types[0]):
        return None, "unsupported_media_type", 0
    if len(set(declared_charsets)) > 1:
        return None, "conflicting_charset", 0
    charset = declared_charsets[0] if declared_charsets else "utf-8"
    if charset not in {"utf8", "utf-8", "utf-8-sig"}:
        return None, "unsupported_charset", 0

    try:
        if body.decoded is not None:
            raw = body.decoded
        elif body.text is not None:
            if len(body.text) > options.max_json_bytes:
                return None, "body_limit", 0
            raw = body.text.encode("utf-8", errors="strict")
        else:
            return None, "body_unavailable", 0
    except UnicodeError:
        return None, "invalid_encoding", 0

    if len(raw) > options.max_json_bytes:
        return None, "body_limit", len(raw)
    if len(raw) > remaining_total_bytes:
        return None, "total_body_limit", 0
    try:
        text = raw.decode("utf-8-sig", errors="strict")
    except UnicodeError:
        return None, "invalid_encoding", len(raw)

    try:
        root = json.loads(
            text,
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
        _json_limits(root, options)
    except _DuplicateJsonKey:
        return None, "duplicate_json_key", len(raw)
    except _JsonLimit:
        return None, "json_resource_limit", len(raw)
    except (ValueError, RecursionError):
        return None, "malformed_json", len(raw)
    return root, "parsed", len(raw)


def _value_type(value) -> str:
    if value is None:
        return "null"
    if type(value) is bool:
        return "boolean"
    if isinstance(value, str):
        return "string"
    if isinstance(value, dict):
        return "object"
    if isinstance(value, list):
        return "array"
    return "number"


def _json_pointer(key: str) -> str:
    return "/" + key.replace("~", "~0").replace("/", "~1")


def _error_indicator(value):
    if type(value) is bool:
        return ("error_indicator", "true", "high") if value else None
    if isinstance(value, str):
        if value.strip():
            return "error_indicator", "non_empty", "medium"
        return None
    if isinstance(value, (dict, list)):
        if value:
            return "error_indicator", "non_empty", "medium"
        return None
    return None


def _extract_signals(
    root,
    message: NormalizedMessage,
    assessment_id: str,
    occurrence_id: str,
    selector: str,
    options: SemanticOptions,
    remaining_total: int,
):
    if not isinstance(root, dict):
        return (), "no_recognized_signal", "not_assessed", (), False

    signals = []
    diagnostics = []
    positive = False
    negative = False
    negative_high_confidence = False
    ambiguous = False

    for field in ("error", "errors", "success", "ok"):
        if field not in root:
            continue
        value = root[field]
        signal = None
        if field in {"error", "errors"}:
            signal = _error_indicator(value)
            if (
                value is not None
                and signal is None
                and not (type(value) is bool and value is False)
                and not (isinstance(value, (str, dict, list)) and not value)
            ):
                ambiguous = True
                diagnostics.append("ambiguous_error_field_type")
        elif type(value) is bool:
            if value:
                signal = ("positive_flag", "true", "high")
                positive = True
            else:
                signal = ("negative_flag", "false", "high")
                negative = True
                negative_high_confidence = True
        else:
            ambiguous = True
            diagnostics.append("ambiguous_application_flag_type")

        if signal is None:
            continue
        kind, shape, confidence = signal
        if kind == "error_indicator":
            negative = True
            negative_high_confidence = negative_high_confidence or confidence == "high"
        evidence_id = identity(
            "semantic-response-evidence",
            assessment_id,
            field,
            kind,
            version=1,
        )
        alternatives = (
            ("error_field_may_describe_nested_or_prior_event",)
            if kind == "error_indicator"
            else ("application_flag_not_business_outcome",)
        )
        signals.append(
            SemanticEvidence(
                id=evidence_id,
                response_message_id=message.core.id,
                occurrence_id=occurrence_id,
                selector=selector,
                json_pointer=_json_pointer(field),
                field_name=field,
                signal_kind=kind,
                value_type=_value_type(value),
                value_shape=shape,
                confidence=confidence,
                alternative_explanations=alternatives,
            )
        )

    if len(signals) > options.max_signals_per_response:
        return (
            (),
            "unknown",
            "not_assessed",
            tuple(diagnostics + ["response_signal_limit"]),
            True,
        )
    if len(signals) > remaining_total:
        return (
            (),
            "unknown",
            "not_assessed",
            tuple(diagnostics + ["total_signal_limit"]),
            True,
        )

    if ambiguous:
        status = "unknown"
        confidence = "not_assessed"
    elif positive and negative:
        status = "conflicting_signals"
        confidence = "medium"
    elif negative:
        status = "explicit_failure_signal"
        confidence = "high" if negative_high_confidence else "medium"
    elif positive:
        status = "explicit_success_flag"
        confidence = "high"
    else:
        status = "no_recognized_signal"
        confidence = "not_assessed"
    return tuple(signals), status, confidence, tuple(diagnostics), False


def _transport(message: NormalizedMessage) -> TransportObservation:
    status = message.status
    status_class = (
        f"{status // 100}xx"
        if type(status) is int and 100 <= status <= 599
        else "unknown"
    )
    locations = [
        item.value for item in message.headers if item.name.lower() == "location"
    ]
    redirect_values = [value for value in (message.redirect_url, *locations) if value]
    redirect_conflict = any(len(value) > 4096 for value in redirect_values)
    if not redirect_conflict:
        redirect_conflict = len(set(redirect_values)) > 1
    return TransportObservation(
        status_code=status,
        status_class=status_class,
        http_version=(
            message.version
            if isinstance(message.version, str)
            and len(message.version) <= 16
            and message.version
            in {"HTTP/0.9", "HTTP/1.0", "HTTP/1.1", "HTTP/2", "HTTP/2.0", "HTTP/3"}
            else None
        ),
        body_state=message.body.state,
        redirect_metadata_present=bool(redirect_values),
        location_header_count=len(locations),
        redirect_metadata_conflict=redirect_conflict,
    )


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
        if message.core.id in seen_message_ids:
            return False
        seen_message_ids.add(message.core.id)
        direction = message.core.direction
        expected_selector = f"/log/entries/{exchange.position}/{direction}"
        if (
            canonical_messages.get(message.core.id) != message.core
            or occurrence.id not in message.core.occurrence_ids
            or message.core.protocol != "HTTP"
            or direction not in {"request", "response"}
            or message.selector != expected_selector
        ):
            return False
    return True


def analyze_semantic_responses(
    result: ImportResult, options: SemanticOptions = SemanticOptions()
) -> SemanticResponseAnalysis:
    """Extract explicit JSON response signals without inferring business success."""
    diagnostics = _DiagnosticBuffer(options.max_diagnostics)
    for item in result.diagnostics:
        diagnostics.append(
            SemanticDiagnostic(
                code=(
                    item.code
                    if item.code in _IMPORT_DIAGNOSTIC_CODES
                    else "import_diagnostic"
                ),
                stage=(
                    f"import.{item.stage}"
                    if item.stage in _IMPORT_DIAGNOSTIC_STAGES
                    else "import"
                ),
                position=(
                    item.position
                    if item.position is None or item.position >= 0
                    else None
                ),
                severity=item.severity
                if item.severity in {"info", "warning", "error"}
                else "warning",
            )
        )
    source_blob_id = result.receipt.blob_id if result.receipt else None
    source_receipt_id = result.receipt.id if result.receipt else None
    empty_summary = SemanticSummary()
    if result.status == "failed":
        return SemanticResponseAnalysis(
            case=result.case.case,
            source_blob_id=source_blob_id,
            source_receipt_id=source_receipt_id,
            import_status="failed",
            status="failed",
            summary=empty_summary,
            diagnostics=tuple(diagnostics),
        )

    receipts = {item.id: item for item in result.case.receipts}
    if result.receipt is None or receipts.get(result.receipt.id) != result.receipt:
        diagnostics.append(
            SemanticDiagnostic(code="receipt_provenance_mismatch", stage="validation")
        )
        return SemanticResponseAnalysis(
            case=result.case.case,
            import_status=result.status,
            status="failed",
            summary=empty_summary,
            diagnostics=tuple(diagnostics),
        )

    exchanges = result.exchanges
    process_count = min(len(exchanges), options.max_exchanges)
    skipped = len(exchanges) - process_count
    if skipped:
        diagnostics.append(
            SemanticDiagnostic(
                code="exchange_limit",
                stage="analysis",
                position=process_count,
            )
        )

    linked_occurrences = {
        item.occurrence_id
        for item in result.case.receipt_occurrence_links
        if item.receipt_id == result.receipt.id
    }
    occurrences = {item.id: item for item in result.case.occurrences}
    canonical_messages = {item.id: item for item in result.case.messages}

    assessments = []
    seen_exchange_occurrences: set[str] = set()
    seen_response_ids: set[tuple[str, str]] = set()
    processed_exchanges = 0
    total_evidence = 0
    total_json_bytes = 0
    response_count = 0
    unknown_count = 0
    failure_count = 0
    success_count = 0
    conflict_count = 0

    for exchange in exchanges[:process_count]:
        if not exchange.messages:
            diagnostics.append(
                SemanticDiagnostic(
                    code="exchange_no_messages",
                    stage="messages",
                    position=exchange.position,
                )
            )
            continue
        if len(exchange.messages) > options.max_messages_per_exchange:
            diagnostics.append(
                SemanticDiagnostic(
                    code="exchange_message_limit",
                    stage="messages",
                    position=exchange.position,
                )
            )
            continue
        if not _valid_exchange(
            exchange,
            result.receipt.blob_id,
            linked_occurrences,
            occurrences,
            canonical_messages,
            options.max_messages_per_exchange,
        ):
            diagnostics.append(
                SemanticDiagnostic(
                    code="exchange_provenance_mismatch",
                    stage="validation",
                    position=exchange.position,
                )
            )
            continue
        if exchange.occurrence_id in seen_exchange_occurrences:
            diagnostics.append(
                SemanticDiagnostic(
                    code="duplicate_exchange_reference",
                    stage="validation",
                    position=exchange.position,
                )
            )
            continue
        seen_exchange_occurrences.add(exchange.occurrence_id)
        processed_exchanges += 1

        requests = [
            item for item in exchange.messages if item.core.direction == "request"
        ]
        responses = [
            item for item in exchange.messages if item.core.direction == "response"
        ]
        request_id = (
            requests[0].core.id if len(requests) == 1 and len(responses) <= 1 else None
        )
        if len(requests) > 1 and responses:
            diagnostics.append(
                SemanticDiagnostic(
                    code="ambiguous_request_pairing",
                    stage="exchange",
                    position=exchange.position,
                )
            )
        if len(responses) > 1 and requests:
            diagnostics.append(
                SemanticDiagnostic(
                    code="ambiguous_response_pairing",
                    stage="exchange",
                    position=exchange.position,
                )
            )

        for message in responses:
            response_key = (exchange.occurrence_id, message.core.id)
            if response_key in seen_response_ids:
                diagnostics.append(
                    SemanticDiagnostic(
                        code="duplicate_response_reference",
                        stage="validation",
                        position=exchange.position,
                        message_id=message.core.id,
                    )
                )
                continue
            seen_response_ids.add(response_key)
            response_count += 1
            selector = f"/log/entries/{exchange.position}/{message.core.direction}"
            assessment_id = identity(
                "semantic-response-assessment",
                _ANALYZER_VERSION,
                _RULESET_VERSION,
                exchange.occurrence_id,
                message.core.id,
                version=1,
            )
            transport = _transport(message)
            if transport.redirect_metadata_conflict:
                diagnostics.append(
                    SemanticDiagnostic(
                        code="redirect_metadata_conflict",
                        stage="transport",
                        position=exchange.position,
                        message_id=message.core.id,
                    )
                )

            root, json_state, consumed_bytes = _json_body(
                message,
                options,
                options.max_total_json_bytes - total_json_bytes,
            )
            total_json_bytes += consumed_bytes
            if json_state not in {
                "parsed",
                "unsupported_media_type",
                "empty_body",
            }:
                diagnostics.append(
                    SemanticDiagnostic(
                        code=f"json_{json_state}",
                        stage="json",
                        position=exchange.position,
                        message_id=message.core.id,
                    )
                )
            if json_state == "parsed":
                evidence, app_status, confidence, signal_diagnostics, limited = (
                    _extract_signals(
                        root,
                        message,
                        assessment_id,
                        exchange.occurrence_id,
                        selector,
                        options,
                        options.max_total_signals - total_evidence,
                    )
                )
                for code in signal_diagnostics:
                    diagnostics.append(
                        SemanticDiagnostic(
                            code=code,
                            stage="signals",
                            position=exchange.position,
                            message_id=message.core.id,
                        )
                    )
                if limited:
                    json_state = "json_resource_limit"
                else:
                    total_evidence += len(evidence)
            else:
                evidence = ()
                app_status = "unknown"
                confidence = "not_assessed"

            if transport.redirect_metadata_present:
                alternatives = ("redirect_target_not_followed",)
            else:
                alternatives = ()
            if app_status == "explicit_success_flag":
                alternatives += ("application_flag_not_business_outcome",)
            if evidence:
                alternatives += (
                    "response_may_be_generated_by_intermediary",
                    "response_may_be_cached",
                )
            if message.body.state in {
                "truncated",
                "unavailable",
                "omitted",
                "parse_error",
            } or json_state in {
                "body_limit",
                "total_body_limit",
                "body_unavailable",
                "invalid_encoding",
                "unsupported_charset",
                "conflicting_charset",
                "conflicting_media_type",
            }:
                alternatives += ("body_visibility_limited",)

            assessment = ResponseAssessment(
                id=assessment_id,
                exchange_position=exchange.position,
                request_message_id=request_id,
                response_message_id=message.core.id,
                occurrence_id=exchange.occurrence_id,
                selector=selector,
                transport=transport,
                json_state=json_state,
                application_status=app_status,
                application_confidence=confidence,
                evidence=evidence,
                alternative_explanations=alternatives,
            )
            assessments.append(assessment)
            if app_status == "unknown":
                unknown_count += 1
            elif app_status == "explicit_failure_signal":
                failure_count += 1
            elif app_status == "explicit_success_flag":
                success_count += 1
            elif app_status == "conflicting_signals":
                conflict_count += 1

    skipped_exchanges = len(exchanges) - processed_exchanges
    status = (
        "partial"
        if result.status == "partial" or skipped_exchanges or diagnostics
        else "complete"
    )
    return SemanticResponseAnalysis(
        case=result.case.case,
        source_blob_id=source_blob_id,
        source_receipt_id=source_receipt_id,
        import_status=result.status,
        status=status,
        summary=SemanticSummary(
            discovered_exchanges=len(exchanges),
            processed_exchanges=processed_exchanges,
            skipped_exchanges=skipped_exchanges,
            response_messages=response_count,
            assessed_responses=len(assessments),
            unknown_application_status=unknown_count,
            explicit_failure_signals=failure_count,
            explicit_success_flags=success_count,
            conflicting_signals=conflict_count,
            evidence_count=total_evidence,
        ),
        responses=tuple(assessments),
        diagnostics=tuple(diagnostics),
    )
