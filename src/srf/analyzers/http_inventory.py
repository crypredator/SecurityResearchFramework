"""Deterministic, offline inventory of observed HTTP endpoints and operations."""

import ipaddress
import re
from collections import Counter
from typing import Annotated, Literal
from urllib.parse import parse_qsl, urlsplit

from pydantic import Field

from srf.core.models import Digest, DomainModel, References, Text, identity
from srf.integrations.http.models import (
    ImportResult,
    NormalizedExchange,
    NormalizedMessage,
)

_METHOD_TOKEN = re.compile(r"[!#$%&'*+\-.^_\x60|~0-9A-Za-z]+\Z")
_SAFE_PARAMETER_NAME = re.compile(r"[A-Za-z0-9_.-]{1,64}\Z")
_SENSITIVE_PARAMETER_NAME_PATTERNS = (
    re.compile(r"gh[pousr]_[A-Za-z0-9]{30,255}\Z"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,240}\Z"),
    re.compile(r"AIza[0-9A-Za-z_-]{35}\Z"),
    re.compile(r"(?:AKIA|ASIA)[A-Z0-9]{16}\Z"),
    re.compile(r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{12,}\Z"),
    re.compile(r"[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*\Z"),
)
_DEFAULT_PORTS = {"http": 80, "https": 443}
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


class InventoryOptions(DomainModel):
    max_exchanges: Annotated[int, Field(gt=0, le=100_000)] = 100_000
    max_messages_per_exchange: Annotated[int, Field(gt=0, le=16)] = 4
    max_url_bytes: Annotated[int, Field(gt=0, le=1 << 20)] = 1 << 20
    max_diagnostics: Annotated[int, Field(gt=0, le=100_000)] = 10_000
    max_parameters_per_message: Annotated[int, Field(gt=0, le=4096)] = 256
    max_parameter_occurrences: Annotated[int, Field(gt=0, le=1_000_000)] = 100_000


class InventoryDiagnostic(DomainModel):
    code: Text
    stage: Text
    position: int | None = None
    slot: int | None = None
    message_id: Digest | None = None
    severity: Literal["info", "warning", "error"] = "warning"


class _DiagnosticBuffer(list[InventoryDiagnostic]):
    def __init__(self, limit: int):
        super().__init__()
        self.limit = limit
        self.seen: set[tuple] = set()
        self.limit_reported = False

    def append(self, item: InventoryDiagnostic):
        key = (item.code, item.stage, item.position, item.slot, item.message_id)
        if key in self.seen or len(self) >= self.limit:
            return
        if len(self) == self.limit - 1 and item.code != "diagnostic_limit":
            if not self.limit_reported:
                super().append(
                    InventoryDiagnostic(code="diagnostic_limit", stage="inventory")
                )
                self.seen.add(("diagnostic_limit", "inventory", None, None, None))
                self.limit_reported = True
            return
        super().append(item)
        self.seen.add(key)


class ParameterEvidence(DomainModel):
    message_id: Digest
    occurrence_id: Digest
    selector: Text
    source_field: Literal["url.query", "postData.params"]
    ordinal: Annotated[int, Field(ge=0)]


class ParameterInventoryItem(DomainModel):
    id: Digest
    location: Literal["query", "form"]
    name: str
    occurrence_count: Annotated[int, Field(ge=1)]
    request_count: Annotated[int, Field(ge=1)]
    evidence: tuple[ParameterEvidence, ...]


class ResponseEvidence(DomainModel):
    message_id: Digest
    selector: Text
    status: int | None = None


class OperationEvidence(DomainModel):
    position: Annotated[int, Field(ge=0)]
    request_message_id: Digest
    occurrence_ids: References
    selector: Text
    responses: tuple[ResponseEvidence, ...] = ()


class StatusCount(DomainModel):
    status: int
    count: Annotated[int, Field(ge=1)]


class HttpOperation(DomainModel):
    id: Digest
    endpoint_id: Digest
    method: str | None
    request_count: Annotated[int, Field(ge=1)]
    response_count: Annotated[int, Field(ge=0)]
    response_without_status_count: Annotated[int, Field(ge=0)]
    response_status_counts: tuple[StatusCount, ...] = ()
    parameters: tuple[ParameterInventoryItem, ...] = ()
    evidence: tuple[OperationEvidence, ...]


class HttpEndpoint(DomainModel):
    id: Digest
    origin: Text
    path: Text
    request_count: Annotated[int, Field(ge=1)]
    operations: tuple[HttpOperation, ...]


class UnattributedMessage(DomainModel):
    message_id: Digest
    occurrence_ids: References
    position: Annotated[int, Field(ge=0)]
    direction: Literal["request", "response", "inbound", "outbound", "unknown"]
    selector: Text
    reason: Text


class InventorySummary(DomainModel):
    discovered_records: Annotated[int, Field(ge=0)] = 0
    discovered_exchanges: Annotated[int, Field(ge=0)] = 0
    processed_exchanges: Annotated[int, Field(ge=0)] = 0
    skipped_exchanges: Annotated[int, Field(ge=0)] = 0
    request_messages: Annotated[int, Field(ge=0)] = 0
    response_messages: Annotated[int, Field(ge=0)] = 0
    endpoint_count: Annotated[int, Field(ge=0)] = 0
    operation_count: Annotated[int, Field(ge=0)] = 0
    unattributed_messages: Annotated[int, Field(ge=0)] = 0
    parameter_occurrences: Annotated[int, Field(ge=0)] = 0


class HttpInventory(DomainModel):
    analyzer: str = "http-inventory"
    analyzer_version: str = "1"
    case: Text
    source_blob_id: Digest | None = None
    source_receipt_id: Digest | None = None
    import_status: Literal["complete", "partial", "failed"]
    status: Literal["complete", "partial", "failed"]
    summary: InventorySummary
    endpoints: tuple[HttpEndpoint, ...] = ()
    unattributed_messages: tuple[UnattributedMessage, ...] = ()
    diagnostics: tuple[InventoryDiagnostic, ...] = ()


def _canonical_url(value: str | None, max_url_bytes: int):
    if not isinstance(value, str) or not value:
        return None, "missing_url"
    if len(value) > max_url_bytes:
        return None, "url_limit"
    try:
        if len(value.encode("utf-8", errors="strict")) > max_url_bytes:
            return None, "url_limit"
        if any(ord(char) <= 0x20 or ord(char) == 0x7F for char in value):
            return None, "invalid_url"
        parts = urlsplit(value)
        scheme = parts.scheme.lower()
        if scheme not in _DEFAULT_PORTS or not parts.netloc:
            return None, "unsupported_url_scheme" if scheme else "invalid_url"
        host = parts.hostname
        if not host or "%" in host:
            return None, "invalid_url"
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            if host.endswith("."):
                host = host[:-1]
            if not host or host.endswith("."):
                return None, "invalid_url"
            host = host.encode("idna").decode("ascii").lower()
            labels = host.split(".")
            if len(host) > 253 or any(not label or len(label) > 63 for label in labels):
                return None, "invalid_url"
        else:
            host = address.compressed.lower()
        port = parts.port
        if port == _DEFAULT_PORTS[scheme]:
            port = None
        authority = f"[{host}]" if ":" in host else host
        if port is not None:
            authority = f"{authority}:{port}"
        origin = f"{scheme}://{authority}"
        path = parts.path or "/"
        path.encode("utf-8", errors="strict")
        has_userinfo = parts.username is not None or parts.password is not None
        return (origin, path, parts.query, has_userinfo), None
    except (UnicodeError, ValueError):
        return None, "invalid_url"


def _safe_parameter_name(value: str) -> str:
    if not _SAFE_PARAMETER_NAME.fullmatch(value):
        return "field"
    if value.isdigit() and len(value) >= 8:
        return "field"
    if any(pattern.fullmatch(value) for pattern in _SENSITIVE_PARAMETER_NAME_PATTERNS):
        return "field"
    try:
        ipaddress.ip_address(value)
    except ValueError:
        pass
    else:
        return "field"
    return value


def _source_selector(position: int, direction: str) -> str:
    safe_direction = (
        direction
        if direction in {"request", "response", "inbound", "outbound", "unknown"}
        else "unknown"
    )
    return f"/log/entries/{position}/{safe_direction}"


def _valid_exchange(
    exchange: NormalizedExchange,
    receipt_blob_id: str,
    linked_occurrences: set[str],
    occurrences: dict[str, object],
    max_messages_per_exchange: int,
) -> bool:
    occurrence = occurrences.get(exchange.occurrence_id)
    return bool(
        occurrence is not None
        and occurrence.position == exchange.position
        and occurrence.blob_id == receipt_blob_id
        and occurrence.id in linked_occurrences
        and exchange.messages
        and len(exchange.messages) <= max_messages_per_exchange
    )


def _add_unattributed(
    output: list[UnattributedMessage],
    diagnostics: list[InventoryDiagnostic],
    message: NormalizedMessage,
    occurrence_id: str,
    position: int,
    reason: str,
) -> None:
    output.append(
        UnattributedMessage(
            message_id=message.core.id,
            occurrence_ids=(occurrence_id,),
            position=position,
            direction=message.core.direction,
            selector=_source_selector(position, message.core.direction),
            reason=reason,
        )
    )
    diagnostics.append(
        InventoryDiagnostic(
            code=reason,
            stage="message",
            position=position,
            slot=message.core.position,
            message_id=message.core.id,
        )
    )


def analyze_http_inventory(
    result: ImportResult, options: InventoryOptions = InventoryOptions()
) -> HttpInventory:
    """Group only explicitly observed HTTP requests; never perform network I/O."""
    diagnostics = _DiagnosticBuffer(options.max_diagnostics)
    for item in result.diagnostics:
        diagnostics.append(
            InventoryDiagnostic(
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
                slot=item.slot if item.slot is None or item.slot >= 0 else None,
                severity=item.severity
                if item.severity in {"info", "warning", "error"}
                else "warning",
            )
        )
    summary = InventorySummary(discovered_records=result.summary.discovered_records)
    source_blob_id = result.receipt.blob_id if result.receipt else None
    source_receipt_id = result.receipt.id if result.receipt else None

    if result.status == "failed":
        return HttpInventory(
            case=result.case.case,
            source_blob_id=source_blob_id,
            source_receipt_id=source_receipt_id,
            import_status="failed",
            status="failed",
            summary=summary,
            diagnostics=tuple(diagnostics),
        )

    case_receipts = {item.id: item for item in result.case.receipts}
    if result.receipt is None or case_receipts.get(result.receipt.id) != result.receipt:
        diagnostics.append(
            InventoryDiagnostic(
                code="receipt_provenance_mismatch",
                stage="validation",
            )
        )
        return HttpInventory(
            case=result.case.case,
            import_status=result.status,
            status="failed",
            summary=summary,
            diagnostics=tuple(diagnostics),
        )

    receipt_occurrence_ids = {
        link.occurrence_id
        for link in result.case.receipt_occurrence_links
        if link.receipt_id == result.receipt.id
    }
    exchanges = result.exchanges
    summary = summary.model_copy(update={"discovered_exchanges": len(exchanges)})
    process_count = min(len(exchanges), options.max_exchanges)
    skipped_exchanges = len(exchanges) - process_count
    if skipped_exchanges:
        diagnostics.append(
            InventoryDiagnostic(
                code="exchange_limit",
                stage="inventory",
                position=process_count,
            )
        )

    endpoint_builders: dict[tuple[str, str], dict] = {}
    case_occurrences = {item.id: item for item in result.case.occurrences}
    case_messages = {item.id: item for item in result.case.messages}
    seen_message_ids: set[str] = set()
    unattributed: list[UnattributedMessage] = []
    parameter_occurrences = 0
    parameter_limit_reported = False
    request_count = 0
    response_count = 0

    def add_parameters(
        operation: dict, message: NormalizedMessage, url_query: str, position: int
    ):
        nonlocal parameter_occurrences, parameter_limit_reported
        names: list[tuple[str, str, int, str]] = []
        if url_query:
            try:
                query_pairs = parse_qsl(
                    url_query,
                    keep_blank_values=True,
                    strict_parsing=False,
                    encoding="utf-8",
                    errors="strict",
                    max_num_fields=options.max_parameters_per_message,
                )
            except (UnicodeError, ValueError):
                diagnostics.append(
                    InventoryDiagnostic(
                        code="query_parameter_limit_or_parse_error",
                        stage="parameters",
                        position=position,
                        slot=message.core.position,
                        message_id=message.core.id,
                    )
                )
                query_pairs = []
            names.extend(
                ("query", name, ordinal, "url.query")
                for ordinal, (name, _) in enumerate(query_pairs)
            )

        form_params = message.post_data_params
        if len(form_params) > options.max_parameters_per_message:
            diagnostics.append(
                InventoryDiagnostic(
                    code="form_parameter_limit",
                    stage="parameters",
                    position=position,
                    slot=message.core.position,
                    message_id=message.core.id,
                )
            )
        names.extend(
            ("form", item.name, item.ordinal, "postData.params")
            for item in form_params[: options.max_parameters_per_message]
        )

        if len(names) > options.max_parameters_per_message:
            diagnostics.append(
                InventoryDiagnostic(
                    code="per_message_parameter_limit",
                    stage="parameters",
                    position=position,
                    slot=message.core.position,
                    message_id=message.core.id,
                )
            )
            names = names[: options.max_parameters_per_message]

        for location, name, ordinal, source_field in names:
            if parameter_occurrences >= options.max_parameter_occurrences:
                if not parameter_limit_reported:
                    diagnostics.append(
                        InventoryDiagnostic(
                            code="parameter_evidence_limit",
                            stage="parameters",
                            position=position,
                            slot=message.core.position,
                            message_id=message.core.id,
                        )
                    )
                    parameter_limit_reported = True
                break
            safe_name = _safe_parameter_name(name)
            key = (location, safe_name)
            item = operation["parameters"].get(key)
            if item is None:
                item = {
                    "id": identity(
                        "http-parameter",
                        operation["id"],
                        location,
                        safe_name,
                        version=1,
                    ),
                    "location": location,
                    "name": safe_name,
                    "occurrence_count": 0,
                    "request_ids": set(),
                    "evidence": [],
                }
                operation["parameters"][key] = item
            item["occurrence_count"] += 1
            item["request_ids"].add(message.core.id)
            item["evidence"].append(
                ParameterEvidence(
                    message_id=message.core.id,
                    occurrence_id=exchange.occurrence_id,
                    selector=_source_selector(position, "request"),
                    source_field=source_field,
                    ordinal=ordinal,
                )
            )
            parameter_occurrences += 1

    for exchange in exchanges[:process_count]:
        summary = summary.model_copy(
            update={"processed_exchanges": summary.processed_exchanges + 1}
        )
        if not _valid_exchange(
            exchange,
            result.receipt.blob_id,
            receipt_occurrence_ids,
            case_occurrences,
            options.max_messages_per_exchange,
        ):
            diagnostics.append(
                InventoryDiagnostic(
                    code="exchange_provenance_mismatch",
                    stage="validation",
                    position=exchange.position,
                )
            )
            continue

        valid_messages = []
        seen_exchange_message_ids = set()
        for message in exchange.messages:
            if (
                message.core.id in seen_exchange_message_ids
                or case_messages.get(message.core.id) != message.core
                or exchange.occurrence_id not in message.core.occurrence_ids
                or message.core.protocol != "HTTP"
                or message.selector
                != _source_selector(exchange.position, message.core.direction)
            ):
                diagnostics.append(
                    InventoryDiagnostic(
                        code="message_provenance_mismatch",
                        stage="validation",
                        position=exchange.position,
                        slot=message.core.position,
                        message_id=message.core.id,
                    )
                )
                continue
            seen_exchange_message_ids.add(message.core.id)
            valid_messages.append(message)

        requests = [m for m in valid_messages if m.core.direction == "request"]
        responses = [m for m in valid_messages if m.core.direction == "response"]
        other = [
            m for m in valid_messages if m.core.direction not in {"request", "response"}
        ]

        if len(requests) > 1 and responses:
            diagnostics.append(
                InventoryDiagnostic(
                    code="ambiguous_response_pairing",
                    stage="exchange",
                    position=exchange.position,
                )
            )

        paired_responses = responses if len(requests) == 1 else ()

        for message in requests:
            if message.core.id in seen_message_ids:
                diagnostics.append(
                    InventoryDiagnostic(
                        code="duplicate_message_reference",
                        stage="message",
                        position=exchange.position,
                        slot=message.core.position,
                        message_id=message.core.id,
                    )
                )
                if len(requests) == 1:
                    for response in paired_responses:
                        if response.core.id not in seen_message_ids:
                            seen_message_ids.add(response.core.id)
                            response_count += 1
                            _add_unattributed(
                                unattributed,
                                diagnostics,
                                response,
                                exchange.occurrence_id,
                                exchange.position,
                                "response_without_unique_request",
                            )
                continue
            seen_message_ids.add(message.core.id)
            request_count += 1

            parsed, error = _canonical_url(message.url, options.max_url_bytes)
            if error:
                _add_unattributed(
                    unattributed,
                    diagnostics,
                    message,
                    exchange.occurrence_id,
                    exchange.position,
                    error,
                )
                for response in paired_responses:
                    if response.core.id not in seen_message_ids:
                        seen_message_ids.add(response.core.id)
                        response_count += 1
                        _add_unattributed(
                            unattributed,
                            diagnostics,
                            response,
                            exchange.occurrence_id,
                            exchange.position,
                            "response_without_attributable_request",
                        )
                continue

            origin, path, query, has_userinfo = parsed
            if has_userinfo:
                diagnostics.append(
                    InventoryDiagnostic(
                        code="url_userinfo_omitted",
                        stage="url",
                        position=exchange.position,
                        slot=message.core.position,
                        message_id=message.core.id,
                    )
                )

            method = message.method
            if not isinstance(method, str) or not _METHOD_TOKEN.fullmatch(method):
                method = None
                diagnostics.append(
                    InventoryDiagnostic(
                        code="missing_or_invalid_method",
                        stage="request",
                        position=exchange.position,
                        slot=message.core.position,
                        message_id=message.core.id,
                    )
                )

            endpoint_key = (origin, path)
            endpoint = endpoint_builders.get(endpoint_key)
            if endpoint is None:
                endpoint_id = identity(
                    "http-endpoint", result.case.case, origin, path, version=1
                )
                endpoint = {
                    "id": endpoint_id,
                    "origin": origin,
                    "path": path,
                    "request_count": 0,
                    "operations": {},
                }
                endpoint_builders[endpoint_key] = endpoint
            endpoint["request_count"] += 1

            operation = endpoint["operations"].get(method)
            if operation is None:
                operation_id = identity(
                    "http-operation",
                    endpoint["id"],
                    method if method is not None else "",
                    version=1,
                )
                operation = {
                    "id": operation_id,
                    "endpoint_id": endpoint["id"],
                    "method": method,
                    "request_count": 0,
                    "response_count": 0,
                    "response_without_status_count": 0,
                    "status_counts": Counter(),
                    "parameters": {},
                    "evidence": [],
                }
                endpoint["operations"][method] = operation
            operation["request_count"] += 1

            responses_for_request = paired_responses if len(requests) == 1 else ()
            response_evidence = []
            for response in responses_for_request:
                if response.core.id in seen_message_ids:
                    diagnostics.append(
                        InventoryDiagnostic(
                            code="duplicate_message_reference",
                            stage="message",
                            position=exchange.position,
                            slot=response.core.position,
                            message_id=response.core.id,
                        )
                    )
                    continue
                seen_message_ids.add(response.core.id)
                response_count += 1
                operation["response_count"] += 1
                if response.status is None:
                    operation["response_without_status_count"] += 1
                else:
                    operation["status_counts"][response.status] += 1
                response_evidence.append(
                    ResponseEvidence(
                        message_id=response.core.id,
                        selector=response.selector,
                        status=response.status,
                    )
                )

            operation["evidence"].append(
                OperationEvidence(
                    position=exchange.position,
                    request_message_id=message.core.id,
                    occurrence_ids=(exchange.occurrence_id,),
                    selector=_source_selector(exchange.position, "request"),
                    responses=tuple(response_evidence),
                )
            )
            add_parameters(operation, message, query, exchange.position)

        if not requests:
            for response in responses:
                if response.core.id not in seen_message_ids:
                    seen_message_ids.add(response.core.id)
                    response_count += 1
                    _add_unattributed(
                        unattributed,
                        diagnostics,
                        response,
                        exchange.occurrence_id,
                        exchange.position,
                        "response_without_request",
                    )
        elif len(requests) > 1 and responses:
            for response in responses:
                if response.core.id not in seen_message_ids:
                    seen_message_ids.add(response.core.id)
                    response_count += 1
                    _add_unattributed(
                        unattributed,
                        diagnostics,
                        response,
                        exchange.occurrence_id,
                        exchange.position,
                        "ambiguous_response_pairing",
                    )

        for message in other:
            if message.core.id not in seen_message_ids:
                seen_message_ids.add(message.core.id)
                _add_unattributed(
                    unattributed,
                    diagnostics,
                    message,
                    exchange.occurrence_id,
                    exchange.position,
                    "unsupported_message_direction",
                )

    endpoints = []
    operation_count = 0
    for endpoint in endpoint_builders.values():
        operations = []
        for operation in endpoint["operations"].values():
            parameters = tuple(
                ParameterInventoryItem(
                    id=item["id"],
                    location=item["location"],
                    name=item["name"],
                    occurrence_count=item["occurrence_count"],
                    request_count=len(item["request_ids"]),
                    evidence=tuple(item["evidence"]),
                )
                for item in operation["parameters"].values()
            )
            operations.append(
                HttpOperation(
                    id=operation["id"],
                    endpoint_id=operation["endpoint_id"],
                    method=operation["method"],
                    request_count=operation["request_count"],
                    response_count=operation["response_count"],
                    response_without_status_count=operation[
                        "response_without_status_count"
                    ],
                    response_status_counts=tuple(
                        StatusCount(status=status, count=count)
                        for status, count in sorted(operation["status_counts"].items())
                    ),
                    parameters=parameters,
                    evidence=tuple(operation["evidence"]),
                )
            )
        operation_count += len(operations)
        endpoints.append(
            HttpEndpoint(
                id=endpoint["id"],
                origin=endpoint["origin"],
                path=endpoint["path"],
                request_count=endpoint["request_count"],
                operations=tuple(operations),
            )
        )

    status = (
        "partial"
        if result.status == "partial" or diagnostics or skipped_exchanges
        else "complete"
    )
    summary = InventorySummary(
        discovered_records=result.summary.discovered_records,
        discovered_exchanges=len(exchanges),
        processed_exchanges=process_count,
        skipped_exchanges=skipped_exchanges,
        request_messages=request_count,
        response_messages=response_count,
        endpoint_count=len(endpoints),
        operation_count=operation_count,
        unattributed_messages=len(unattributed),
        parameter_occurrences=parameter_occurrences,
    )
    return HttpInventory(
        case=result.case.case,
        source_blob_id=source_blob_id,
        source_receipt_id=source_receipt_id,
        import_status=result.status,
        status=status,
        summary=summary,
        endpoints=tuple(endpoints),
        unattributed_messages=tuple(unattributed),
        diagnostics=tuple(diagnostics),
    )
