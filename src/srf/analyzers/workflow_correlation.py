"""Offline, explicit correlation of HTTP exchanges into workflow candidates."""

import ipaddress
import json
import math
import re
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal
from urllib.parse import parse_qsl, unquote, urljoin, urlsplit

from pydantic import Field, StringConstraints, model_validator

from srf.analyzers.business_logic import (
    BusinessLogicOptions,
    LifecycleProfile,
    analyze_business_logic,
)
from srf.analyzers.sensitive_data import (
    _FINANCIAL_FIELDS,
    _PII_FIELDS,
    _SECRET_FIELDS,
    SensitiveDataAnalysis,
    SensitiveOptions,
    analyze_sensitive_data,
)
from srf.core.models import Digest, DomainModel, identity
from srf.integrations.http.models import (
    ImportResult,
    NormalizedExchange,
    NormalizedMessage,
)

_ANALYZER = "workflow-correlation"
_ANALYZER_VERSION = "1"
_NAMESPACE = "workflow-correlation-14.2-v1"

ProfileName = Annotated[
    str, StringConstraints(pattern=r"^[A-Za-z][A-Za-z0-9_-]{0,39}$")
]
MappingId = Annotated[str, StringConstraints(pattern=r"^[A-Za-z][A-Za-z0-9_.-]{0,39}$")]
SafeName = Annotated[str, StringConstraints(pattern=r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$")]
ProfileVersion = Annotated[
    str, StringConstraints(pattern=r"^[0-9]{1,3}(?:\.[0-9]{1,3}){0,2}$")
]

CorrelationRole = Literal["workflow_id", "async_operation_id", "parent_operation_id"]
CorrelationSource = Literal["header", "json", "query", "form"]
TenantSource = Literal["header", "json", "query", "form", "tenant_path"]
TenantPolicy = Literal[
    "require_known_match", "single_tenant_capture", "tenant_not_applicable"
]
TenantStatus = Literal["known", "unknown", "conflict", "unavailable", "not_applicable"]
TenantBasis = Literal["observed", "profile_assumption", "not_applicable"]
TemporalRelation = Literal[
    "ordered_by_exporter_intervals",
    "overlapping_intervals",
    "unknown",
    "conflicting_exporter_intervals",
]


def _normalize_name(value: str) -> str:
    value = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", value)
    return re.sub(r"[^A-Za-z0-9]+", "_", value).strip("_").lower()


_SENSITIVE_NAMES = frozenset(
    _normalize_name(name) for name in _SECRET_FIELDS | _PII_FIELDS | _FINANCIAL_FIELDS
) | frozenset(
    {
        "account_number",
        "account_no",
        "account_id",
        "user_id",
        "customer_id",
        "member_id",
        "owner_id",
        "employee_id",
        "person_id",
        "subject_id",
        "card_no",
        "cc_number",
        "credit_card_number",
        "ip_address",
        "jwt",
        "signature",
        "user_name",
        "username",
        "bearer",
        "access_key",
        "oauth_state",
        "oauth_code",
    }
)
_SENSITIVE_NAME_PARTS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "auth",
        "nonce",
        "csrf",
        "xsrf",
        "token",
        "authorization",
        "cookie",
        "session",
        "jwt",
        "bearer",
        "email",
        "phone",
        "mobile",
        "telephone",
        "passport",
        "ssn",
        "snils",
        "cvv",
        "cvc",
        "iban",
        "card",
        "birth",
        "dob",
        "first",
        "last",
        "full",
        "given",
        "family",
        "national",
        "tax",
        "postal",
        "address",
        "zip",
    }
)
_RESOURCE_IDENTIFIER_NAMES = frozenset(
    {
        "id",
        "uuid",
        "resource_id",
        "object_id",
        "entity_id",
    }
)
_TENANT_SCOPE_NAMES = frozenset(
    {
        "tenant",
        "tenant_id",
        "org",
        "org_id",
        "organization",
        "organization_id",
        "workspace",
        "workspace_id",
    }
)
_TRACE_CONTEXT_NAMES = frozenset(
    {
        "trace",
        "traceparent",
        "tracestate",
        "trace_id",
        "trace_flags",
        "span_id",
        "parent_span_id",
    }
)
_RESERVED_CORRELATION_NAMES = _TENANT_SCOPE_NAMES | _TRACE_CONTEXT_NAMES
_SENSITIVE_ASSIGNMENT = re.compile(
    r"(?i)(?:password|passwd|pwd|secret(?:_key)?|api[_-]?key|access[_-]?key|"
    r"auth|nonce|oauth[_-]?(?:state|code)|csrf|xsrf|signature|"
    r"token|access[_-]?token|refresh[_-]?token|session[_-]?token|"
    r"csrf[_-]?token|xsrf[_-]?token|authorization|private[_-]?key|"
    r"email|phone|user[_-]?id|customer[_-]?id|account[_-]?id|"
    r"ip[_-]?address|national[_-]?id|tax[_-]?id|address|"
    r"card[_-]?number|iban|cvv|ssn)\s*[:=]"
)
_HEADER_NAME = re.compile(r"^[!#$%&'*+.^_|~0-9A-Za-z-]{1,128}$")
_TRACEPARENT_V00 = re.compile(r"00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})\Z")
_ISO_TIMESTAMP = re.compile(
    r"[0-9]{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.(\d{1,6}))?"
    r"(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)\Z",
    re.ASCII,
)
_UTF8_CHARSETS = frozenset({"utf8", "utf-8", "utf-8-sig"})


def _contains_name_sequence(normalized: str, names: frozenset[str]) -> bool:
    tokens = normalized.split("_")
    for name in names:
        needle = name.split("_")
        width = len(needle)
        if width > len(tokens):
            continue
        if any(
            tokens[index : index + width] == needle
            for index in range(len(tokens) - width + 1)
        ):
            return True
    return False


def _is_sensitive_name(value: str) -> bool:
    normalized = _normalize_name(value)
    return bool(set(normalized.split("_")) & _SENSITIVE_NAME_PARTS) or (
        _contains_name_sequence(normalized, _SENSITIVE_NAMES)
    )


def _is_reserved_correlation_name(value: str) -> bool:
    return _contains_name_sequence(_normalize_name(value), _RESERVED_CORRELATION_NAMES)


def _is_trace_context_name(value: str) -> bool:
    return _contains_name_sequence(_normalize_name(value), _TRACE_CONTEXT_NAMES)


def _is_resource_identifier_name(value: str) -> bool:
    normalized = _normalize_name(value)
    return (
        normalized in _RESOURCE_IDENTIFIER_NAMES
        or normalized == "x_id"
        or (_contains_name_sequence(normalized, _RESOURCE_IDENTIFIER_NAMES - {"id"}))
    )


class CorrelationFieldMapping(DomainModel):
    mapping_id: MappingId
    role: CorrelationRole
    namespace: SafeName
    source: CorrelationSource
    direction: Literal["request", "response"]
    name: SafeName

    @model_validator(mode="after")
    def validate_mapping(self):
        if _is_sensitive_name(self.mapping_id) or _is_sensitive_name(self.namespace):
            raise ValueError(
                "sensitive mapping identifiers and namespaces are forbidden"
            )
        if _is_sensitive_name(self.name):
            raise ValueError("sensitive source names cannot be correlated")
        if _is_reserved_correlation_name(self.name):
            raise ValueError("tenant and trace fields require their dedicated mappings")
        if _is_resource_identifier_name(self.name):
            raise ValueError(
                "generic identifiers cannot be used as operation correlation keys"
            )
        if self.role == "parent_operation_id" and self.direction != "request":
            raise ValueError("parent operation identifiers must come from requests")
        if self.source in {"query", "form"} and self.direction != "request":
            raise ValueError("query and form mappings are only available on requests")
        if self.source == "header" and not _HEADER_NAME.fullmatch(self.name):
            raise ValueError("invalid HTTP header field name")
        return self


class TenantScopeMapping(DomainModel):
    mapping_id: MappingId
    source: TenantSource
    direction: Literal["request", "response"] = "request"
    name: SafeName | None = None

    @model_validator(mode="after")
    def validate_mapping(self):
        if _is_sensitive_name(self.mapping_id):
            raise ValueError("sensitive tenant mapping identifiers are forbidden")
        if self.source == "tenant_path":
            if self.name is not None or self.direction != "request":
                raise ValueError(
                    "tenant_path uses the request URL and has no field name"
                )
        else:
            if self.name is None:
                raise ValueError("tenant mapping requires a field name")
            if _is_sensitive_name(self.name):
                raise ValueError("sensitive tenant source names are forbidden")
            if _is_resource_identifier_name(self.name):
                raise ValueError(
                    "generic resource identifiers cannot define tenant scope"
                )
            if _is_trace_context_name(self.name):
                raise ValueError("trace context fields cannot define tenant scope")
            if self.source == "header" and not _HEADER_NAME.fullmatch(self.name):
                raise ValueError("invalid HTTP header field name")
            if self.source in {"query", "form"} and self.direction != "request":
                raise ValueError("tenant query and form mappings are request-only")
        return self


class WorkflowCorrelationProfile(DomainModel):
    profile_id: ProfileName = "default"
    version: ProfileVersion = "1"
    correlation_mappings: Annotated[
        tuple[CorrelationFieldMapping, ...], Field(max_length=48)
    ] = ()
    tenant_mappings: Annotated[
        tuple[TenantScopeMapping, ...], Field(max_length=16)
    ] = ()
    tenant_policy: TenantPolicy = "require_known_match"
    lifecycle_profile: LifecycleProfile = Field(default_factory=LifecycleProfile)

    @model_validator(mode="after")
    def validate_profile(self):
        mapping_ids = [
            item.mapping_id for item in self.correlation_mappings + self.tenant_mappings
        ]
        if len(mapping_ids) != len(set(mapping_ids)):
            raise ValueError("mapping identifiers must be unique")
        correlation_keys = [
            (
                item.role,
                item.namespace,
                item.source,
                item.direction,
                item.name.lower() if item.source == "header" else item.name,
            )
            for item in self.correlation_mappings
        ]
        if len(correlation_keys) != len(set(correlation_keys)):
            raise ValueError("duplicate correlation mappings")
        tenant_keys = [
            (
                item.source,
                item.direction,
                item.name.lower()
                if item.source == "header" and item.name is not None
                else item.name,
            )
            for item in self.tenant_mappings
        ]
        if len(tenant_keys) != len(set(tenant_keys)):
            raise ValueError("duplicate tenant mappings")
        correlation_sources = {
            (
                item.source,
                item.direction,
                item.name.lower() if item.source == "header" else item.name,
            )
            for item in self.correlation_mappings
        }
        if correlation_sources.intersection(tenant_keys):
            raise ValueError("tenant scope fields cannot also be correlation keys")
        if self.tenant_policy == "tenant_not_applicable" and self.tenant_mappings:
            raise ValueError("tenant_not_applicable cannot include tenant mappings")
        return self


class WorkflowCorrelationOptions(DomainModel):
    max_exchanges: Annotated[int, Field(ge=1, le=10_000)] = 1_000
    max_correlation_mappings: Annotated[int, Field(ge=0, le=48)] = 24
    max_tenant_mappings: Annotated[int, Field(ge=0, le=16)] = 8
    max_headers_per_message: Annotated[int, Field(ge=1, le=512)] = 128
    max_parameters_per_message: Annotated[int, Field(ge=1, le=4_096)] = 256
    max_url_bytes: Annotated[int, Field(ge=1, le=32_768)] = 4_096
    max_json_bytes: Annotated[int, Field(ge=1, le=1_048_576)] = 65_536
    max_total_json_bytes: Annotated[int, Field(ge=1, le=16 << 20)] = 4 << 20
    max_json_depth: Annotated[int, Field(ge=1, le=32)] = 16
    max_json_nodes: Annotated[int, Field(ge=1, le=16_384)] = 2_048
    max_observations: Annotated[int, Field(ge=1, le=32_768)] = 4_096
    max_value_bytes: Annotated[int, Field(ge=1, le=4_096)] = 1_024
    max_total_value_bytes: Annotated[int, Field(ge=1, le=16 << 20)] = 4 << 20
    max_group_members: Annotated[int, Field(ge=2, le=512)] = 128
    max_groups: Annotated[int, Field(ge=1, le=10_000)] = 1_000
    max_links: Annotated[int, Field(ge=1, le=32_768)] = 4_096
    max_workflow_events: Annotated[int, Field(ge=2, le=1_024)] = 256
    max_workflows: Annotated[int, Field(ge=1, le=10_000)] = 1_000
    max_location_bytes: Annotated[int, Field(ge=1, le=32_768)] = 4_096
    max_diagnostics: Annotated[int, Field(ge=1, le=1_024)] = 100


class WorkflowEvent(DomainModel):
    id: Digest
    stateful_event_id: Digest
    receipt_id: Digest
    blob_id: Digest
    occurrence_id: Digest
    position: Annotated[int, Field(ge=0)]
    selector: str
    message_ids: tuple[Digest, ...]
    request_message_id: Digest | None = None
    response_message_id: Digest | None = None
    intent_id: Digest | None = None
    origin_scope_id: Digest | None = None
    tenant_scope_id: Digest | None = None
    tenant_scope_status: TenantStatus
    tenant_scope_basis: TenantBasis | None = None
    temporal_order_available: bool


class CorrelationKeyObservation(DomainModel):
    id: Digest
    event_id: Digest
    occurrence_id: Digest
    message_id: Digest
    selector: str
    mapping_id: MappingId
    role: CorrelationRole
    namespace: SafeName
    source: CorrelationSource
    direction: Literal["request", "response"]
    value_type: Literal["string", "integer"]
    ordinal: Annotated[int, Field(ge=0)]


class TenantScopeObservation(DomainModel):
    id: Digest
    event_id: Digest
    occurrence_id: Digest
    message_id: Digest
    selector: str
    mapping_id: MappingId
    source: TenantSource
    direction: Literal["request", "response"]
    value_type: Literal["string", "integer"]
    ordinal: Annotated[int, Field(ge=0)]


class TraceContextObservation(DomainModel):
    id: Digest
    event_id: Digest
    occurrence_id: Digest
    message_id: Digest
    selector: str


class CorrelationGroupCandidate(DomainModel):
    id: Digest
    role: CorrelationRole
    namespace: SafeName
    event_ids: tuple[Digest, ...]
    observation_ids: tuple[Digest, ...]
    tenant_scope_id: Digest
    tenant_basis: TenantBasis
    member_count: Annotated[int, Field(ge=2)]
    truncated: bool = False
    alternatives: tuple[str, ...] = (
        "shared identifier may be reused across independent client operations",
        "capture membership does not establish backend orchestration",
    )


class CorrelationLinkCandidate(DomainModel):
    id: Digest
    source_event_id: Digest
    target_event_id: Digest
    relation_type: Literal[
        "parent_child_operation",
        "async_poll_candidate",
        "async_followup_target_match_candidate",
    ]
    basis: Literal["explicit_parent_operation_id", "http_202_location_target"]
    evidence_ids: tuple[Digest, ...]
    temporal_relation: TemporalRelation
    alternatives: tuple[str, ...] = (
        "identifier equality does not prove causality",
        "HAR timing is exporter metadata, not backend commit order",
    )


class WorkflowCandidate(DomainModel):
    id: Digest
    event_ids: tuple[Digest, ...]
    group_ids: tuple[Digest, ...]
    link_ids: tuple[Digest, ...]
    tenant_scope_status: Literal["known", "not_applicable", "assumed_single_tenant"]
    temporal_order_status: Literal[
        "ordered_by_exporter_intervals",
        "overlapping_intervals",
        "unknown",
        "conflicting_exporter_intervals",
    ]
    capture_coverage: Literal["unknown"] = "unknown"
    completeness: Literal["not_assessed"] = "not_assessed"
    member_count: Annotated[int, Field(ge=2)]
    truncated: bool = False


class AsyncOperationCandidate(DomainModel):
    id: Digest
    initiating_event_id: Digest
    handoff_evidence_id: Digest
    handoff_occurrence_id: Digest
    handoff_message_id: Digest
    handoff_selector: str
    operation_observation_ids: tuple[Digest, ...] = ()
    followup_event_ids: tuple[Digest, ...] = ()
    polling_observation: Literal["observed", "not_observed_in_capture", "ambiguous"]
    temporal_basis: Literal["exporter_interval_ordering_candidate", "unknown", "mixed"]
    operation_outcome: Literal["unknown"] = "unknown"


class TraceContextGroupCandidate(DomainModel):
    id: Digest
    event_ids: tuple[Digest, ...]
    observation_ids: tuple[Digest, ...]
    member_count: Annotated[int, Field(ge=2)]
    truncated: bool = False


class WorkflowDiagnostic(DomainModel):
    code: str
    stage: Literal[
        "provenance",
        "dependency",
        "privacy",
        "extract",
        "scope",
        "graph",
        "async",
        "trace",
        "limits",
    ]
    position: int | None = None
    message_id: Digest | None = None


class WorkflowSummary(DomainModel):
    input_exchanges: Annotated[int, Field(ge=0)]
    emitted_events: Annotated[int, Field(ge=0)]
    skipped_exchanges: Annotated[int, Field(ge=0)]
    correlation_observations: Annotated[int, Field(ge=0)]
    tenant_observations: Annotated[int, Field(ge=0)]
    correlation_groups: Annotated[int, Field(ge=0)]
    directed_links: Annotated[int, Field(ge=0)]
    workflow_candidates: Annotated[int, Field(ge=0)]
    async_candidates: Annotated[int, Field(ge=0)]
    trace_groups: Annotated[int, Field(ge=0)]
    skipped_observations: Annotated[int, Field(ge=0)]
    skipped_mappings: Annotated[int, Field(ge=0)]
    skipped_groups: Annotated[int, Field(ge=0)]
    skipped_links: Annotated[int, Field(ge=0)]
    skipped_workflows: Annotated[int, Field(ge=0)]
    sensitive_values_excluded: Annotated[int, Field(ge=0)]
    diagnostic_count: Annotated[int, Field(ge=0)]


class WorkflowAnalysis(DomainModel):
    analyzer: str = _ANALYZER
    analyzer_version: str = _ANALYZER_VERSION
    ruleset: str = _NAMESPACE
    case: str
    source_blob_id: Digest | None = None
    source_receipt_id: Digest | None = None
    import_status: Literal["complete", "partial", "failed"]
    status: Literal["complete", "partial", "failed"]
    profile_id: Digest
    profile_version: str
    tenant_policy: TenantPolicy
    lifecycle_profile_id: Digest
    lifecycle_profile_version: str
    stateful_analysis_status: Literal["complete", "partial", "failed"]
    sensitive_analysis_status: Literal["complete", "partial", "failed"]
    events: tuple[WorkflowEvent, ...] = ()
    observations: tuple[CorrelationKeyObservation, ...] = ()
    tenant_observations: tuple[TenantScopeObservation, ...] = ()
    groups: tuple[CorrelationGroupCandidate, ...] = ()
    links: tuple[CorrelationLinkCandidate, ...] = ()
    workflows: tuple[WorkflowCandidate, ...] = ()
    async_operations: tuple[AsyncOperationCandidate, ...] = ()
    trace_observations: tuple[TraceContextObservation, ...] = ()
    trace_groups: tuple[TraceContextGroupCandidate, ...] = ()
    diagnostics: tuple[WorkflowDiagnostic, ...] = ()
    summary: WorkflowSummary


class _DuplicateJsonKey(ValueError):
    pass


class _JsonLimit(ValueError):
    pass


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateJsonKey
        result[key] = value
    return result


def _reject_json_constant(_value):
    raise ValueError("non_json_constant")


def _json_limits(root, max_depth: int, max_nodes: int):
    stack = [(root, 1)]
    nodes = 0
    while stack:
        value, depth = stack.pop()
        nodes += 1
        if nodes > max_nodes or depth > max_depth:
            raise _JsonLimit
        if isinstance(value, dict):
            stack.extend((child, depth + 1) for child in value.values())
        elif isinstance(value, list):
            stack.extend((child, depth + 1) for child in value)


def _profile_fingerprint(profile: WorkflowCorrelationProfile) -> str:
    correlation = [
        (
            item.mapping_id,
            item.role,
            item.namespace,
            item.source,
            item.direction,
            item.name,
        )
        for item in profile.correlation_mappings
    ]
    tenant = [
        (item.mapping_id, item.source, item.direction, item.name)
        for item in profile.tenant_mappings
    ]
    lifecycle = profile.lifecycle_profile.model_dump(mode="json")
    encoded = json.dumps(
        [sorted(correlation), sorted(tenant), lifecycle],
        ensure_ascii=True,
        separators=(",", ":"),
    )
    return identity(
        "workflow-correlation-profile",
        profile.profile_id,
        profile.version,
        profile.tenant_policy,
        encoded,
    )


def _origin(url: str | None, max_bytes: int):
    if not isinstance(url, str) or not url:
        return None
    try:
        if len(url) > max_bytes:
            return None
        if len(url.encode("utf-8", errors="strict")) > max_bytes:
            return None
        if any(ord(char) < 0x20 or ord(char) == 0x7F or char.isspace() for char in url):
            return None
        parsed = urlsplit(url)
        if (
            parsed.scheme.lower() not in {"http", "https"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
        ):
            return None
        host = parsed.hostname
        if "%" in host:
            return None
        try:
            host = ipaddress.ip_address(host).compressed.lower()
        except ValueError:
            host = host.encode("idna", errors="strict").decode("ascii").lower()
            if not host or len(host) > 253 or not re.fullmatch(r"[a-z0-9.-]+", host):
                return None
            labels = host.rstrip(".").split(".")
            if any(
                not label
                or len(label) > 63
                or label.startswith("-")
                or label.endswith("-")
                for label in labels
            ):
                return None
        port = parsed.port
        if port is None:
            port = 443 if parsed.scheme.lower() == "https" else 80
        if not 1 <= port <= 65535:
            return None
        return parsed.scheme.lower(), host, port
    except (ValueError, UnicodeError):
        return None


def _uri_key(url: str | None, max_bytes: int, base: str | None = None):
    if not isinstance(url, str) or not url:
        return None
    try:
        if len(url) > max_bytes:
            return None
        if len(url.encode("utf-8", errors="strict")) > max_bytes:
            return None
        if any(ord(char) < 0x20 or ord(char) == 0x7F or char.isspace() for char in url):
            return None
        resolved = urljoin(base, url) if base is not None else url
        origin = _origin(resolved, max_bytes)
        if origin is None:
            return None
        parsed = urlsplit(resolved)
        return origin, parsed.path or "/", parsed.query
    except (ValueError, UnicodeError):
        return None


def _temporal_bounds(exchange: NormalizedExchange):
    stamp = exchange.started or ""
    match = _ISO_TIMESTAMP.fullmatch(stamp)
    duration = exchange.duration_ms
    if (
        match is None
        or stamp.endswith("-00:00")
        or duration is None
        or isinstance(duration, bool)
        or not isinstance(duration, (int, float))
        or not math.isfinite(float(duration))
        or duration < 0
    ):
        return None
    try:
        start = datetime.fromisoformat(stamp).astimezone(UTC)
        end = start + timedelta(milliseconds=duration)
        fraction = match.group(1)
        if not fraction:
            return None
        margin = timedelta(microseconds=10 ** (6 - len(fraction))) + timedelta(
            milliseconds=1
        )
        return start - margin, end + margin
    except (ValueError, OverflowError):
        return None


def _temporal_relation(source_bounds, target_bounds) -> TemporalRelation:
    if source_bounds is None or target_bounds is None:
        return "unknown"
    if source_bounds[1] < target_bounds[0]:
        return "ordered_by_exporter_intervals"
    if target_bounds[1] < source_bounds[0]:
        return "conflicting_exporter_intervals"
    return "overlapping_intervals"


def _pointer_escape(value: str) -> str:
    return value.replace("~", "~0").replace("/", "~1")


def _selector(message: NormalizedMessage, source: str, ordinal: int, name: str | None):
    if source == "header":
        return f"{message.selector}/headers/{ordinal}"
    if source == "query":
        return f"{message.selector}/url/query/{ordinal}"
    if source == "form":
        return f"{message.selector}/postData/params/{ordinal}"
    if source == "json":
        body_path = (
            "postData/text" if message.core.direction == "request" else "content/text"
        )
        return f"{message.selector}/{body_path}#/{_pointer_escape(name or '')}"
    if source == "tenant_path":
        return f"{message.selector}/url/path/{ordinal}"
    raise ValueError("unsupported source")


def _value_type(value) -> Literal["string", "integer"] | None:
    if type(value) is str:
        return "string"
    if type(value) is int:
        return "integer"
    return None


def _value_size(value: str | int) -> int | None:
    try:
        encoded = (
            value.encode("utf-8", errors="strict")
            if type(value) is str
            else str(value).encode("ascii")
        )
        return len(encoded)
    except (UnicodeError, ValueError, OverflowError):
        return None


def _evidence_index(analysis: SensitiveDataAnalysis):
    index = defaultdict(list)
    for item in analysis.evidence:
        index[
            (
                item.occurrence_id,
                item.message_id,
                item.source_field,
                item.field_name,
            )
        ].append(item)
    return index


def _has_sensitive_evidence(
    index,
    occurrence_id: str,
    message_id: str,
    source_field: str,
    field_name: str | None,
    ordinal: int,
    json_pointer: str | None = None,
) -> bool:
    candidates = index.get((occurrence_id, message_id, source_field, field_name), ())
    for item in candidates:
        if source_field == "body":
            if item.json_pointer == json_pointer:
                return True
        elif item.ordinal == ordinal or item.ordinal // 1000 == ordinal:
            return True
    return False


def _privacy_blocks(analysis: SensitiveDataAnalysis, contexts):
    blocked: set[tuple[str, str]] = set()
    global_block = False
    all_sources = {"header", "query", "form", "json", "tenant_path"}
    by_position = defaultdict(set)
    by_message = defaultdict(set)
    for context in contexts:
        by_position[context["position"]].add(context["occurrence_id"])
        for message in context["messages"].values():
            by_message[message.core.id].add(context["occurrence_id"])

    for diagnostic in analysis.diagnostics:
        stage = diagnostic.stage
        code = diagnostic.code
        if code == "diagnostic_limit" or (
            stage == "analysis"
            and diagnostic.message_id is None
            and diagnostic.position is None
        ):
            global_block = True
            continue

        occurrences = set()
        if diagnostic.message_id is not None:
            occurrences.update(by_message.get(diagnostic.message_id, ()))
        if diagnostic.position is not None:
            occurrences.update(by_position.get(diagnostic.position, ()))
        if not occurrences:
            global_block = True
            continue

        if stage == "headers":
            sources = {"header"}
        elif stage == "url":
            if code == "url_path_segment_limit":
                sources = {"tenant_path"}
            elif code == "url_parameter_limit":
                sources = set()
            else:
                sources = {"query", "tenant_path"}
        elif stage == "form":
            sources = {"form"}
        elif stage in {"body", "body_json"}:
            sources = {"json"}
        elif stage == "cookies":
            sources = set()
        elif stage == "body_form":
            sources = set()
        elif stage in {"candidate", "patterns", "evidence", "validation"}:
            sources = all_sources
        elif stage.startswith("import."):
            sources = all_sources
        else:
            sources = all_sources

        for occurrence_id in occurrences:
            for source in sources:
                blocked.add((occurrence_id, source))

    return global_block, blocked


def _is_form_media_type(message: NormalizedMessage) -> bool:
    values = [message.body.mime_type]
    values.extend(
        item.value for item in message.headers if item.name.lower() == "content-type"
    )
    return any(
        isinstance(value, str)
        and len(value) <= 1024
        and value.split(";", 1)[0].strip().lower()
        in {"application/x-www-form-urlencoded", "multipart/form-data"}
        for value in values
    )


def _json_media_type(message: NormalizedMessage):
    declared = []
    charsets = []
    values = [
        item.value for item in message.headers if item.name.lower() == "content-type"
    ]
    if message.body.mime_type is not None:
        values.append(message.body.mime_type)
    for raw in values:
        if not isinstance(raw, str) or len(raw) > 1024:
            return None, "invalid_media_type"
        media_type = raw.split(";", 1)[0].strip().lower()
        if "/" not in media_type or any(char.isspace() for char in media_type):
            return None, "invalid_media_type"
        declared.append(media_type)
        charsets.extend(
            match.group(1).lower()
            for match in re.finditer(r"""(?i)\bcharset\s*=\s*["']?([^;"'\s]+)""", raw)
        )
    if not declared:
        return None, "unsupported_media_type"
    if len(set(declared)) != 1:
        return None, "conflicting_media_type"
    media_type = declared[0]
    major, _, minor = media_type.partition("/")
    if major != "application" or not (minor == "json" or minor.endswith("+json")):
        return None, "unsupported_media_type"
    if len(set(charsets)) > 1:
        return None, "conflicting_charset"
    if charsets and charsets[0] not in _UTF8_CHARSETS:
        return None, "unsupported_charset"
    return media_type, None


def _decode_json(
    message: NormalizedMessage,
    options: WorkflowCorrelationOptions,
    remaining_total_bytes: int,
):
    body = message.body
    if body.state == "empty":
        return None, "empty_body", 0
    if body.state != "present":
        return None, "json_unavailable", 0
    _, media_error = _json_media_type(message)
    if media_error:
        return None, media_error, 0
    try:
        if body.decoded is not None:
            raw = body.decoded
        elif body.text is not None:
            raw = body.text.encode("utf-8", errors="strict")
        else:
            return None, "json_unavailable", 0
    except UnicodeError:
        return None, "json_invalid_encoding", 0
    if len(raw) > options.max_json_bytes:
        return None, "json_body_limit", 0
    if len(raw) > remaining_total_bytes:
        return None, "json_total_limit", 0
    try:
        text = raw.decode("utf-8-sig", errors="strict")
    except UnicodeError:
        return None, "json_invalid_encoding", len(raw)
    try:
        root = json.loads(
            text,
            object_pairs_hook=_unique_object,
            parse_constant=_reject_json_constant,
        )
        _json_limits(root, options.max_json_depth, options.max_json_nodes)
    except _DuplicateJsonKey:
        return None, "json_duplicate_key", len(raw)
    except _JsonLimit:
        return None, "json_resource_limit", len(raw)
    except (ValueError, RecursionError):
        return None, "json_parse_error", len(raw)
    if not isinstance(root, dict):
        return None, "json_top_level_not_object", len(raw)
    return root, None, len(raw)


def _parse_query(message: NormalizedMessage, options: WorkflowCorrelationOptions):
    if not message.url:
        return (), None
    try:
        if len(message.url) > options.max_url_bytes:
            return None, "query_url_limit"
        if len(message.url.encode("utf-8", errors="strict")) > options.max_url_bytes:
            return None, "query_url_limit"
        parsed = urlsplit(message.url)
        pairs = parse_qsl(
            parsed.query,
            keep_blank_values=True,
            encoding="utf-8",
            errors="strict",
            max_num_fields=options.max_parameters_per_message,
        )
        return tuple(pairs), None
    except (ValueError, UnicodeError):
        return None, "query_parse_or_limit"


def _traceparent(message: NormalizedMessage):
    matches = [item for item in message.headers if item.name.lower() == "traceparent"]
    if not matches:
        return None, None
    if len(matches) != 1:
        return None, "traceparent_invalid"
    raw_value = matches[0].value
    if len(raw_value) > 128:
        return None, "traceparent_invalid"
    value = raw_value.strip(" \t")
    match = _TRACEPARENT_V00.fullmatch(value)
    if match is None:
        return None, "traceparent_invalid"
    trace_id, parent_id, _flags = match.groups()
    if trace_id == "0" * 32 or parent_id == "0" * 16:
        return None, "traceparent_invalid"
    return (trace_id, matches[0]), None


def _location_target(
    request_url: str | None,
    location: str,
    options: WorkflowCorrelationOptions,
):
    try:
        if (
            len(location) > options.max_location_bytes
            or request_url is None
            or len(request_url) > options.max_url_bytes
        ):
            return None, "invalid_location_target"
        if len(location.encode("utf-8", errors="strict")) > options.max_location_bytes:
            return None, "invalid_location_target"
        if any(ord(char) < 0x20 or ord(char) == 0x7F for char in location):
            return None, "invalid_location_target"
        key = _uri_key(location, options.max_location_bytes, request_url)
        if key is None:
            return None, "invalid_location_target"
        pairs = parse_qsl(
            urlsplit(urljoin(request_url or "", location)).query,
            keep_blank_values=True,
            encoding="utf-8",
            errors="strict",
            max_num_fields=options.max_parameters_per_message,
        )
        if any(_is_sensitive_name(name) for name, _ in pairs):
            return None, "invalid_location_target"
        for name, value in pairs:
            size = _value_size(value)
            if (
                any(ord(char) < 0x20 or ord(char) == 0x7F for char in name + value)
                or size is None
                or size > options.max_value_bytes
            ):
                return None, "invalid_location_target"
        return key, None
    except (ValueError, UnicodeError):
        return None, "invalid_location_target"


def analyze_workflows(
    import_result: ImportResult,
    options: WorkflowCorrelationOptions | None = None,
    profile: WorkflowCorrelationProfile | None = None,
) -> WorkflowAnalysis:
    """Correlate explicit workflow identifiers without persisting compared values."""
    opts = options or WorkflowCorrelationOptions()
    selected_profile = profile or WorkflowCorrelationProfile()
    profile_fingerprint = _profile_fingerprint(selected_profile)
    lifecycle_profile = selected_profile.lifecycle_profile
    lifecycle_profile_id = identity(
        "lifecycle-profile", lifecycle_profile.profile_id, lifecycle_profile.version
    )

    diagnostics: list[WorkflowDiagnostic] = []
    diagnostic_keys = set()
    diagnostic_count = 0
    limit_reported = False
    partial = import_result.status == "partial"
    skipped_observations = 0
    skipped_groups = 0
    skipped_links = 0
    skipped_workflows = 0
    sensitive_values_excluded = 0
    sensitive_exclusion_keys = set()
    total_value_bytes = 0
    total_json_bytes = 0

    def sid(kind: str, *parts: str | int) -> str:
        return identity(_NAMESPACE, profile_fingerprint, kind, *parts)

    def issue(
        code: str,
        stage: Literal[
            "provenance",
            "dependency",
            "privacy",
            "extract",
            "scope",
            "graph",
            "async",
            "trace",
            "limits",
        ],
        context=None,
        message: NormalizedMessage | None = None,
    ):
        nonlocal diagnostic_count, partial, limit_reported
        position = context["position"] if context is not None else None
        message_id = message.core.id if message is not None else None
        key = (code, stage, position, message_id)
        if key in diagnostic_keys:
            return
        diagnostic_keys.add(key)
        diagnostic_count += 1
        partial = True
        item = WorkflowDiagnostic(
            code=code,
            stage=stage,
            position=position,
            message_id=message_id,
        )
        if len(diagnostics) < opts.max_diagnostics:
            diagnostics.append(item)
        elif not limit_reported:
            diagnostics[-1] = WorkflowDiagnostic(
                code="diagnostic_limit",
                stage="limits",
            )
            limit_reported = True

    correlation_mappings_enabled = (
        len(selected_profile.correlation_mappings) <= opts.max_correlation_mappings
    )
    tenant_mappings_enabled = (
        len(selected_profile.tenant_mappings) <= opts.max_tenant_mappings
    )
    correlation_mappings = (
        selected_profile.correlation_mappings if correlation_mappings_enabled else ()
    )
    tenant_mappings = (
        selected_profile.tenant_mappings if tenant_mappings_enabled else ()
    )
    skipped_mappings = max(
        0, len(selected_profile.correlation_mappings) - opts.max_correlation_mappings
    ) + max(0, len(selected_profile.tenant_mappings) - opts.max_tenant_mappings)
    if not correlation_mappings_enabled:
        issue("correlation_mapping_limit", "limits")
    if not tenant_mappings_enabled:
        issue("tenant_mapping_limit", "limits")

    receipt = import_result.receipt
    receipt_valid = (
        receipt is not None
        and receipt in import_result.case.receipts
        and receipt.case == import_result.case.case
        and any(blob.id == receipt.blob_id for blob in import_result.case.blobs)
    )
    if not receipt_valid:
        issue("receipt_provenance_mismatch", "provenance")

    business_options = BusinessLogicOptions(
        max_exchanges=opts.max_exchanges,
        max_url_bytes=opts.max_url_bytes,
        max_json_bytes=opts.max_json_bytes,
        max_total_bytes=opts.max_total_json_bytes,
        max_json_depth=opts.max_json_depth,
        max_json_nodes=opts.max_json_nodes,
        max_diagnostics=opts.max_diagnostics,
    )
    sensitive_options = SensitiveOptions(
        max_exchanges=opts.max_exchanges,
        max_diagnostics=opts.max_diagnostics,
        max_body_bytes=opts.max_json_bytes,
        max_total_body_bytes=opts.max_total_json_bytes,
        max_url_bytes=opts.max_url_bytes,
        max_json_depth=opts.max_json_depth,
        max_json_nodes=opts.max_json_nodes,
        max_headers_per_message=opts.max_headers_per_message,
        max_parameters_per_message=opts.max_parameters_per_message,
    )
    stateful = analyze_business_logic(
        import_result,
        options=business_options,
        profile=lifecycle_profile,
    )
    sensitive = analyze_sensitive_data(import_result, options=sensitive_options)

    sensitive_matches = (
        sensitive.case == import_result.case.case
        and sensitive.source_receipt_id == (receipt.id if receipt else None)
        and sensitive.source_blob_id == (receipt.blob_id if receipt else None)
    )
    failed = (
        not receipt_valid
        or import_result.status == "failed"
        or stateful.status == "failed"
        or sensitive.status == "failed"
        or not sensitive_matches
    )
    partial = partial or stateful.status == "partial" or sensitive.status == "partial"
    if import_result.status == "partial":
        issue("import_partial", "dependency")
    if stateful.status == "partial":
        issue("stateful_analysis_partial", "dependency")
    elif stateful.status == "failed":
        issue("stateful_analysis_failed", "dependency")
    if sensitive.status == "partial":
        issue("sensitive_analysis_partial", "dependency")
    elif sensitive.status == "failed":
        issue("sensitive_analysis_failed", "dependency")

    empty_summary = WorkflowSummary(
        input_exchanges=len(import_result.exchanges),
        emitted_events=0,
        skipped_exchanges=len(import_result.exchanges),
        correlation_observations=0,
        tenant_observations=0,
        correlation_groups=0,
        directed_links=0,
        workflow_candidates=0,
        async_candidates=0,
        trace_groups=0,
        skipped_observations=0,
        skipped_mappings=skipped_mappings,
        skipped_groups=0,
        skipped_links=0,
        skipped_workflows=0,
        sensitive_values_excluded=0,
        diagnostic_count=diagnostic_count,
    )

    if failed:
        if not sensitive_matches:
            issue("sensitive_analysis_provenance_mismatch", "provenance")
        return WorkflowAnalysis(
            case=import_result.case.case,
            source_blob_id=receipt.blob_id if receipt else None,
            source_receipt_id=receipt.id if receipt else None,
            import_status=import_result.status,
            status="failed",
            profile_id=profile_fingerprint,
            profile_version=selected_profile.version,
            tenant_policy=selected_profile.tenant_policy,
            lifecycle_profile_id=lifecycle_profile_id,
            lifecycle_profile_version=lifecycle_profile.version,
            stateful_analysis_status=stateful.status,
            sensitive_analysis_status=sensitive.status,
            diagnostics=tuple(diagnostics),
            summary=empty_summary.model_copy(
                update={"diagnostic_count": diagnostic_count}
            ),
        )

    processed_exchanges = import_result.exchanges[: opts.max_exchanges]
    required_message_ids = {
        message.core.id
        for exchange in processed_exchanges
        for message in exchange.messages
    }
    canonical_messages_by_id = {
        message.id: message
        for message in import_result.case.messages
        if message.id in required_message_ids
    }
    normalized_messages_by_id = {}
    conflicting_normalized_message_ids = set()
    for exchange in processed_exchanges:
        for message in exchange.messages:
            message_id = message.core.id
            first = normalized_messages_by_id.get(message_id)
            if first is None:
                normalized_messages_by_id[message_id] = message
            elif message.model_copy(update={"selector": first.selector}) != first:
                conflicting_normalized_message_ids.add(message_id)

    exchanges_by_reference = defaultdict(list)
    intents_by_occurrence = {}
    for exchange in processed_exchanges:
        exchanges_by_reference[(exchange.occurrence_id, exchange.position)].append(
            exchange
        )

    contexts = []
    seen_occurrences = set()
    seen_stateful_event_ids = set()
    for stateful_event in stateful.events:
        matches = exchanges_by_reference.get(
            (stateful_event.occurrence_id, stateful_event.position), ()
        )
        if len(matches) != 1:
            issue("exchange_provenance_mismatch", "provenance")
            continue
        exchange = matches[0]
        expected_event_selector = f"/log/entries/{exchange.position}"
        if (
            stateful_event.occurrence_id in seen_occurrences
            or stateful_event.id in seen_stateful_event_ids
            or stateful_event.receipt_id != receipt.id
            or stateful_event.blob_id != receipt.blob_id
            or stateful_event.position != exchange.position
            or stateful_event.selector != expected_event_selector
        ):
            issue(
                "exchange_provenance_mismatch",
                "provenance",
                {"position": exchange.position},
            )
            continue
        seen_occurrences.add(stateful_event.occurrence_id)
        seen_stateful_event_ids.add(stateful_event.id)

        messages = {}
        valid = bool(exchange.messages)
        for message in exchange.messages:
            direction = message.core.direction
            expected_selector = f"/log/entries/{exchange.position}/{direction}"
            headers_within_limit = len(message.headers) <= opts.max_headers_per_message
            form_params_within_limit = (
                len(message.post_data_params) <= opts.max_parameters_per_message
            )
            header_ordinals = (
                tuple(item.ordinal for item in message.headers)
                if headers_within_limit
                else ()
            )
            form_ordinals = (
                tuple(item.ordinal for item in message.post_data_params)
                if form_params_within_limit
                else ()
            )
            if (
                direction not in {"request", "response"}
                or direction in messages
                or message.selector != expected_selector
                or message.core.protocol != "HTTP"
                or canonical_messages_by_id.get(message.core.id) != message.core
                or message.core.id in conflicting_normalized_message_ids
                or message.core.position != int(direction == "response")
                or stateful_event.occurrence_id not in message.core.occurrence_ids
                or (
                    headers_within_limit
                    and (
                        any(value < 0 for value in header_ordinals)
                        or header_ordinals != tuple(sorted(set(header_ordinals)))
                    )
                )
                or (
                    form_params_within_limit
                    and (
                        any(value < 0 for value in form_ordinals)
                        or form_ordinals != tuple(sorted(set(form_ordinals)))
                    )
                )
            ):
                valid = False
                break
            messages[direction] = message
        expected_message_ids = {message.core.id for message in exchange.messages}
        if (
            not valid
            or len(stateful_event.message_ids) != len(set(stateful_event.message_ids))
            or set(stateful_event.message_ids) != expected_message_ids
        ):
            issue("message_provenance_mismatch", "provenance")
            continue

        request = messages.get("request")
        response = messages.get("response")
        origin = _origin(request.url, opts.max_url_bytes) if request else None
        if origin is None and (correlation_mappings or tenant_mappings):
            issue("origin_scope_unknown", "scope", {"position": exchange.position})

        context = {
            "stateful_event": stateful_event,
            "event_id": sid("workflow-event", stateful_event.id),
            "exchange": exchange,
            "position": exchange.position,
            "occurrence_id": stateful_event.occurrence_id,
            "messages": messages,
            "request": request,
            "response": response,
            "origin": origin,
            "bounds": _temporal_bounds(exchange)
            if stateful_event.timestamp_resolution_available
            else None,
            "correlation_records": [],
            "tenant_records": [],
            "tenant_unavailable": not tenant_mappings_enabled,
            "tenant_conflict": False,
            "unavailable_roles": set(),
            "ambiguous_roles": set(),
            "trace_id": None,
            "trace_observation": None,
            "handoff": None,
            "tenant_status": "unknown",
            "tenant_value": None,
            "scope_key": None,
            "tenant_scope_id": None,
            "origin_scope_id": None,
        }
        contexts.append(context)

    contexts_by_occurrence = {context["occurrence_id"]: context for context in contexts}
    for intent in stateful.intents:
        context = contexts_by_occurrence.get(intent.occurrence_id)
        request = context["request"] if context is not None else None
        if (
            context is None
            or request is None
            or intent.message_id != request.core.id
            or intent.selector != f"{request.selector}/method"
        ):
            issue("intent_provenance_mismatch", "provenance", context, request)
            continue
        if intent.occurrence_id in intents_by_occurrence:
            issue("intent_provenance_ambiguous", "provenance", context, request)
            continue
        intents_by_occurrence[intent.occurrence_id] = intent.id

    global_privacy_block, blocked_sources = _privacy_blocks(sensitive, contexts)
    evidence_index = _evidence_index(sensitive)
    sensitive_diagnostics_by_message = defaultdict(list)
    for item in sensitive.diagnostics:
        if item.message_id is not None:
            sensitive_diagnostics_by_message[item.message_id].append(item)
    if global_privacy_block:
        issue("privacy_coverage_unknown", "privacy")

    query_cache = {}
    json_cache = {}
    total_json_bytes = 0
    observations: list[CorrelationKeyObservation] = []
    tenant_observations: list[TenantScopeObservation] = []
    observation_ids = set()

    def source_blocked(context, message, source):
        return (
            global_privacy_block
            or (context["occurrence_id"], source) in blocked_sources
        )

    def blocked_reason(message, source):
        for item in sensitive_diagnostics_by_message.get(message.core.id, ()):
            if item.message_id != message.core.id:
                continue
            if source == "json" and item.stage in {"body", "body_json"}:
                return {
                    "duplicate_json_key": "json_duplicate_key",
                    "json_resource_limit": "json_resource_limit",
                    "json_parse_error": "json_parse_error",
                    "body_media_type_unsupported": "json_unsupported_media_type",
                    "body_charset_unsupported": "json_unsupported_charset",
                    "body_limit": "json_body_limit",
                    "total_body_limit": "json_total_limit",
                    "body_encoding_invalid": "json_invalid_encoding",
                }.get(item.code, "json_unavailable")
            if source == "header" and item.stage == "headers":
                return "header_limit"
            if source == "query" and item.stage == "url":
                return "query_parameter_limit"
            if source == "form" and item.stage == "form":
                return "form_parameter_limit"
            if source == "tenant_path" and item.stage == "url":
                return "tenant_path_limit"
        return "privacy_source_unavailable"

    def mark_unavailable(context, mapping, is_tenant: bool):
        nonlocal skipped_observations
        skipped_observations += 1
        if is_tenant:
            context["tenant_unavailable"] = True
        else:
            context["unavailable_roles"].add((mapping.role, mapping.namespace))

    def mark_ambiguous(context, mapping, is_tenant: bool):
        nonlocal skipped_observations
        skipped_observations += 1
        if is_tenant:
            context["tenant_conflict"] = True
        else:
            context["ambiguous_roles"].add((mapping.role, mapping.namespace))

    def count_sensitive_exclusion(context, message, source_field, field_name, ordinal):
        nonlocal sensitive_values_excluded
        key = (
            context["occurrence_id"],
            message.core.id,
            source_field,
            field_name,
            ordinal,
        )
        if key not in sensitive_exclusion_keys:
            sensitive_exclusion_keys.add(key)
            sensitive_values_excluded += 1

    def query_pairs(message, context):
        key = message.core.id
        if key not in query_cache:
            query_cache[key] = _parse_query(message, opts)
        pairs, error = query_cache[key]
        if error:
            issue(error, "extract", context, message)
            return None
        return pairs

    def json_root(message, context):
        nonlocal total_json_bytes
        if len(message.headers) > opts.max_headers_per_message:
            issue("header_limit", "limits", context, message)
            return None
        key = message.core.id
        if key not in json_cache:
            root, error, used = _decode_json(
                message,
                opts,
                max(opts.max_total_json_bytes - total_json_bytes, 0),
            )
            total_json_bytes += used
            json_cache[key] = (root, error)
        root, error = json_cache[key]
        if error:
            if error != "empty_body":
                normalized_error = {
                    "unsupported_media_type": "json_unsupported_media_type",
                    "invalid_media_type": "json_unsupported_media_type",
                    "conflicting_media_type": "json_media_type_conflict",
                    "unsupported_charset": "json_unsupported_charset",
                    "conflicting_charset": "json_unsupported_charset",
                    "invalid_encoding": "json_invalid_encoding",
                }.get(error, error)
                issue(normalized_error, "extract", context, message)
            return None
        return root

    def record_value(
        context,
        mapping,
        message,
        value,
        ordinal,
        source,
        field_name,
        is_tenant=False,
        json_pointer=None,
    ):
        nonlocal total_value_bytes
        source_field = {
            "header": "header",
            "query": "url.query",
            "form": "form",
            "json": "body",
            "tenant_path": "url.path",
        }[source]
        value_type = _value_type(value)
        if value_type is None:
            if value is not None:
                issue("correlation_value_unsupported", "extract", context, message)
                mark_ambiguous(context, mapping, is_tenant)
            return
        if type(value) is str:
            if len(value) > opts.max_value_bytes:
                issue("correlation_value_limit", "limits", context, message)
                mark_unavailable(context, mapping, is_tenant)
                return
            if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
                issue("correlation_value_invalid", "extract", context, message)
                mark_unavailable(context, mapping, is_tenant)
                return
            if not value.strip():
                return
        size = _value_size(value)
        if size is None:
            issue("correlation_value_encoding_invalid", "extract", context, message)
            mark_unavailable(context, mapping, is_tenant)
            return
        if size > opts.max_value_bytes:
            issue("correlation_value_limit", "limits", context, message)
            mark_unavailable(context, mapping, is_tenant)
            return
        if type(value) is str and _SENSITIVE_ASSIGNMENT.search(value):
            issue("sensitive_value_excluded", "privacy", context, message)
            count_sensitive_exclusion(
                context, message, source_field, field_name, ordinal
            )
            mark_unavailable(context, mapping, is_tenant)
            return

        if _has_sensitive_evidence(
            evidence_index,
            context["occurrence_id"],
            message.core.id,
            source_field,
            field_name,
            ordinal,
            json_pointer,
        ):
            issue("sensitive_value_excluded", "privacy", context, message)
            count_sensitive_exclusion(
                context, message, source_field, field_name, ordinal
            )
            mark_unavailable(context, mapping, is_tenant)
            return

        selector = _selector(message, source, ordinal, field_name)
        if is_tenant:
            observation_id = sid(
                "tenant-observation",
                context["event_id"],
                mapping.mapping_id,
                message.core.id,
                selector,
                ordinal,
                value_type,
            )
            if observation_id in observation_ids:
                return
            if len(tenant_observations) + len(observations) >= opts.max_observations:
                issue("correlation_observation_limit", "limits", context, message)
                mark_unavailable(context, mapping, True)
                return
            if size > opts.max_total_value_bytes - total_value_bytes:
                issue("comparison_byte_limit", "limits", context, message)
                mark_unavailable(context, mapping, True)
                return
            total_value_bytes += size
            observation_ids.add(observation_id)
            observation = TenantScopeObservation(
                id=observation_id,
                event_id=context["event_id"],
                occurrence_id=context["occurrence_id"],
                message_id=message.core.id,
                selector=selector,
                mapping_id=mapping.mapping_id,
                source=mapping.source,
                direction=message.core.direction,
                value_type=value_type,
                ordinal=ordinal,
            )
            tenant_observations.append(observation)
            context["tenant_records"].append((observation, value))
        else:
            observation_id = sid(
                "correlation-observation",
                context["event_id"],
                mapping.mapping_id,
                message.core.id,
                selector,
                ordinal,
                value_type,
            )
            if observation_id in observation_ids:
                return
            if len(tenant_observations) + len(observations) >= opts.max_observations:
                issue("correlation_observation_limit", "limits", context, message)
                mark_unavailable(context, mapping, False)
                return
            if size > opts.max_total_value_bytes - total_value_bytes:
                issue("comparison_byte_limit", "limits", context, message)
                mark_unavailable(context, mapping, False)
                return
            total_value_bytes += size
            observation_ids.add(observation_id)
            observation = CorrelationKeyObservation(
                id=observation_id,
                event_id=context["event_id"],
                occurrence_id=context["occurrence_id"],
                message_id=message.core.id,
                selector=selector,
                mapping_id=mapping.mapping_id,
                role=mapping.role,
                namespace=mapping.namespace,
                source=mapping.source,
                direction=message.core.direction,
                value_type=value_type,
                ordinal=ordinal,
            )
            observations.append(observation)
            context["correlation_records"].append((observation, value))

    def extract_mapping(context, mapping, is_tenant=False):
        source = mapping.source
        direction = "request" if source == "tenant_path" else mapping.direction
        message = context["messages"].get(direction)
        if message is None:
            return
        if source_blocked(context, message, source):
            reason = blocked_reason(message, source)
            stage = "extract" if reason.startswith("json_") else "privacy"
            issue(reason, stage, context, message)
            mark_unavailable(context, mapping, is_tenant)
            return

        matches = []
        field_name = mapping.name
        json_pointer = None

        if source == "header":
            if len(message.headers) > opts.max_headers_per_message:
                issue("header_limit", "limits", context, message)
                mark_unavailable(context, mapping, is_tenant)
                return
            matches = [
                (item.ordinal, item.value, item.name.lower())
                for item in message.headers
                if item.name.lower() == mapping.name.lower()
            ]
            if len(matches) > 1:
                issue("correlation_mapping_ambiguous", "extract", context, message)
                mark_ambiguous(context, mapping, is_tenant)
                return
        elif source == "query":
            pairs = query_pairs(message, context)
            if pairs is None:
                mark_unavailable(context, mapping, is_tenant)
                return
            matches = [
                (ordinal, value, mapping.name)
                for ordinal, (name, value) in enumerate(pairs)
                if name == mapping.name
            ]
            if len(matches) > 1:
                issue("correlation_mapping_ambiguous", "extract", context, message)
                mark_ambiguous(context, mapping, is_tenant)
                return
        elif source == "form":
            params = message.post_data_params
            if (
                not params
                and message.body.state == "present"
                and len(message.headers) > opts.max_headers_per_message
            ):
                issue("header_limit", "limits", context, message)
                mark_unavailable(context, mapping, is_tenant)
                return
            if not params and (
                message.body.state
                in {"omitted", "truncated", "unavailable", "parse_error"}
                or (message.body.state == "present" and _is_form_media_type(message))
            ):
                code = (
                    "form_parameters_unavailable"
                    if message.body.state == "present"
                    else "form_source_unavailable"
                )
                issue(code, "extract", context, message)
                mark_unavailable(context, mapping, is_tenant)
                return
            if len(params) > opts.max_parameters_per_message:
                issue("form_parameter_limit", "limits", context, message)
                mark_unavailable(context, mapping, is_tenant)
                return
            matches = [
                (item.ordinal, item.value, item.name)
                for item in params
                if item.name == mapping.name
            ]
            if len(matches) > 1:
                issue("correlation_mapping_ambiguous", "extract", context, message)
                mark_ambiguous(context, mapping, is_tenant)
                return
        elif source == "json":
            root = json_root(message, context)
            if root is None:
                if message.body.state not in {"empty"}:
                    mark_unavailable(context, mapping, is_tenant)
                return
            if mapping.name not in root:
                return
            ordinal = tuple(root).index(mapping.name)
            json_pointer = "/" + _pointer_escape(mapping.name)
            matches = [(ordinal, root[mapping.name], mapping.name)]
        elif source == "tenant_path":
            url = context["request"].url if context["request"] else None
            if not url:
                return
            try:
                if len(url) > opts.max_url_bytes:
                    raise ValueError
                if len(url.encode("utf-8", errors="strict")) > opts.max_url_bytes:
                    raise ValueError
                path = urlsplit(url).path
                parts = path.split("/")
                if len(parts) < 4 or parts[1] != "tenants":
                    return
                raw_segment = parts[2]
                value = unquote(raw_segment, encoding="utf-8", errors="strict")
                if (
                    not value
                    or value in {".", ".."}
                    or "/" in value
                    or "\\" in value
                    or any(ord(char) < 0x20 or ord(char) == 0x7F for char in value)
                ):
                    raise ValueError
                matches = [(2, value, None)]
                field_name = None
            except (ValueError, UnicodeError):
                issue("tenant_path_invalid", "extract", context, message)
                mark_unavailable(context, mapping, True)
                return

        if not matches:
            return
        ordinal, value, field_name = matches[0]
        if source == "header":
            value = value.strip(" \t")
        record_value(
            context,
            mapping,
            message,
            value,
            ordinal,
            source,
            field_name,
            is_tenant=is_tenant,
            json_pointer=json_pointer,
        )

    for context in contexts:
        for mapping in correlation_mappings:
            extract_mapping(context, mapping)
        for mapping in tenant_mappings:
            extract_mapping(context, mapping, is_tenant=True)

        request = context["request"]
        response = context["response"]
        if request is not None:
            if len(request.headers) > opts.max_headers_per_message:
                issue("header_limit", "limits", context, request)
            elif source_blocked(context, request, "header"):
                issue(
                    blocked_reason(request, "header"),
                    "privacy",
                    context,
                    request,
                )
            else:
                trace, trace_error = _traceparent(request)
                if trace_error:
                    issue(trace_error, "trace", context, request)
                elif trace is not None:
                    trace_id, header = trace
                    if _has_sensitive_evidence(
                        evidence_index,
                        context["occurrence_id"],
                        request.core.id,
                        "header",
                        "traceparent",
                        header.ordinal,
                    ):
                        issue("traceparent_sensitive", "privacy", context, request)
                    else:
                        trace_observation_id = sid(
                            "trace-observation",
                            context["event_id"],
                            request.core.id,
                            header.ordinal,
                        )
                        context["trace_id"] = trace_id
                        context["trace_observation"] = TraceContextObservation(
                            id=trace_observation_id,
                            event_id=context["event_id"],
                            occurrence_id=context["occurrence_id"],
                            message_id=request.core.id,
                            selector=_selector(
                                request, "header", header.ordinal, "traceparent"
                            ),
                        )

        if response is not None and response.status == 202:
            if len(response.headers) > opts.max_headers_per_message:
                issue("header_limit", "limits", context, response)
            else:
                locations = [
                    item for item in response.headers if item.name.lower() == "location"
                ]
                if len(locations) > 1:
                    issue("location_header_ambiguous", "async", context, response)
                elif len(locations) == 1 and request is None:
                    issue("invalid_location_target", "async", context, response)
                elif len(locations) == 1:
                    header = locations[0]
                    if source_blocked(context, response, "header"):
                        issue(
                            blocked_reason(response, "header"),
                            "privacy",
                            context,
                            response,
                        )
                    elif len(header.value) > opts.max_location_bytes:
                        issue("invalid_location_target", "async", context, response)
                    elif _SENSITIVE_ASSIGNMENT.search(
                        header.value
                    ) or _has_sensitive_evidence(
                        evidence_index,
                        context["occurrence_id"],
                        response.core.id,
                        "header",
                        "location",
                        header.ordinal,
                    ):
                        issue("sensitive_value_excluded", "privacy", context, response)
                        count_sensitive_exclusion(
                            context, response, "header", "location", header.ordinal
                        )
                    else:
                        target, error = _location_target(
                            request.url,
                            header.value.strip(" \t"),
                            opts,
                        )
                        if error:
                            issue(error, "async", context, response)
                        elif target[0] != context["origin"]:
                            issue(
                                "location_origin_mismatch", "async", context, response
                            )
                        else:
                            context["handoff"] = {
                                "target": target,
                                "evidence_id": sid(
                                    "location-handoff",
                                    context["event_id"],
                                    response.core.id,
                                    header.ordinal,
                                ),
                                "occurrence_id": context["occurrence_id"],
                                "message_id": response.core.id,
                                "selector": _selector(
                                    response, "header", header.ordinal, "location"
                                ),
                                "response": response,
                            }

    # Resolve tenant scope before creating public events. Compared values remain local.
    for context in contexts:
        records = context["tenant_records"]
        if selected_profile.tenant_policy == "tenant_not_applicable":
            context["tenant_status"] = "not_applicable"
        elif context["tenant_conflict"]:
            context["tenant_status"] = "conflict"
            issue("tenant_scope_conflict", "scope", context)
        elif context["tenant_unavailable"]:
            context["tenant_status"] = "unavailable"
        elif records:
            values = {(type(value).__name__, value) for _, value in records}
            if len(values) != 1:
                context["tenant_status"] = "conflict"
                issue("tenant_scope_conflict", "scope", context)
            else:
                context["tenant_status"] = "known"
                context["tenant_value"] = records[0][1]
        else:
            context["tenant_status"] = "unknown"
            if tenant_mappings:
                issue("tenant_scope_unknown", "scope", context)

        origin = context["origin"]
        status = context["tenant_status"]
        if origin is None:
            continue
        if status == "known":
            value = context["tenant_value"]
            context["scope_key"] = ("known", origin, type(value).__name__, value)
        elif status == "not_applicable":
            context["scope_key"] = ("not_applicable", origin)
        elif (
            status == "unknown"
            and selected_profile.tenant_policy == "single_tenant_capture"
            and not context["tenant_unavailable"]
            and not context["tenant_conflict"]
        ):
            context["scope_key"] = (
                "assumed",
                origin,
                receipt.id,
            )

    tenant_scope_members = defaultdict(list)
    origin_members = defaultdict(list)
    for context in contexts:
        if context["scope_key"] is not None:
            tenant_scope_members[context["scope_key"]].append(context)
        if context["origin"] is not None:
            origin_members[context["origin"]].append(context)

    for scope_key, members in tenant_scope_members.items():
        basis = scope_key[0]
        if basis == "known":
            member_ids = sorted(
                observation.id
                for context in members
                for observation, _ in context["tenant_records"]
            )
            tenant_basis: TenantBasis = "observed"
        else:
            member_ids = sorted(context["event_id"] for context in members)
            tenant_basis = (
                "not_applicable" if basis == "not_applicable" else "profile_assumption"
            )
        scope_id = sid("tenant-scope", basis, *member_ids)
        for context in members:
            context["tenant_scope_id"] = scope_id
            context["tenant_basis"] = tenant_basis

    for origin, members in origin_members.items():
        scope_id = sid(
            "origin-scope",
            *sorted(context["event_id"] for context in members),
        )
        for context in members:
            context["origin_scope_id"] = scope_id

    workflow_events = []
    context_by_event = {}
    for context in contexts:
        stateful_event = context["stateful_event"]
        request = context["request"]
        response = context["response"]
        event = WorkflowEvent(
            id=context["event_id"],
            stateful_event_id=stateful_event.id,
            receipt_id=receipt.id,
            blob_id=receipt.blob_id,
            occurrence_id=context["occurrence_id"],
            position=context["position"],
            selector=stateful_event.selector,
            message_ids=stateful_event.message_ids,
            request_message_id=request.core.id if request else None,
            response_message_id=response.core.id if response else None,
            intent_id=intents_by_occurrence.get(context["occurrence_id"]),
            origin_scope_id=context["origin_scope_id"],
            tenant_scope_id=context["tenant_scope_id"],
            tenant_scope_status=context["tenant_status"],
            tenant_scope_basis=context.get("tenant_basis"),
            temporal_order_available=context["bounds"] is not None,
        )
        workflow_events.append(event)
        context_by_event[event.id] = context

    # A single event cannot silently contribute two conflicting values to one role.
    role_values = defaultdict(set)
    for context in contexts:
        for observation, value in context["correlation_records"]:
            role_values[
                (context["event_id"], observation.role, observation.namespace)
            ].add((type(value).__name__, value))
    for (event_id, role, namespace), values in role_values.items():
        if len(values) > 1:
            context = context_by_event[event_id]
            context["ambiguous_roles"].add((role, namespace))
            issue("correlation_mapping_ambiguous", "scope", context)

    # Equality buckets are keyed by exact typed values and compatible scopes.
    buckets = defaultdict(list)
    for context in contexts:
        if context["origin"] is None or context["scope_key"] is None:
            continue
        for observation, value in context["correlation_records"]:
            role_key = (observation.role, observation.namespace)
            if (
                role_key in context["ambiguous_roles"]
                or role_key in context["unavailable_roles"]
            ):
                continue
            key = (
                observation.role,
                observation.namespace,
                context["origin"],
                context["scope_key"],
                type(value).__name__,
                value,
            )
            buckets[key].append((context, observation))

    groups: list[CorrelationGroupCandidate] = []
    group_ids = set()
    group_members_by_id = {}
    for key, members in buckets.items():
        role, namespace = key[0], key[1]
        distinct_events = sorted({context["event_id"] for context, _ in members})
        if len(distinct_events) < 2:
            continue
        all_observation_ids = sorted({observation.id for _, observation in members})
        group_id = sid(
            "correlation-group",
            role,
            namespace,
            *distinct_events,
            *all_observation_ids,
        )
        if group_id in group_ids:
            continue
        if len(groups) >= opts.max_groups:
            skipped_groups += 1
            issue("correlation_group_limit", "limits")
            continue
        observation_limit = opts.max_group_members * 4
        truncated = (
            len(distinct_events) > opts.max_group_members
            or len(all_observation_ids) > observation_limit
        )
        if truncated:
            issue("correlation_group_member_limit", "limits")
        selected_events = tuple(distinct_events[: opts.max_group_members])
        selected_observations = tuple(all_observation_ids[: opts.max_group_members * 4])
        first_context = context_by_event[selected_events[0]]
        basis = first_context["tenant_basis"]
        groups.append(
            CorrelationGroupCandidate(
                id=group_id,
                role=role,
                namespace=namespace,
                event_ids=selected_events,
                observation_ids=selected_observations,
                tenant_scope_id=first_context["tenant_scope_id"],
                tenant_basis=basis,
                member_count=len(distinct_events),
                truncated=truncated,
            )
        )
        group_ids.add(group_id)
        group_members_by_id[group_id] = tuple(distinct_events)

    # Parent-operation references are directional, unlike ordinary equality groups.
    parent_buckets = defaultdict(lambda: {"async": [], "parent": []})
    for context in contexts:
        if context["origin"] is None or context["scope_key"] is None:
            continue
        for observation, value in context["correlation_records"]:
            role_key = (observation.role, observation.namespace)
            if (
                role_key in context["ambiguous_roles"]
                or role_key in context["unavailable_roles"]
            ):
                continue
            if observation.role not in {"async_operation_id", "parent_operation_id"}:
                continue
            key = (
                observation.namespace,
                context["origin"],
                context["scope_key"],
                type(value).__name__,
                value,
            )
            bucket = parent_buckets[key]
            bucket[
                "async" if observation.role == "async_operation_id" else "parent"
            ].append((context, observation))

    links: list[CorrelationLinkCandidate] = []
    link_ids = set()
    link_by_id = {}

    def add_link(
        source_context,
        target_context,
        relation_type,
        basis,
        evidence_ids,
        temporal_relation,
        allow_self=False,
    ):
        nonlocal skipped_links
        if source_context["event_id"] == target_context["event_id"] and not allow_self:
            return None
        link_id = sid(
            "correlation-link",
            source_context["event_id"],
            target_context["event_id"],
            relation_type,
            *sorted(evidence_ids),
        )
        if link_id in link_by_id:
            return link_by_id[link_id]
        if len(links) >= opts.max_links:
            skipped_links += 1
            issue("graph_edge_limit", "limits")
            return None
        link = CorrelationLinkCandidate(
            id=link_id,
            source_event_id=source_context["event_id"],
            target_event_id=target_context["event_id"],
            relation_type=relation_type,
            basis=basis,
            evidence_ids=tuple(sorted(set(evidence_ids))),
            temporal_relation=temporal_relation,
        )
        links.append(link)
        link_ids.add(link_id)
        link_by_id[link_id] = link
        return link

    for bucket in parent_buckets.values():
        async_events = {}
        parent_events = {}
        for context, observation in bucket["async"]:
            async_events.setdefault(context["event_id"], []).append(observation)
        for context, observation in bucket["parent"]:
            parent_events.setdefault(context["event_id"], []).append(observation)
        if not async_events or not parent_events:
            continue
        if len(async_events) != 1:
            issue("correlation_mapping_ambiguous", "graph")
            continue
        source_id, source_observations = next(iter(async_events.items()))
        source_context = context_by_event[source_id]
        for target_id, target_observations in parent_events.items():
            target_context = context_by_event[target_id]
            evidence_ids = [
                item.id for item in source_observations + target_observations
            ]
            relation = _temporal_relation(
                source_context["bounds"], target_context["bounds"]
            )
            add_link(
                source_context,
                target_context,
                "parent_child_operation",
                "explicit_parent_operation_id",
                evidence_ids,
                relation,
                allow_self=True,
            )

    # Match 202/Location handoffs to exact request targets; no replay or network I/O.
    request_targets = defaultdict(list)
    for context in contexts:
        request = context["request"]
        if request is None:
            continue
        target = _uri_key(request.url, opts.max_url_bytes)
        if target is not None:
            request_targets[target].append(context)

    async_operations: list[AsyncOperationCandidate] = []
    for context in contexts:
        handoff = context["handoff"]
        if handoff is None:
            continue
        raw_matches = request_targets.get(handoff["target"], ())
        too_many_matches = len(raw_matches) > opts.max_group_members + 1
        exact_matches = (
            []
            if too_many_matches
            else [
                item for item in raw_matches if item["event_id"] != context["event_id"]
            ]
        )
        if len(exact_matches) > opts.max_group_members:
            too_many_matches = True
            exact_matches = []
        compatible = []
        incompatible_scope = False
        for candidate in exact_matches:
            if (
                context["scope_key"] is None
                or candidate["scope_key"] is None
                or context["scope_key"] != candidate["scope_key"]
            ):
                incompatible_scope = True
                continue
            compatible.append(candidate)

        linked_contexts = []
        linked_relations = []
        linked_polling = False
        uncertain_polling = False
        ambiguous = incompatible_scope or too_many_matches
        if incompatible_scope:
            issue("tenant_scope_unknown", "async", context)
        if too_many_matches:
            issue("async_followup_ambiguous", "async", context)
        if len(compatible) == 1:
            candidate = compatible[0]
            relation = _temporal_relation(context["bounds"], candidate["bounds"])
            if relation == "conflicting_exporter_intervals":
                ambiguous = True
                issue("async_followup_ambiguous", "async", context)
            else:
                method = candidate["request"].method or ""
                relation_type = (
                    "async_poll_candidate"
                    if method.upper() in {"GET", "HEAD"}
                    and relation == "ordered_by_exporter_intervals"
                    else "async_followup_target_match_candidate"
                )
                link = add_link(
                    context,
                    candidate,
                    relation_type,
                    "http_202_location_target",
                    [handoff["evidence_id"]],
                    relation,
                )
                if link is not None:
                    linked_contexts.append(candidate)
                    linked_relations.append(relation)
                    if relation_type == "async_poll_candidate":
                        linked_polling = True
                    elif method.upper() in {"GET", "HEAD"}:
                        uncertain_polling = True
                else:
                    ambiguous = True
        elif len(compatible) > 1:
            classifications = [
                (
                    candidate,
                    _temporal_relation(context["bounds"], candidate["bounds"]),
                )
                for candidate in compatible
            ]
            ordered_polls = [
                (candidate, relation)
                for candidate, relation in classifications
                if relation == "ordered_by_exporter_intervals"
                and (candidate["request"].method or "").upper() in {"GET", "HEAD"}
            ]
            uncertain = [
                (candidate, relation)
                for candidate, relation in classifications
                if (candidate, relation) not in ordered_polls
            ]
            for candidate, relation in ordered_polls:
                link = add_link(
                    context,
                    candidate,
                    "async_poll_candidate",
                    "http_202_location_target",
                    [handoff["evidence_id"]],
                    relation,
                )
                if link is not None:
                    linked_contexts.append(candidate)
                    linked_relations.append(relation)
                    linked_polling = True
                else:
                    ambiguous = True
            if uncertain:
                uncertain_polling = any(
                    (candidate["request"].method or "").upper() in {"GET", "HEAD"}
                    for candidate, _ in uncertain
                )
                ambiguous = True
                issue("async_followup_ambiguous", "async", context)
        elif exact_matches:
            ambiguous = True
            issue("async_followup_ambiguous", "async", context)

        if ambiguous or uncertain_polling:
            polling_observation = "ambiguous"
        elif linked_polling:
            polling_observation = "observed"
        else:
            polling_observation = "not_observed_in_capture"

        if linked_relations and all(
            item == "ordered_by_exporter_intervals" for item in linked_relations
        ):
            temporal_basis = "exporter_interval_ordering_candidate"
        elif linked_relations and all(item == "unknown" for item in linked_relations):
            temporal_basis = "unknown"
        elif linked_relations:
            temporal_basis = "mixed"
        else:
            temporal_basis = "unknown"

        operation_observation_ids = tuple(
            sorted(
                observation.id
                for observation, _ in context["correlation_records"]
                if observation.role == "async_operation_id"
                and (observation.role, observation.namespace)
                not in context["ambiguous_roles"]
                and (observation.role, observation.namespace)
                not in context["unavailable_roles"]
            )
        )
        followup_ids = tuple(sorted(item["event_id"] for item in linked_contexts))
        async_id = sid(
            "async-operation-candidate",
            context["event_id"],
            handoff["evidence_id"],
            *operation_observation_ids,
            *followup_ids,
            polling_observation,
        )
        if len(async_operations) >= opts.max_groups:
            skipped_groups += 1
            issue("correlation_group_limit", "limits", context)
            continue
        async_operations.append(
            AsyncOperationCandidate(
                id=async_id,
                initiating_event_id=context["event_id"],
                handoff_evidence_id=handoff["evidence_id"],
                handoff_occurrence_id=handoff["occurrence_id"],
                handoff_message_id=handoff["message_id"],
                handoff_selector=handoff["selector"],
                operation_observation_ids=operation_observation_ids,
                followup_event_ids=followup_ids,
                polling_observation=polling_observation,
                temporal_basis=temporal_basis,
            )
        )

    # Trace IDs form an independent grouping plane and never merge workflows.
    trace_buckets = defaultdict(list)
    trace_observations = []
    for context in contexts:
        observation = context["trace_observation"]
        if observation is None:
            continue
        trace_observations.append(observation)
        trace_buckets[context["trace_id"]].append((context, observation))

    trace_groups: list[TraceContextGroupCandidate] = []
    for members in trace_buckets.values():
        distinct_events = sorted({context["event_id"] for context, _ in members})
        if len(distinct_events) < 2:
            continue
        member_observation_ids = sorted({observation.id for _, observation in members})
        truncated = len(distinct_events) > opts.max_group_members
        if truncated:
            issue("correlation_group_member_limit", "limits")
        if len(trace_groups) >= opts.max_groups:
            skipped_groups += 1
            issue("correlation_group_limit", "limits")
            continue
        trace_groups.append(
            TraceContextGroupCandidate(
                id=sid("trace-context-group", *member_observation_ids),
                event_ids=tuple(distinct_events[: opts.max_group_members]),
                observation_ids=tuple(member_observation_ids[: opts.max_group_members]),
                member_count=len(distinct_events),
                truncated=truncated,
            )
        )

    # Preserve directed edges and report cycles rather than repairing the graph.
    adjacency = defaultdict(set)
    indegree = defaultdict(int)
    directed_nodes = set()
    for link in links:
        if link.relation_type != "parent_child_operation":
            continue
        source_id = link.source_event_id
        target_id = link.target_event_id
        directed_nodes.update((source_id, target_id))
        if target_id not in adjacency[source_id]:
            adjacency[source_id].add(target_id)
            indegree[target_id] += 1
            indegree.setdefault(source_id, 0)
    ready = [node for node in directed_nodes if indegree[node] == 0]
    visited = 0
    while ready:
        node = ready.pop()
        visited += 1
        for target_id in adjacency[node]:
            indegree[target_id] -= 1
            if indegree[target_id] == 0:
                ready.append(target_id)
    if directed_nodes and visited != len(directed_nodes):
        issue("workflow_cycle_observed", "graph")

    # Connected components are bounded and contain only explicit groups/links.
    parents = {event.id: event.id for event in workflow_events}
    connected_nodes = set()

    def find(node):
        while parents[node] != node:
            parents[node] = parents[parents[node]]
            node = parents[node]
        return node

    def union(left, right):
        root_left = find(left)
        root_right = find(right)
        if root_left != root_right:
            if root_left < root_right:
                parents[root_right] = root_left
            else:
                parents[root_left] = root_right

    for group in groups:
        members = list(group_members_by_id[group.id])
        connected_nodes.update(members)
        for event_id in members[1:]:
            union(members[0], event_id)
    for link in links:
        connected_nodes.update((link.source_event_id, link.target_event_id))
        union(link.source_event_id, link.target_event_id)

    components = defaultdict(set)
    for event_id in connected_nodes:
        components[find(event_id)].add(event_id)

    groups_by_event = defaultdict(set)
    for group in groups:
        for event_id in group_members_by_id[group.id]:
            groups_by_event[event_id].add(group.id)
    links_by_event = defaultdict(set)
    for link in links:
        links_by_event[link.source_event_id].add(link.id)
        links_by_event[link.target_event_id].add(link.id)

    workflows: list[WorkflowCandidate] = []
    for component in sorted(
        (tuple(sorted(members)) for members in components.values() if len(members) >= 2)
    ):
        if len(workflows) >= opts.max_workflows:
            skipped_workflows += 1
            issue("workflow_component_limit", "limits")
            continue
        truncated = len(component) > opts.max_workflow_events
        if truncated:
            issue("workflow_component_limit", "limits")
        selected_event_ids = component[: opts.max_workflow_events]
        component_groups = tuple(
            sorted(
                {
                    group_id
                    for event_id in component
                    for group_id in groups_by_event.get(event_id, ())
                }
            )
        )
        component_links = tuple(
            sorted(
                {
                    link_id
                    for event_id in component
                    for link_id in links_by_event.get(event_id, ())
                }
            )
        )
        component_contexts = [context_by_event[event_id] for event_id in component]
        tenant_statuses = {context["tenant_status"] for context in component_contexts}
        if tenant_statuses == {"known"}:
            tenant_status = "known"
        elif tenant_statuses == {"not_applicable"}:
            tenant_status = "not_applicable"
        else:
            tenant_status = "assumed_single_tenant"

        component_links_models = [link_by_id[item] for item in component_links]
        if any(
            link.temporal_relation == "conflicting_exporter_intervals"
            for link in component_links_models
        ):
            temporal_status = "conflicting_exporter_intervals"
        else:
            bounds = [context["bounds"] for context in component_contexts]
            if any(item is None for item in bounds):
                temporal_status = "unknown"
            else:
                ordered_bounds = sorted(bounds, key=lambda item: item[0])
                if any(
                    left[1] >= right[0]
                    for left, right in zip(ordered_bounds, ordered_bounds[1:])
                ):
                    temporal_status = "overlapping_intervals"
                else:
                    temporal_status = "ordered_by_exporter_intervals"

        workflow_id = sid(
            "workflow-candidate",
            *component,
            *component_groups,
            *component_links,
        )
        workflows.append(
            WorkflowCandidate(
                id=workflow_id,
                event_ids=selected_event_ids,
                group_ids=component_groups,
                link_ids=component_links,
                tenant_scope_status=tenant_status,
                temporal_order_status=temporal_status,
                member_count=len(component),
                truncated=truncated,
            )
        )

    status: Literal["complete", "partial", "failed"] = (
        "partial" if partial or diagnostic_count else "complete"
    )
    summary = WorkflowSummary(
        input_exchanges=len(import_result.exchanges),
        emitted_events=len(workflow_events),
        skipped_exchanges=max(0, len(import_result.exchanges) - len(workflow_events)),
        correlation_observations=len(observations),
        tenant_observations=len(tenant_observations),
        correlation_groups=len(groups),
        directed_links=len(links),
        workflow_candidates=len(workflows),
        async_candidates=len(async_operations),
        trace_groups=len(trace_groups),
        skipped_observations=skipped_observations,
        skipped_mappings=skipped_mappings,
        skipped_groups=skipped_groups,
        skipped_links=skipped_links,
        skipped_workflows=skipped_workflows,
        sensitive_values_excluded=sensitive_values_excluded,
        diagnostic_count=diagnostic_count,
    )
    return WorkflowAnalysis(
        case=import_result.case.case,
        source_blob_id=receipt.blob_id,
        source_receipt_id=receipt.id,
        import_status=import_result.status,
        status=status,
        profile_id=profile_fingerprint,
        profile_version=selected_profile.version,
        tenant_policy=selected_profile.tenant_policy,
        lifecycle_profile_id=lifecycle_profile_id,
        lifecycle_profile_version=lifecycle_profile.version,
        stateful_analysis_status=stateful.status,
        sensitive_analysis_status=sensitive.status,
        events=tuple(workflow_events),
        observations=tuple(observations),
        tenant_observations=tuple(tenant_observations),
        groups=tuple(groups),
        links=tuple(links),
        workflows=tuple(workflows),
        async_operations=tuple(async_operations),
        trace_observations=tuple(trace_observations),
        trace_groups=tuple(trace_groups),
        diagnostics=tuple(diagnostics),
        summary=summary,
    )
