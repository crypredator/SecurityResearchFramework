"""Versioned configuration and work reservations for the stateful foundation.

Only numeric effective limits receive a public fingerprint. Private profile
names/mappings are compared structurally inside the owning run.
"""

import hashlib
import json
import math
from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from typing import Annotated

from pydantic import Field, ValidationError

from srf.core.models import (
    ArtifactBlob,
    ArtifactReceipt,
    DomainModel,
    ProtocolMessage,
    ReceiptOccurrenceLink,
    SourceRecordOccurrence,
    Timing,
)
from srf.core.validation import ResearchCase
from srf.integrations.http.models import (
    Body,
    FormParam,
    HarCookie,
    Header,
    ImportDiagnostic,
    ImportLimits,
    ImportResult,
    ImportRun,
    ImportSummary,
    NormalizedExchange,
    NormalizedMessage,
)

from .business_logic import BusinessLogicOptions, LifecycleProfile
from .sensitive_data import SensitiveOptions, inspect_name
from .source_coverage import (
    CoverageLimits,
    CoverageRequest,
    PrivacyPolicyV1,
    SourceLocator,
    SourceMapping,
)
from .workflow_correlation import (
    CorrelationFieldMapping,
    TenantScopeMapping,
    WorkflowCorrelationOptions,
    WorkflowCorrelationProfile,
)


class FoundationError(ValueError):
    """Fixed internal error code; never contains configuration or source data."""


class SafeModel(DomainModel):
    def __init__(self, **data):
        try:
            super().__init__(**data)
        except ValidationError:
            pass
        else:
            return
        raise ValueError("invalid_foundation_input")

    @classmethod
    def model_validate(cls, obj, **kwargs):
        try:
            return super().model_validate(obj, **kwargs)
        except ValueError:
            pass
        raise ValueError("invalid_foundation_input")

    @classmethod
    def model_validate_json(cls, data, **kwargs):
        try:
            return super().model_validate_json(data, **kwargs)
        except ValueError:
            pass
        raise ValueError("invalid_foundation_input")

    @classmethod
    def model_validate_strings(cls, obj, **kwargs):
        try:
            return super().model_validate_strings(obj, **kwargs)
        except ValueError:
            pass
        raise ValueError("invalid_foundation_input")


Count = Annotated[int, Field(ge=0, le=1 << 30)]
Bytes = Annotated[int, Field(ge=0, le=2 << 30)]


class AggregateLimits(SafeModel):
    """Reservations over declared operation units, not a CPU/RSS guarantee."""

    max_work_bytes: Bytes = 512 << 20
    max_exchange_visits: Count = 100_000
    max_json_nodes: Count = 40_000_000
    max_header_slots: Count = 5_000_000
    max_parameter_slots: Count = 10_000_000
    max_comparison_slots: Count = 100_000_000
    max_output_slots: Count = 3_000_000
    max_diagnostic_slots: Count = 20_000


class FoundationOptions(SafeModel):
    workflow: WorkflowCorrelationOptions = Field(
        default_factory=WorkflowCorrelationOptions
    )
    coverage: CoverageLimits = Field(default_factory=CoverageLimits)
    aggregate: AggregateLimits = Field(default_factory=AggregateLimits)
    max_events: Annotated[int, Field(ge=1, le=10_000)] = 1000
    max_requests: Annotated[int, Field(ge=0, le=16_384)] = 1024
    max_input_exchanges: Annotated[int, Field(ge=0, le=10_000)] = 10_000
    max_core_refs: Annotated[int, Field(ge=0, le=262_144)] = 100_000
    max_input_nodes: Annotated[int, Field(ge=0, le=4_000_000)] = 1_000_000
    max_input_bytes: Annotated[int, Field(ge=0, le=128 << 20)] = 32 << 20
    max_input_field_bytes: Annotated[int, Field(ge=0, le=32 << 20)] = 4 << 20
    max_config_bytes: Annotated[int, Field(ge=0, le=64 << 10)] = 16 << 10
    max_operand_attempts: Annotated[int, Field(ge=0, le=64_000)] = 8_000
    max_operand_bytes: Annotated[int, Field(ge=0, le=512)] = 128
    max_transient_bytes: Annotated[int, Field(ge=0, le=2 << 20)] = 256 << 10
    max_transient_entries: Annotated[int, Field(ge=0, le=16_384)] = 2048
    max_resolver_source_bytes: Annotated[int, Field(ge=0, le=32 << 20)] = 4 << 20
    max_resolver_comparison_bytes: Annotated[int, Field(ge=0, le=64 << 20)] = 8 << 20
    max_comparisons: Annotated[int, Field(ge=0, le=64_000)] = 8000
    max_evidence: Annotated[int, Field(ge=0, le=16_384)] = 2048
    max_diagnostics: Annotated[int, Field(ge=0, le=512)] = 64


class WorkReservation(SafeModel):
    work_bytes: int
    exchange_visits: int
    json_nodes: int
    header_slots: int
    parameter_slots: int
    comparison_slots: int
    output_slots: int
    diagnostic_slots: int


# Explicit schemas pin the option propagation used by PHASE 14.2. A
# dependency adding even a defaulted field needs a new reviewed mapping.
_BUSINESS_FIELDS = frozenset(
    "max_exchanges max_url_bytes max_json_bytes max_total_bytes max_json_depth "
    "max_json_nodes max_fields max_comparisons max_diagnostics".split()
)
_SENSITIVE_FIELDS = frozenset(
    "max_exchanges max_diagnostics max_evidence_per_message max_total_evidence "
    "max_body_bytes max_total_body_bytes max_candidate_bytes max_total_candidate_bytes "
    "max_url_bytes max_path_segments max_json_depth max_json_nodes "
    "max_headers_per_message max_cookies_per_message max_parameters_per_message "
    "max_messages_per_exchange max_matches_per_value".split()
)
_WORKFLOW_FIELDS = frozenset(
    "max_exchanges max_correlation_mappings max_tenant_mappings "
    "max_headers_per_message max_parameters_per_message max_url_bytes "
    "max_json_bytes max_total_json_bytes max_json_depth max_json_nodes "
    "max_observations max_value_bytes max_total_value_bytes max_group_members "
    "max_groups max_links max_workflow_events max_workflows max_location_bytes "
    "max_diagnostics".split()
)
_IMPORT_FIELDS = frozenset(
    "max_bytes max_entries max_body max_encoded_body max_depth max_seconds".split()
)


def effective_options(w):
    if (
        set(BusinessLogicOptions.model_fields) != _BUSINESS_FIELDS
        or set(SensitiveOptions.model_fields) != _SENSITIVE_FIELDS
        or set(WorkflowCorrelationOptions.model_fields) != _WORKFLOW_FIELDS
        or set(ImportLimits.model_fields) != _IMPORT_FIELDS
    ):
        raise FoundationError("dependency_mismatch")
    b = BusinessLogicOptions(
        max_exchanges=w.max_exchanges,
        max_url_bytes=w.max_url_bytes,
        max_json_bytes=w.max_json_bytes,
        max_total_bytes=w.max_total_json_bytes,
        max_json_depth=w.max_json_depth,
        max_json_nodes=w.max_json_nodes,
        max_diagnostics=w.max_diagnostics,
    )
    s = SensitiveOptions(
        max_exchanges=w.max_exchanges,
        max_diagnostics=w.max_diagnostics,
        max_body_bytes=w.max_json_bytes,
        max_total_body_bytes=w.max_total_json_bytes,
        max_url_bytes=w.max_url_bytes,
        max_json_depth=w.max_json_depth,
        max_json_nodes=w.max_json_nodes,
        max_headers_per_message=w.max_headers_per_message,
        max_parameters_per_message=w.max_parameters_per_message,
    )
    if b.max_fields != 4096 or b.max_comparisons != 4096:
        raise FoundationError("dependency_mismatch")
    defaults = {
        "max_evidence_per_message": 256,
        "max_total_evidence": 100000,
        "max_candidate_bytes": 65536,
        "max_total_candidate_bytes": 67108864,
        "max_path_segments": 128,
        "max_cookies_per_message": 256,
        "max_messages_per_exchange": 2,
        "max_matches_per_value": 128,
    }
    if any(getattr(s, key) != value for key, value in defaults.items()):
        raise FoundationError("dependency_mismatch")
    return b, s


_CONFIG_TYPES = (
    FoundationOptions,
    AggregateLimits,
    WorkflowCorrelationOptions,
    CoverageLimits,
    WorkflowCorrelationProfile,
    LifecycleProfile,
    CorrelationFieldMapping,
    TenantScopeMapping,
    PrivacyPolicyV1,
    SourceMapping,
    CoverageRequest,
    SourceLocator,
    ImportLimits,
    BusinessLogicOptions,
    SensitiveOptions,
)
_SOURCE_TYPES = (
    ArtifactBlob,
    ArtifactReceipt,
    ProtocolMessage,
    ReceiptOccurrenceLink,
    SourceRecordOccurrence,
    Timing,
    Body,
    FormParam,
    HarCookie,
    Header,
    ImportDiagnostic,
    ImportLimits,
    ImportRun,
    ImportSummary,
    NormalizedExchange,
    NormalizedMessage,
)


def fields_of(value):
    fields = type(value).model_fields
    if len(value.__dict__) != len(fields) or any(
        name not in value.__dict__ for name in fields
    ):
        raise FoundationError("invalid_input")
    return fields


class _Meter:
    def __init__(self, nodes, size, field, reason):
        self.nodes = 0
        self.bytes = 0
        self.max_nodes = nodes
        self.max_bytes = size
        self.max_field = field
        self.reason = reason

    def charge(self, nodes=0, size=0):
        if nodes > self.max_nodes - self.nodes or size > self.max_bytes - self.bytes:
            raise FoundationError(self.reason)
        self.nodes += nodes
        self.bytes += size

    def visit(self, value, types, *, depth=0, clone=False):
        if depth > 16:
            raise FoundationError(self.reason)
        self.charge(nodes=1)
        cls = type(value)
        if cls in types:
            fields = fields_of(value)
            self.charge(size=16 * len(fields))
            data = {}
            for name in fields:
                item = getattr(value, name)
                checked = self.visit(item, types, depth=depth + 1, clone=clone)
                data[name] = checked
            # Revalidation rejects unchecked model_copy/model_construct inputs.
            new = cls(**data)
            if not clone and new != value:
                raise FoundationError("invalid_input")
            return new if clone else value
        if cls is tuple:
            if len(value) > self.max_nodes - self.nodes:
                raise FoundationError(self.reason)
            self.charge(size=8 * len(value))
            if clone:
                return tuple(
                    self.visit(x, types, depth=depth + 1, clone=True) for x in value
                )
            for x in value:
                self.visit(x, types, depth=depth + 1)
            return value
        if cls in (str, bytes):
            if len(value) > self.max_field:
                raise FoundationError(self.reason)
            count = len(value) if cls is bytes or value.isascii() else 4 * len(value)
            self.charge(size=count)
            if cls is str and any(0xD800 <= ord(x) <= 0xDFFF for x in value):
                raise FoundationError("invalid_input")
        elif value is None or cls is bool:
            self.charge(size=8)
        elif cls is int and value.bit_length() <= 64:
            self.charge(size=16)
        elif cls is float and math.isfinite(value):
            self.charge(size=16)
        elif cls is datetime and not clone:
            self.charge(size=32)
            if value.utcoffset() is None:
                raise FoundationError("invalid_input")
        else:
            raise FoundationError("invalid_input")
        return value


def validated_options(options):
    # A small fixed ceiling protects validation of the options themselves.
    if type(options) is not FoundationOptions:
        raise FoundationError("invalid_config")
    try:
        return _Meter(1024, 65536, 1024, "config_limit").visit(
            options, _CONFIG_TYPES, clone=True
        )
    except FoundationError:
        raise
    except ValueError:
        raise FoundationError("invalid_config") from None


def validate_configuration(options, profile, policy, requests):
    opts = validated_options(options)
    if (
        type(profile) is not WorkflowCorrelationProfile
        or type(policy) is not PrivacyPolicyV1
    ):
        raise FoundationError("invalid_config")
    if type(requests) not in (tuple, list):
        raise FoundationError("invalid_config")
    if len(requests) > min(opts.max_requests, opts.coverage.max_requests):
        raise FoundationError("request_limit")
    if opts.workflow.max_exchanges > opts.max_events:
        raise FoundationError("invalid_config")
    meter = _Meter(8192, opts.max_config_bytes, 1024, "config_limit")
    try:
        profile = meter.visit(profile, _CONFIG_TYPES, clone=True)
        policy = meter.visit(policy, _CONFIG_TYPES, clone=True)
    except FoundationError:
        raise
    except ValueError:
        raise FoundationError("invalid_profile") from None
    if (
        len(profile.correlation_mappings) > opts.workflow.max_correlation_mappings
        or len(profile.tenant_mappings) > opts.workflow.max_tenant_mappings
    ):
        raise FoundationError("invalid_config")
    # Requests are source references, not profile content. Bound separately.
    req_meter = _Meter(
        max(1, len(requests)) * 40, max(1, len(requests)) * 2048, 1024, "request_limit"
    )
    validated = tuple(
        req_meter.visit(req, _CONFIG_TYPES, clone=True) for req in requests
    )
    if any(type(req) is not CoverageRequest for req in validated):
        raise FoundationError("invalid_config")
    # PHASE 13 owns the classifiers. Profile metadata is checked locally;
    # neither raw strings nor a new hash of arbitrary names enters output.
    counters = Counter()
    ceilings = {
        "candidate_bytes": 8 << 20,
        "detector_invocations": 65536,
        "match_enumerations": 65536,
        "match_validations": 65536,
    }

    def charge(key, amount):
        if key not in ceilings or amount > ceilings[key] - counters[key]:
            raise FoundationError("config_limit")
        counters[key] += amount

    life = profile.lifecycle_profile
    names = [profile.profile_id, life.profile_id]
    for key in (
        "collections",
        "state_fields",
        "safe_labels",
        "resource_fields",
        "tenant_fields",
    ):
        names.extend(getattr(life, key))
    for item in profile.correlation_mappings:
        names.extend((item.mapping_id, item.namespace, item.name))
    for item in profile.tenant_mappings:
        names.append(item.mapping_id)
        if item.name is not None:
            names.append(item.name)
    for mapping in policy.mappings:
        names.append(mapping.name)
        if mapping.label is not None:
            names.append(mapping.label)
    for name in names:
        if inspect_name(name, charge):
            raise FoundationError("invalid_profile")
    return opts, profile, policy, validated


def preflight_input(result, opts):
    if type(result) is not ImportResult or type(result.case) is not ResearchCase:
        raise FoundationError("invalid_input")
    fields_of(result)
    if (
        result.status not in ("complete", "partial", "failed")
        or result.status == "failed"
    ):
        raise FoundationError("invalid_input")
    if (
        type(result.run) is not ImportRun
        or type(result.run.options) is not ImportLimits
    ):
        raise FoundationError("invalid_input")
    if (
        type(result.exchanges) is not tuple
        or len(result.exchanges) > opts.max_input_exchanges
    ):
        raise FoundationError("input_limit")
    case = result.case
    fields_of(case)
    core = (
        case.blobs,
        case.receipts,
        case.occurrences,
        case.receipt_occurrence_links,
        case.messages,
    )
    if any(type(x) is not tuple for x in core):
        raise FoundationError("invalid_input")
    if sum(map(len, core)) > opts.max_core_refs:
        raise FoundationError("input_limit")
    # Computed Core identities include case/registration metadata and
    # are consulted repeatedly by upstream. Bound it separately from body bytes.
    metadata = _Meter(
        opts.max_core_refs * 8 + 16, opts.max_input_bytes, 1024, "input_limit"
    )
    metadata.visit(case.case, ())
    if result.receipt is not None:
        for name in ("case", "source", "registration_key"):
            metadata.visit(getattr(result.receipt, name), ())
    for receipt in case.receipts:
        for name in ("case", "source", "registration_key"):
            metadata.visit(getattr(receipt, name), ())
    for occurrence in case.occurrences:
        for name in ("case", "locator_profile"):
            metadata.visit(getattr(occurrence, name), ())
    meter = _Meter(
        opts.max_input_nodes,
        opts.max_input_bytes,
        opts.max_input_field_bytes,
        "input_limit",
    )
    for item in (
        case.case,
        *core,
        result.receipt,
        result.run,
        result.summary,
        result.exchanges,
        result.diagnostics,
        result.adapter,
        result.status,
    ):
        meter.visit(item, _SOURCE_TYPES)
    if result.receipt is None or result.run.status != result.status:
        raise FoundationError("dependency_mismatch")
    summary = result.summary
    if (
        any(
            type(getattr(summary, key)) is not int or getattr(summary, key) < 0
            for key in type(summary).model_fields
        )
        or summary.processed_records + summary.skipped_records
        != summary.discovered_records
        or summary.partial_records + summary.failed_records > summary.processed_records
        or summary.extracted_messages
        != sum(len(row.messages) for row in result.exchanges)
        or len(result.exchanges) > summary.processed_records
        or (
            result.status == "complete"
            and (
                summary.partial_records
                or summary.failed_records
                or summary.skipped_records
                or summary.unsupported_records
                or summary.processed_records != len(result.exchanges)
            )
        )
    ):
        raise FoundationError("dependency_mismatch")
    return meter.nodes, meter.bytes


def _numeric_config(value):
    if type(value) is int:
        return ["integer", value]
    if type(value) is bool:
        return ["boolean", value]
    if type(value) is float and math.isfinite(value):
        return ["binary64", value.hex()]
    if type(value) in (
        FoundationOptions,
        AggregateLimits,
        WorkflowCorrelationOptions,
        CoverageLimits,
        BusinessLogicOptions,
        SensitiveOptions,
        ImportLimits,
    ):
        return [
            type(value).__name__,
            {
                key: _numeric_config(
                    float(getattr(value, key))
                    if type(value) is ImportLimits and key == "max_seconds"
                    else getattr(value, key)
                )
                for key in fields_of(value)
            },
        ]
    raise FoundationError("invalid_config")


def configuration_id(import_limits, opts, business, sensitive):
    # Only schema-defined numeric limits. Profile identities stay private.
    data = [
        "foundation-config.v1",
        *map(_numeric_config, (import_limits, opts, business, sensitive)),
    ]
    raw = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(raw.encode("ascii")).hexdigest()


@dataclass(frozen=True, repr=False)
class ConfigSnapshot:
    options: FoundationOptions
    profile: WorkflowCorrelationProfile
    policy: PrivacyPolicyV1
    import_limits: ImportLimits
    business: BusinessLogicOptions
    sensitive: SensitiveOptions
    numeric_id: str


def snapshot(opts, profile, policy, import_limits):
    limits = _Meter(128, 8192, 1024, "config_limit").visit(
        import_limits, _CONFIG_TYPES, clone=True
    )
    # Keep an independent immutable configuration snapshot. In particular,
    # matching profile names/versions or an options digest is not equality
    # of the full private profile and policy.
    opts = validated_options(opts)
    meter = _Meter(8192, opts.max_config_bytes, 1024, "config_limit")
    profile = meter.visit(profile, _CONFIG_TYPES, clone=True)
    policy = meter.visit(policy, _CONFIG_TYPES, clone=True)
    b, s = effective_options(opts.workflow)
    return ConfigSnapshot(
        opts, profile, policy, limits, b, s, configuration_id(limits, opts, b, s)
    )


def reserve_work(result, config, request_count):
    o = config.options
    w, b, s, c = o.workflow, config.business, config.sensitive, o.coverage
    n = min(len(result.exchanges), w.max_exchanges)
    # Reserve both standalone and workflow-internal upstream executions.
    # These are declared ceilings/operation slots, not exact CPU allocations.
    r = WorkReservation(
        work_bytes=(
            6 * o.max_input_bytes
            + 2 * request_count * o.max_config_bytes
            + 2 * (s.max_total_body_bytes + s.max_total_candidate_bytes)
            + 2 * b.max_total_bytes
            + w.max_total_json_bytes
            + w.max_total_value_bytes
            + n
            * 2
            * (
                2 * s.max_url_bytes
                + 2 * b.max_url_bytes
                + w.max_url_bytes
                + w.max_location_bytes
            )
            + c.max_total_source_bytes
            + c.max_candidate_bytes
            + c.max_comparison_bytes
            + o.max_resolver_source_bytes
            + o.max_resolver_comparison_bytes
            + o.max_transient_bytes
            + (8 << 20)
        ),
        exchange_visits=5 * n + 2 * len(result.exchanges),
        json_nodes=n
        * 2
        * (2 * s.max_json_nodes + 2 * b.max_json_nodes + w.max_json_nodes)
        + 2 * request_count * c.max_json_nodes,
        header_slots=n * 2 * (2 * s.max_headers_per_message + w.max_headers_per_message)
        + 2 * request_count * c.max_collection,
        parameter_slots=n
        * 2
        * (
            2 * s.max_parameters_per_message
            + w.max_parameters_per_message
            + 2 * s.max_cookies_per_message
        )
        + 2 * request_count * c.max_collection,
        comparison_slots=2 * b.max_comparisons
        + w.max_observations**2
        + o.max_comparisons
        + c.max_match_validations
        + c.max_match_enumerations,
        output_slots=2 * s.max_total_evidence
        + 2 * (n * 6 + b.max_fields * 2 + b.max_comparisons)
        + n * 4
        + 2 * w.max_observations
        + w.max_groups
        + w.max_links
        + w.max_workflows
        # Correlation groups have up to four observation refs per member.
        # Trace and async have their own output caps, not the same sink.
        + 5 * w.max_groups * w.max_group_members
        + 2 * min(n, w.max_groups) * w.max_group_members
        + 2 * min(n, w.max_groups)
        + n
        + w.max_links
        + w.max_observations
        + w.max_workflows * w.max_workflow_events
        + w.max_groups
        + 2 * w.max_links
        + c.max_records
        + request_count
        + o.max_evidence,
        diagnostic_slots=2 * s.max_diagnostics
        + 2 * b.max_diagnostics
        + w.max_diagnostics
        + c.max_diagnostics
        + o.max_diagnostics,
    )
    for key in type(r).model_fields:
        if getattr(r, key) > getattr(o.aggregate, "max_" + key):
            raise FoundationError("aggregate_limit")
    return r
