"""PHASE 14.3.1: trusted, offline analysis orchestration and typed operands.

The public entry point returns safe source-linked coverage, not raw operands
or security candidates. Only an internal owning run may resolve/compare.
"""

from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Literal

from srf.core.models import Digest, identity
from srf.integrations.http.models import ImportLimits, ImportResult

from ._coverage_sources import SourceError, SourceResolver
from ._foundation_config import (
    ConfigSnapshot,
    FoundationError,
    FoundationOptions,
    SafeModel,
    WorkReservation,
    configuration_id,
    effective_options,
    fields_of,
    preflight_input,
    reserve_work,
    snapshot,
    validate_configuration,
    validated_options,
)
from .business_logic import (
    PUBLIC_WORDS,
    BusinessLogicAnalysis,
    BusinessLogicOptions,
    analyze_business_logic,
)
from .sensitive_data import (
    SensitiveDataAnalysis,
    SensitiveOptions,
    analyze_sensitive_data,
)
from .source_coverage import (
    CoverageBatchV1,
    CoverageContext,
    CoverageDiagnostic,
    CoverageLimits,
    CoverageProof,
    CoverageRequest,
    CoverageSummary,
    Operand,
    PrivacyPolicyV1,
    SourceBinding,
    SourceCoverageV1,
    SourceLocator,
)
from .workflow_correlation import (
    WorkflowAnalysis,
    WorkflowCorrelationOptions,
    WorkflowCorrelationProfile,
    _profile_fingerprint,
    _selector,
    analyze_workflows,
)

Status = Literal["complete", "partial", "failed"]
Code = Literal[
    "invalid_input",
    "invalid_config",
    "invalid_profile",
    "config_limit",
    "request_limit",
    "input_limit",
    "aggregate_limit",
    "dependency_mismatch",
    "partial_input",
    "upstream_partial",
    "coverage_unknown",
    "coverage_failed",
    "privacy_blocked",
    "missing_observation",
    "locator_uncovered",
    "operand_limit",
    "evidence_limit",
    "type_mismatch",
    "unknown_scope",
    "comparison_limit",
    "closed_context",
    "inspection_incomplete",
]
Limit = Literal[
    "input",
    "config",
    "requests",
    "aggregate",
    "source_bytes",
    "comparison_bytes",
    "operands",
    "operand_bytes",
    "transient_bytes",
    "transient_entries",
    "evidence",
    "diagnostics",
    "comparisons",
]
_CODES = frozenset(Code.__args__)


class FoundationDiagnostic(SafeModel):
    code: Code
    request_slot: int | None = None


class FoundationManifest(SafeModel):
    schema_version: Literal["AnalysisManifest.v1"] = "AnalysisManifest.v1"
    configuration_schema: Literal["foundation-config.v1"] = "foundation-config.v1"
    case_ref: Literal[0] = 0
    profile_ref: Literal[0] = 0
    config_ref: Literal[0] = 0
    source_blob_id: Digest
    source_receipt_id: Digest
    adapter: Literal["har-1.2.v1"] = "har-1.2.v1"
    locator_profile: Literal["har-1.2-entry-index.v1"] = "har-1.2-entry-index.v1"
    parser_schema_version: Literal["2"] = "2"
    import_status: Status
    # Public digest covers only safe numeric effective options.
    numeric_config_id: Digest
    import_limits: ImportLimits
    foundation_options: FoundationOptions
    workflow_options: WorkflowCorrelationOptions
    business_options: BusinessLogicOptions
    sensitive_options: SensitiveOptions
    coverage_limits: CoverageLimits
    tenant_policy: Literal[
        "require_known_match", "single_tenant_capture", "tenant_not_applicable"
    ]
    stateful_ruleset: Literal["business-logic-14.1-v1"] = "business-logic-14.1-v1"
    sensitive_version: Literal["1"] = "1"
    sensitive_ruleset: Literal["1"] = "1"
    workflow_version: Literal["1"] = "1"
    workflow_ruleset: Literal["workflow-correlation-14.2-v1"] = (
        "workflow-correlation-14.2-v1"
    )
    coverage_schema: Literal["SourceCoverage.v1"] = "SourceCoverage.v1"
    privacy_policy_version: Literal["1"] = "1"
    inspection_plan: Literal["1"] = "1"
    business_status: Status
    sensitive_status: Status
    workflow_status: Status
    coverage_status: Status
    reservation: WorkReservation


class OperandEvidence(SafeModel):
    """Locator-specific proof reference; no value, field name or profile digest."""

    request_slot: int
    binding: SourceBinding
    event_ref: int
    observation_ref: int | None = None
    observation_kind: Literal["requested_state", "observed_state"] | None = None
    resource_ref: int | None = None
    tenant_observation_ref: int | None = None
    operand_type: Operand
    semantic_type: Literal["integer", "boolean", "enum", "opaque_string", "opaque_ref"]
    namespace_ref: int
    coverage_request_slot: int


class OperandOutcome(SafeModel):
    request_slot: int
    decision: Literal["resolved", "block", "unknown"]
    reason: Code | Literal["resolved"]
    evidence: OperandEvidence | None = None


class FoundationSummary(SafeModel):
    requested: int
    resolved: int
    blocked: int
    unknown: int
    unserved: int
    preflight_nodes: int
    preflight_bytes: int
    upstream_calls: int
    coverage_calls: int
    resolver_source_bytes: int
    resolver_comparison_bytes: int
    extraction_attempts: int
    transient_entries: int
    transient_bytes: int
    cache_hits: int
    comparisons: int
    suppressed_diagnostics: int
    suppressed_evidence: int
    exhausted: tuple[Limit, ...]
    candidate_count: Literal[0] = 0


class FoundationAnalysis(SafeModel):
    schema_version: Literal["AnalysisFoundation.v1"] = "AnalysisFoundation.v1"
    status: Status
    manifest: FoundationManifest | None = None
    coverage: CoverageBatchV1 | None = None
    operands: tuple[OperandOutcome, ...] = ()
    diagnostics: tuple[FoundationDiagnostic, ...] = ()
    summary: FoundationSummary


class _ResolverMeter:
    def __init__(self, options):
        self.used = Counter()
        self.caps = {
            "source_bytes": options.max_resolver_source_bytes,
            "comparison_bytes": options.max_resolver_comparison_bytes,
        }
        self.exhausted = set()

    def charge(self, key, amount):
        if key not in self.caps or type(amount) is not int or amount < 0:
            raise FoundationError("inspection_incomplete")
        if amount > self.caps[key] - self.used[key]:
            self.exhausted.add(key)
            raise SourceError(
                "source_limit" if key == "source_bytes" else "payload_comparison_limit"
            )
        self.used[key] += amount


@dataclass(frozen=True, repr=False)
class _TypedOperand:
    value: str | int | bool
    semantic_type: str

    def __repr__(self):
        return "<TransientOperand>"


@dataclass(frozen=True, repr=False)
class _Bundle:
    """Private in-memory ownership; not a serializable input or bearer token."""

    source: ImportResult
    config: ConfigSnapshot
    business: BusinessLogicAnalysis
    sensitive: SensitiveDataAnalysis
    workflow: WorkflowAnalysis
    coverage: CoverageContext

    def __repr__(self):
        return "<TrustedAnalysisBundle>"


def _checked_fields(value, cls):
    if type(value) is not cls:
        raise FoundationError("dependency_mismatch")
    return {key: getattr(value, key) for key in fields_of(value)}


def _validate_coverage_batch(batch, requests, source, limits):
    """Check trusted dependency's typed contract, including unchecked copies.

    The caller still owns the original CoverageContext. Validation here is
    not a way to accept external evidence or fabricate a permission.
    """
    if (
        type(batch) is not CoverageBatchV1
        or batch.schema_version != "SourceCoverage.v1"
        or batch.policy_version != "1"
        or batch.detector_version != "1"
        or batch.ruleset_version != "1"
        or batch.inspection_plan != "1"
        or batch.config_ref != 0
        or batch.status not in ("complete", "partial", "failed")
        or type(batch.records) is not tuple
        or type(batch.diagnostics) is not tuple
        or len(batch.records) > min(limits.max_records, len(requests))
        or len(batch.diagnostics) > limits.max_diagnostics
    ):
        raise FoundationError("dependency_mismatch")
    try:
        _checked_fields(batch, CoverageBatchV1)
        sd = _checked_fields(batch.summary, CoverageSummary)
        if type(sd["exhausted"]) is not tuple or len(sd["exhausted"]) > 32:
            raise FoundationError("dependency_mismatch")
        summary = CoverageSummary(**sd)
        if any(
            type(value) is not int or value < 0
            for key, value in sd.items()
            if key != "exhausted"
        ):
            raise FoundationError("dependency_mismatch")
        if tuple(sorted(set(summary.exhausted))) != summary.exhausted:
            raise FoundationError("dependency_mismatch")
        caps = {
            "source_bytes": limits.max_total_source_bytes,
            "candidate_bytes": limits.max_candidate_bytes,
            "detector_invocations": limits.max_detector_invocations,
            "match_enumerations": limits.max_match_enumerations,
            "match_validations": limits.max_match_validations,
            "comparison_bytes": limits.max_comparison_bytes,
            "cache_entries": limits.max_cache_entries,
            "cache_bytes": limits.max_cache_bytes,
        }
        if any(getattr(summary, key) > cap for key, cap in caps.items()):
            raise FoundationError("dependency_mismatch")
        seen = set()
        counts = Counter()
        receipt_id = source.receipt.id
        for rec in batch.records:
            data = _checked_fields(rec, SourceCoverageV1)
            if rec.proof is not None:
                p = _checked_fields(rec.proof, CoverageProof)
                for key in ("name_checks", "value_checks"):
                    if type(p[key]) is not tuple or len(p[key]) > 128:
                        raise FoundationError("dependency_mismatch")
                data["proof"] = CoverageProof(**p)
            if rec.binding is not None:
                b = _checked_fields(rec.binding, SourceBinding)
                b["locator"] = SourceLocator(
                    **_checked_fields(rec.binding.locator, SourceLocator)
                )
                data["binding"] = SourceBinding(**b)
            validated = SourceCoverageV1(**data)
            slot = validated.request_slot
            if slot in seen or not 0 <= slot < len(requests):
                raise FoundationError("dependency_mismatch")
            seen.add(slot)
            req = requests[slot]
            if validated.usage != req.usage or (
                validated.binding is not None
                and (
                    validated.binding.receipt_id != receipt_id
                    or validated.binding.blob_id != source.receipt.blob_id
                    or validated.binding.locator != req.locator
                    or validated.binding.mapping_ref != req.mapping_ref
                )
            ):
                raise FoundationError("dependency_mismatch")
            counts[validated.decision] += 1
        for item in batch.diagnostics:
            diagnostic = CoverageDiagnostic(**_checked_fields(item, CoverageDiagnostic))
            if diagnostic.request_slot is not None and diagnostic.request_slot >= len(
                requests
            ):
                raise FoundationError("dependency_mismatch")
        if (
            summary.requested != len(requests)
            or not len(batch.records) <= summary.examined <= len(requests)
            or summary.completed != counts["allow"]
            or summary.allowed != counts["allow"]
            or summary.blocked != counts["block"]
            or summary.unserved != len(requests) - len(batch.records)
            or summary.unknown != counts["unknown"] + summary.unserved
            or summary.suppressed_records > summary.unserved
            or summary.cache_hits > summary.examined
            or (batch.status == "failed" and batch.records)
            or (
                batch.status == "complete"
                and (
                    summary.unknown
                    or summary.suppressed_diagnostics
                    or summary.exhausted
                )
            )
        ):
            raise FoundationError("dependency_mismatch")
    except (ValueError, TypeError, AttributeError, KeyError):
        raise FoundationError("dependency_mismatch") from None


def _check_native(source, config, business, sensitive, workflow):
    if (
        type(business) is not BusinessLogicAnalysis
        or type(sensitive) is not SensitiveDataAnalysis
        or type(workflow) is not WorkflowAnalysis
    ):
        raise FoundationError("dependency_mismatch")
    receipt = source.receipt
    profile = config.profile
    life = profile.lifecycle_profile
    lid = identity("lifecycle-profile", life.profile_id, life.version)
    if (
        business.ruleset != "business-logic-14.1-v1"
        or business.profile_id != lid
        or business.profile_version != life.version
        or sensitive.analyzer != "sensitive-data-analysis"
        or sensitive.analyzer_version != "1"
        or sensitive.ruleset_version != "1"
        or workflow.analyzer != "workflow-correlation"
        or workflow.analyzer_version != "1"
        or workflow.ruleset != "workflow-correlation-14.2-v1"
        or workflow.profile_id != _profile_fingerprint(profile)
        or workflow.profile_version != profile.version
        or workflow.lifecycle_profile_id != lid
        or workflow.lifecycle_profile_version != life.version
        or workflow.tenant_policy != profile.tenant_policy
        or workflow.stateful_analysis_status != business.status
        or workflow.sensitive_analysis_status != sensitive.status
    ):
        raise FoundationError("dependency_mismatch")
    for item in (sensitive, workflow):
        if (
            item.case != source.case.case
            or item.source_blob_id != receipt.blob_id
            or item.source_receipt_id != receipt.id
            or item.import_status != source.status
        ):
            raise FoundationError("dependency_mismatch")
    for item in (business, sensitive, workflow):
        if item.status not in ("complete", "partial"):
            raise FoundationError("dependency_mismatch")


def _check_events(source, config, business, workflow, resolver):
    """Check all event/field references used by this foundation stage."""
    b, w = config.business, config.options.workflow
    life = config.profile.lifecycle_profile
    if (
        type(business.events) is not tuple
        or type(workflow.events) is not tuple
        or len(business.events) > b.max_exchanges
        or len(workflow.events) > w.max_exchanges
        or len(business.events) != business.summary.emitted_events
        or len(workflow.events) != workflow.summary.emitted_events
        or business.summary.input_exchanges != len(source.exchanges)
        or workflow.summary.input_exchanges != len(source.exchanges)
    ):
        raise FoundationError("dependency_mismatch")
    state_by_id = {}
    seen_occurrences = set()
    for event in business.events:
        row = resolver.rows.get(event.occurrence_id)
        if (
            row is None
            or event.id in state_by_id
            or event.occurrence_id in seen_occurrences
            or event.id
            != identity(
                "business-logic-14.1-v1",
                life.profile_id,
                life.version,
                "event",
                row.occurrence_id,
            )
            or event.receipt_id != source.receipt.id
            or event.blob_id != source.receipt.blob_id
            or event.position != row.position
            or event.selector != f"/log/entries/{row.position}"
            or event.message_ids != tuple(m.core.id for m in row.messages)
        ):
            raise FoundationError("dependency_mismatch")
        seen_occurrences.add(event.occurrence_id)
        state_by_id[event.id] = event
    events = {}
    event_ids = set()
    fingerprint = _profile_fingerprint(config.profile)
    for index, event in enumerate(workflow.events):
        state = state_by_id.get(event.stateful_event_id)
        row = resolver.rows.get(event.occurrence_id)
        if (
            state is None
            or row is None
            or event.occurrence_id in events
            or event.id in event_ids
            or event.id
            != identity(
                "workflow-correlation-14.2-v1", fingerprint, "workflow-event", state.id
            )
            or event.occurrence_id != state.occurrence_id
            or event.receipt_id != state.receipt_id
            or event.blob_id != state.blob_id
            or event.position != state.position
            or event.selector != state.selector
            or event.message_ids != state.message_ids
        ):
            raise FoundationError("dependency_mismatch")
        slots = {m.core.position: m.core.id for m in row.messages}
        if event.request_message_id != slots.get(
            0
        ) or event.response_message_id != slots.get(1):
            raise FoundationError("dependency_mismatch")
        event_ids.add(event.id)
        events[event.occurrence_id] = (index, event)
    if (
        type(business.requested) is not tuple
        or type(business.observed) is not tuple
        or len(business.requested) + len(business.observed) > b.max_fields
    ):
        raise FoundationError("dependency_mismatch")
    observations = {}
    for direction, fields in (
        ("request", business.requested),
        ("response", business.observed),
    ):
        for index, field in enumerate(fields):
            row = resolver.rows.get(field.occurrence_id)
            slot = int(direction == "response")
            message = (
                None
                if row is None
                else next((m for m in row.messages if m.core.position == slot), None)
            )
            suffix = "/content/text" if slot else "/postData/text"
            if (
                field.id in observations
                or message is None
                or field.occurrence_id not in seen_occurrences
                or field.message_id != message.core.id
                or field.selector != message.selector + suffix
                or type(field.member_ordinal) is not int
                or field.member_ordinal < 0
            ):
                raise FoundationError("dependency_mismatch")
            observations[field.id] = (index, field)
    tenant_refs = _check_scope_refs(config, workflow, events, resolver)
    return events, observations, tenant_refs


def _check_scope_refs(config, workflow, events, resolver):
    """Validate memberships of used upstream scope relations, never raw values."""
    fingerprint = _profile_fingerprint(config.profile)

    def sid(kind, *parts):
        return identity("workflow-correlation-14.2-v1", fingerprint, kind, *parts)

    by_event = {event.id: event for _, event in events.values()}
    mapping_by_id = {m.mapping_id: m for m in config.profile.tenant_mappings}
    if (
        type(workflow.tenant_observations) is not tuple
        or len(workflow.tenant_observations) > config.options.workflow.max_observations
    ):
        raise FoundationError("dependency_mismatch")
    observations = {}
    tenant_refs = {}
    seen = set()
    for index, obs in enumerate(workflow.tenant_observations):
        event = by_event.get(obs.event_id)
        mapping = mapping_by_id.get(obs.mapping_id)
        if (
            event is None
            or mapping is None
            or obs.id in seen
            or obs.occurrence_id != event.occurrence_id
            or obs.source != mapping.source
            or obs.direction != mapping.direction
            or obs.value_type not in ("string", "integer")
            or type(obs.ordinal) is not int
            or not 0 <= obs.ordinal <= 2**31 - 1
        ):
            raise FoundationError("dependency_mismatch")
        row = resolver.rows[event.occurrence_id]
        message = next(
            (
                m
                for m in row.messages
                if (m.core.id == obs.message_id and m.core.direction == obs.direction)
            ),
            None,
        )
        if message is None or obs.selector != _selector(
            message, mapping.source, obs.ordinal, mapping.name
        ):
            raise FoundationError("dependency_mismatch")
        if obs.id != sid(
            "tenant-observation",
            event.id,
            mapping.mapping_id,
            obs.message_id,
            obs.selector,
            obs.ordinal,
            obs.value_type,
        ):
            raise FoundationError("dependency_mismatch")
        seen.add(obs.id)
        observations.setdefault(event.id, []).append(obs.id)
        tenant_refs.setdefault(event.occurrence_id, []).append((index, obs, mapping))

    origin_groups = {}
    tenant_groups = {}
    for event in by_event.values():
        if event.origin_scope_id is not None:
            origin_groups.setdefault(event.origin_scope_id, []).append(event.id)
        if event.tenant_scope_id is None:
            if event.tenant_scope_basis is not None:
                raise FoundationError("dependency_mismatch")
            continue
        if event.origin_scope_id is None:
            raise FoundationError("dependency_mismatch")
        basis = event.tenant_scope_basis
        if basis == "observed" and event.tenant_scope_status == "known":
            ids = observations.get(event.id)
            if not ids:
                raise FoundationError("dependency_mismatch")
            kind = "known"
        elif (
            basis == "profile_assumption"
            and event.tenant_scope_status == "unknown"
            and config.profile.tenant_policy == "single_tenant_capture"
        ):
            ids = [event.id]
            kind = "assumed"
        elif (
            basis == "not_applicable"
            and event.tenant_scope_status == "not_applicable"
            and config.profile.tenant_policy == "tenant_not_applicable"
        ):
            ids = [event.id]
            kind = "not_applicable"
        else:
            raise FoundationError("dependency_mismatch")
        group = tenant_groups.setdefault(
            event.tenant_scope_id, (kind, event.origin_scope_id, [])
        )
        if group[:2] != (kind, event.origin_scope_id):
            raise FoundationError("dependency_mismatch")
        group[2].extend(ids)
    for key, members in origin_groups.items():
        if key != sid("origin-scope", *sorted(members)):
            raise FoundationError("dependency_mismatch")
    for key, (kind, _, members) in tenant_groups.items():
        if key != sid("tenant-scope", kind, *sorted(members)):
            raise FoundationError("dependency_mismatch")
    return tenant_refs


def _check_resources(config, business, resolver):
    """Validate native source-linked resource relations; no raw URL lookup."""
    life = config.profile.lifecycle_profile
    resources = {}
    groups = {}
    if (
        type(business.resources) is not tuple
        or len(business.resources) > config.business.max_exchanges
    ):
        raise FoundationError("dependency_mismatch")

    def sid(kind, *parts):
        return identity(
            "business-logic-14.1-v1", life.profile_id, life.version, kind, *parts
        )

    for index, resource in enumerate(business.resources):
        row = resolver.rows.get(resource.occurrence_id)
        if (
            row is None
            or resource.occurrence_id in resources
            or type(resource.inputs) is not tuple
            or not resource.inputs
            or len(resource.inputs)
            > 1 + len(life.resource_fields) + len(life.tenant_fields)
        ):
            raise FoundationError("dependency_mismatch")
        messages = {m.core.id: m for m in row.messages}
        input_ids = set()
        for input_index, ref in enumerate(resource.inputs):
            message = messages.get(ref.message_id)
            if (
                message is None
                or ref.occurrence_id != row.occurrence_id
                or type(ref.selector) is not str
                or len(ref.selector) > 256
                or ref.id in input_ids
                or ref.id
                != sid(
                    "identity-input", row.occurrence_id, ref.message_id, ref.selector
                )
            ):
                raise FoundationError("dependency_mismatch")
            if input_index:
                base = message.selector + "/content/text"
                if message.core.direction != "response" or not ref.selector.startswith(
                    base
                ):
                    raise FoundationError("dependency_mismatch")
                tail = ref.selector[len(base) :]
                public_fields = life.resource_fields + life.tenant_fields
                if tail.startswith("#/"):
                    if tail[2:] not in PUBLIC_WORDS or tail[2:] not in public_fields:
                        raise FoundationError("dependency_mismatch")
                elif tail.startswith("@member/"):
                    ordinal = tail[len("@member/") :]
                    if (
                        not ordinal
                        or not ordinal.isascii()
                        or not ordinal.isdecimal()
                        or len(ordinal) > 6
                        or int(ordinal) >= config.business.max_json_nodes
                        or str(int(ordinal)) != ordinal
                    ):
                        raise FoundationError("dependency_mismatch")
                else:
                    raise FoundationError("dependency_mismatch")
            input_ids.add(ref.id)
        route = resource.inputs[0]
        if (
            messages[route.message_id].core.direction != "request"
            or route.selector != messages[route.message_id].selector + "/url"
        ):
            raise FoundationError("dependency_mismatch")
        # The legacy primary is the route when no body resource ID is
        # present, even if a tenant-only body reference follows the route.
        primary_refs = resource.inputs[:2]
        collections = {
            name if name in PUBLIC_WORDS else f"collection@{i}"
            for i, name in enumerate(life.collections)
        }
        if (
            resource.id
            != sid("resource", row.occurrence_id, *(ref.id for ref in resource.inputs))
            or not any(
                ref.message_id == resource.message_id
                and ref.selector == resource.selector
                for ref in primary_refs
            )
            or resource.collection not in collections
            or type(resource.tenant_known) is not bool
            or (resource.group_id is not None) != resource.tenant_known
        ):
            raise FoundationError("dependency_mismatch")
        resources[row.occurrence_id] = (index, resource)
        if resource.group_id is not None:
            groups.setdefault(resource.group_id, []).append(resource.id)
    for key, members in groups.items():
        if key != sid("group", *sorted(members)):
            raise FoundationError("dependency_mismatch")
    return resources


class _Run:
    """Private lifecycle of the bundle, resolver, and transient comparison cache."""

    def __init__(self, source, requests, options, profile, policy):
        self.source = source
        self.requests = requests
        self.options = options
        self.profile = profile
        self.policy = policy
        self.requested = len(requests) if type(requests) in (tuple, list) else 0
        self.diag_limit = 64
        self.diagnostics = []
        self.suppressed_diagnostics = 0
        self.suppressed_evidence = 0
        self.exhausted = set()
        self.status = "complete"
        self.nodes = self.input_bytes = self.calls = self.coverage_calls = 0
        self.attempts = self.cache_hits = self.comparisons = self.transient_bytes = 0
        self.bundle = self.resolver = self.meter = self.context = None
        self.manifest = self.coverage = None
        self.outcomes = []
        self.values = {}
        self.slot_keys = {}
        self.events = {}
        self.observations = {}
        self.resources = {}
        self.resource_keys = {}
        self.tenant_refs = {}
        self.tenant_keys = {}
        self.closed = False

    def __repr__(self):
        return "<AnalysisFoundationRun>"

    def issue(self, code, slot=None):
        if code not in _CODES:
            code = "inspection_incomplete"
        if len(self.diagnostics) < self.diag_limit:
            self.diagnostics.append(FoundationDiagnostic(code=code, request_slot=slot))
        else:
            self.suppressed_diagnostics += 1
            self.exhausted.add("diagnostics")
            if self.status != "failed":
                self.status = "partial"

    def _stop(self, code, *, failed=False):
        self.status = "failed" if failed else "partial"
        self.issue(code)
        self.manifest = None
        if code != "coverage_failed":
            self.coverage = None
        self.outcomes.clear()
        self.values.clear()
        self.slot_keys.clear()
        self.transient_bytes = 0

    def _prepare(self):
        self.options = validated_options(self.options)
        self.diag_limit = self.options.max_diagnostics
        opts, profile, policy, requests = validate_configuration(
            self.options, self.profile, self.policy, self.requests
        )
        self.options, self.profile, self.policy, self.requests = (
            opts,
            profile,
            policy,
            requests,
        )
        self.diag_limit = opts.max_diagnostics
        self.nodes, self.input_bytes = preflight_input(self.source, opts)
        cfg = snapshot(opts, profile, policy, self.source.run.options)
        reservation = reserve_work(self.source, cfg, len(requests))
        self.meter = _ResolverMeter(opts)
        # Separate, explicitly reserved resolver passes reuse the PHASE 13.1
        # source parser and provenance logic. Never copy detector rules here.
        caps = CoverageLimits(
            **{
                **opts.coverage.model_dump(),
                "max_core_refs": min(opts.max_core_refs, opts.coverage.max_core_refs),
                "max_exchanges": min(
                    opts.max_input_exchanges, opts.coverage.max_exchanges
                ),
                "max_total_source_bytes": opts.max_resolver_source_bytes,
                "max_comparison_bytes": opts.max_resolver_comparison_bytes,
            }
        )
        try:
            self.resolver = SourceResolver(self.source, caps, self.meter.charge)
        except SourceError as exc:
            if exc.args[0] == "diagnostic_loss_unknown" or (
                self.source.status == "partial" and self.source.summary.skipped_records
            ):
                raise FoundationError("partial_input") from None
            if exc.args[0].endswith("_limit"):
                raise FoundationError("input_limit") from None
            raise FoundationError("dependency_mismatch") from None
        # Canonical payload consistency must be established over the entire
        # import, even when only one occurrence is requested.
        last = -1
        for row in self.source.exchanges:
            if row.position <= last:
                raise FoundationError("dependency_mismatch")
            last = row.position
        for key in self.resolver.by_id:
            try:
                self.resolver._check_shared(key)
            except SourceError as exc:
                if self.meter.exhausted:
                    raise FoundationError("operand_limit") from None
                if exc.args[0] in ("collection_incomplete", "source_truncated"):
                    self.status = "partial"
                    continue
                raise FoundationError("dependency_mismatch") from None
        # Each standalone dependency is invoked exactly once. The existing
        # workflow runner invokes the same pair internally with matching opts.
        self.calls += 1
        business = analyze_business_logic(
            self.source, options=cfg.business, profile=profile.lifecycle_profile
        )
        self.calls += 1
        sensitive = analyze_sensitive_data(self.source, options=cfg.sensitive)
        self.calls += 1
        workflow = analyze_workflows(
            self.source, options=opts.workflow, profile=profile
        )
        expected_b, expected_s = effective_options(opts.workflow)
        if (
            opts != cfg.options
            or profile != cfg.profile
            or policy != cfg.policy
            or self.source.run.options != cfg.import_limits
            or expected_b != cfg.business
            or expected_s != cfg.sensitive
            or cfg.numeric_id
            != configuration_id(cfg.import_limits, opts, expected_b, expected_s)
        ):
            raise FoundationError("dependency_mismatch")
        _check_native(self.source, cfg, business, sensitive, workflow)
        self.events, self.observations, self.tenant_refs = _check_events(
            self.source, cfg, business, workflow, self.resolver
        )
        self.resources = _check_resources(cfg, business, self.resolver)
        self.context = CoverageContext(
            self.source, requests, policy=policy, limits=opts.coverage
        )
        self.coverage_calls += 1
        batch = self.context.batch
        _validate_coverage_batch(batch, requests, self.source, opts.coverage)
        self.coverage = batch
        if batch.status == "failed":
            # Preserve validated failure counters, never construct a bundle.
            raise FoundationError("coverage_failed")
        self.bundle = _Bundle(
            self.source, cfg, business, sensitive, workflow, self.context
        )
        self.manifest = FoundationManifest(
            source_blob_id=self.source.receipt.blob_id,
            source_receipt_id=self.source.receipt.id,
            import_status=self.source.status,
            numeric_config_id=cfg.numeric_id,
            import_limits=cfg.import_limits,
            foundation_options=opts,
            workflow_options=opts.workflow,
            business_options=cfg.business,
            sensitive_options=cfg.sensitive,
            coverage_limits=opts.coverage,
            tenant_policy=profile.tenant_policy,
            business_status=business.status,
            sensitive_status=sensitive.status,
            workflow_status=workflow.status,
            coverage_status=batch.status,
            reservation=reservation,
        )
        if self.source.status == "partial":
            self.status = "partial"
            self.issue("partial_input")
        if any(x.status == "partial" for x in (business, sensitive, workflow)):
            self.status = "partial"
            self.issue("upstream_partial")
        if batch.status != "complete":
            self.status = "partial"
            self.issue("coverage_unknown")

    def _unresolved(self, slot, code, decision="unknown"):
        if decision == "unknown":
            self.status = "partial"
        self.issue(code, slot)
        return OperandOutcome(request_slot=slot, decision=decision, reason=code)

    def _observation(self, req, mapping):
        if mapping.usage != "state_comparison":
            return None, None
        life = self.bundle.config.profile.lifecycle_profile
        if mapping.name not in life.state_fields:
            raise FoundationError("missing_observation")
        loc = req.locator
        field_id = identity(
            "business-logic-14.1-v1",
            life.profile_id,
            life.version,
            loc.direction,
            loc.occurrence_id,
            loc.message_id,
            mapping.name,
        )
        item = self.observations.get(field_id)
        if item is None:
            raise FoundationError("missing_observation")
        index, field = item
        expected_pointer = "/" + mapping.name if mapping.name in PUBLIC_WORDS else None
        if field.member_ordinal != loc.ordinal or field.pointer != expected_pointer:
            raise FoundationError("dependency_mismatch")
        return index, field

    def _resource_reference(self, req, mapping):
        # Only an explicitly covered response member from the lifecycle
        # resource mapping can corroborate an upstream resource candidate.
        life = self.bundle.config.profile.lifecycle_profile
        loc = req.locator
        if (
            mapping.usage != "resource_identity_comparison"
            or loc.kind != "response_json_member"
            or mapping.name not in life.resource_fields
        ):
            return None
        item = self.resources.get(loc.occurrence_id)
        if item is None:
            return None
        index, resource = item
        base = f"/log/entries/{self.resolver.position(loc)}/response/content/text"
        suffix = (
            "#/" + mapping.name
            if mapping.name in PUBLIC_WORDS
            else f"@member/{loc.ordinal}"
        )
        matching = [
            ref
            for ref in resource.inputs
            if (
                ref.message_id == loc.message_id
                and ref.occurrence_id == loc.occurrence_id
                and ref.selector == base + suffix
            )
        ]
        return index if len(matching) == 1 else None

    def _tenant_reference(self, req, mapping):
        # No new tenant/workflow usage is granted here. Accept a tenant
        # resource identifier only when the policy explicitly registers
        # resource_identity_comparison and it matches the native tenant mapping.
        # The initial supported scope is exactly one observed tenant binding;
        # query/path, response headers, multiple mappings remain indeterminate.
        loc = req.locator
        if mapping.usage != "resource_identity_comparison":
            return None
        refs = self.tenant_refs.get(loc.occurrence_id, ())
        if len(refs) != 1:
            return None
        index, obs, native = refs[0]
        kinds = {
            ("header", "request"): "request_header",
            ("form", "request"): "request_form_param",
            ("json", "request"): "request_json_member",
            ("json", "response"): "response_json_member",
        }
        name_match = native.name is not None and (
            native.name.lower() == mapping.name.lower()
            if native.source == "header"
            else native.name == mapping.name
        )
        if (
            kinds.get((native.source, native.direction)) == loc.kind
            and name_match
            and native.direction == loc.direction
            and obs.occurrence_id == loc.occurrence_id
            and obs.message_id == loc.message_id
            and obs.ordinal == loc.ordinal
            and obs.value_type == mapping.operand
        ):
            return index
        return None

    def _typed_operand(self, mapping, field, value):
        if field is not None:
            if field.value_type != type(value).__name__:
                raise FoundationError("type_mismatch")
            labels = self.bundle.config.profile.lifecycle_profile.safe_labels
            expected = None
            if type(value) is str and value in labels:
                expected = (
                    value if value in PUBLIC_WORDS else f"label@{labels.index(value)}"
                )
            if field.label != expected:
                raise FoundationError("dependency_mismatch")
        if type(value) is int:
            semantic_type = "integer"
        elif type(value) is bool:
            semantic_type = "boolean"
        elif field is not None:
            semantic_type = "enum" if field.label is not None else "opaque_string"
        else:
            semantic_type = "opaque_ref"
        return _TypedOperand(value, semantic_type)

    def _resolve(self, slot, req, rec):
        if rec is None:
            return self._unresolved(slot, "locator_uncovered")
        if rec.decision == "block":
            return self._unresolved(slot, "privacy_blocked", "block")
        if (
            rec.decision != "allow"
            or not rec.complete
            or rec.proof is None
            or rec.binding is None
            or not self.context.permits(
                self.source, req, policy=self.policy, limits=self.options.coverage
            )
        ):
            return self._unresolved(slot, "coverage_unknown")
        if req.mapping_ref >= len(self.policy.mappings):
            raise FoundationError("dependency_mismatch")
        mapping = self.policy.mappings[req.mapping_ref]
        loc = req.locator
        event_item = self.events.get(loc.occurrence_id)
        if event_item is None or loc.message_id not in event_item[1].message_ids:
            return self._unresolved(slot, "missing_observation")
        if len(self.slot_keys) >= self.options.max_evidence:
            self.suppressed_evidence += 1
            self.exhausted.add("evidence")
            return self._unresolved(slot, "evidence_limit")
        try:
            observation_ref, field = self._observation(req, mapping)
            resource_ref = self._resource_reference(req, mapping)
            tenant_ref = self._tenant_reference(req, mapping)
            if req in self.values:
                typed = self.values[req]
                self.cache_hits += 1
            else:
                if self.attempts >= self.options.max_operand_attempts:
                    self.exhausted.add("operands")
                    raise FoundationError("operand_limit")
                if len(self.values) >= self.options.max_transient_entries:
                    self.exhausted.add("transient_entries")
                    raise FoundationError("operand_limit")
                self.attempts += 1
                _, value = self.resolver.resolve(loc, mapping.name)
                expected = {"string": str, "integer": int, "boolean": bool}[
                    mapping.operand
                ]
                if type(value) is not expected or rec.plan != mapping.operand:
                    raise FoundationError("type_mismatch")
                if type(value) is str:
                    if len(value) > self.options.max_operand_bytes:
                        self.exhausted.add("operand_bytes")
                        raise FoundationError("operand_limit")
                    size = sum(
                        1
                        if ord(ch) < 128
                        else 2
                        if ord(ch) < 2048
                        else 3
                        if ord(ch) < 65536
                        else 4
                        for ch in value
                    )
                else:
                    size = 8 if type(value) is int else 1
                if size > self.options.max_operand_bytes:
                    self.exhausted.add("operand_bytes")
                    raise FoundationError("operand_limit")
                if size > self.options.max_transient_bytes - self.transient_bytes:
                    self.exhausted.add("transient_bytes")
                    raise FoundationError("operand_limit")
                typed = self._typed_operand(mapping, field, value)
                self.transient_bytes += size
                self.values[req] = typed
        except FoundationError as exc:
            if exc.args[0] == "dependency_mismatch":
                raise
            return self._unresolved(slot, exc.args[0])
        except SourceError:
            return self._unresolved(
                slot, "operand_limit" if self.meter.exhausted else "locator_uncovered"
            )
        self.slot_keys[slot] = req
        if resource_ref is not None:
            self.resource_keys.setdefault(loc.occurrence_id, {})[req.mapping_ref] = req
        if tenant_ref is not None:
            self.tenant_keys.setdefault(loc.occurrence_id, {})[req.mapping_ref] = req
        return OperandOutcome(
            request_slot=slot,
            decision="resolved",
            reason="resolved",
            evidence=OperandEvidence(
                request_slot=slot,
                binding=rec.binding,
                event_ref=event_item[0],
                observation_ref=observation_ref,
                observation_kind=(
                    None
                    if observation_ref is None
                    else "observed_state"
                    if loc.direction == "response"
                    else "requested_state"
                ),
                resource_ref=resource_ref,
                tenant_observation_ref=tenant_ref,
                operand_type=mapping.operand,
                semantic_type=typed.semantic_type,
                namespace_ref=mapping.namespace_ref,
                coverage_request_slot=slot,
            ),
        )

    def execute(self):
        try:
            self._prepare()
            records = {r.request_slot: r for r in self.coverage.records}
            order = sorted(
                range(len(self.requests)),
                key=lambda slot: (
                    self.resolver.position(self.requests[slot].locator),
                    self.requests[slot].locator.slot,
                    self.requests[slot].locator.kind,
                    self.requests[slot].locator.ordinal,
                    self.requests[slot].mapping_ref,
                    slot,
                ),
            )
            for slot in order:
                self.outcomes.append(
                    self._resolve(slot, self.requests[slot], records.get(slot))
                )
        except FoundationError as exc:
            code = exc.args[0]
            limits = {
                "input_limit": "input",
                "config_limit": "config",
                "request_limit": "requests",
                "aggregate_limit": "aggregate",
            }
            if code in limits:
                self.exhausted.add(limits[code])
            self._stop(
                code,
                failed=code
                not in (
                    "input_limit",
                    "request_limit",
                    "aggregate_limit",
                    "operand_limit",
                    "partial_input",
                ),
            )
        except (
            ValueError,
            TypeError,
            AttributeError,
            OverflowError,
            RecursionError,
            KeyError,
            IndexError,
        ):
            self._stop("inspection_incomplete", failed=True)

    def _charge_comparison(self):
        if self.comparisons >= self.options.max_comparisons:
            self.exhausted.add("comparisons")
            self.status = "partial"
            self.issue("comparison_limit")
            return False
        self.comparisons += 1
        return True

    def _scope(self, left, right):
        # Cross-event comparison is not based on workflow membership or
        # a capture-wide assumption. Require observed tenant/origin,
        # upstream resource relation, and one matching covered resource
        # operand on each side. Other operation/effect scopes belong to B-D.
        a, b = (self.events[r.locator.occurrence_id][1] for r in (left, right))
        if (
            a.tenant_scope_status != "known"
            or b.tenant_scope_status != "known"
            or a.tenant_scope_basis != "observed"
            or b.tenant_scope_basis != "observed"
            or a.tenant_scope_id is None
            or a.tenant_scope_id != b.tenant_scope_id
            or a.origin_scope_id is None
            or a.origin_scope_id != b.origin_scope_id
        ):
            return "unknown_scope"
        x = self.resources.get(left.locator.occurrence_id)
        y = self.resources.get(right.locator.occurrence_id)
        if (
            x is None
            or y is None
            or x[1].group_id is None
            or x[1].group_id != y[1].group_id
            or x[1].collection != y[1].collection
        ):
            return "unknown_scope"
        keys_a = self.resource_keys.get(left.locator.occurrence_id, {})
        keys_b = self.resource_keys.get(right.locator.occurrence_id, {})
        if len(keys_a) != 1 or len(keys_b) != 1 or keys_a.keys() != keys_b.keys():
            return "unknown_scope"
        # Require a usable request message on both sides for the existing
        # origin relation. A locally incomplete request cannot justify it.
        if any(
            event.request_message_id not in self.resolver.checked for event in (a, b)
        ):
            return "unknown_scope"
        tenant_a = self.tenant_keys.get(left.locator.occurrence_id, {})
        tenant_b = self.tenant_keys.get(right.locator.occurrence_id, {})
        if (
            len(tenant_a) != 1
            or len(tenant_b) != 1
            or tenant_a.keys() != tenant_b.keys()
        ):
            return "unknown_scope"
        key = next(iter(keys_a))
        tenant_key = next(iter(tenant_a))
        if (
            self.policy.mappings[key].namespace_ref
            == self.policy.mappings[tenant_key].namespace_ref
        ):
            return "unknown_scope"
        # Verify the exact cleared tenant identity before the resource and
        # state comparison. Each equality consumes one comparison unit.
        for first, second, ref in (
            (tenant_a, tenant_b, tenant_key),
            (keys_a, keys_b, key),
        ):
            v1, v2 = self.values[first[ref]], self.values[second[ref]]
            if v1.semantic_type != v2.semantic_type or type(v1.value) is not type(
                v2.value
            ):
                return "unknown_scope"
            if not self._charge_comparison():
                return "comparison_limit"
            if v1.value != v2.value:
                return "unknown_scope"
        return None

    def compare(self, left_slot, right_slot, operator):
        """Internal typed relation only; not a rule result or candidate.

        Same-event comparisons prove only a relation between captured values.
        Cross-event use requires observed tenant/origin and resource grouping.
        """
        if self.closed or self.bundle is None or self.status == "failed":
            return "indeterminate", "closed_context"
        left = self.slot_keys.get(left_slot)
        right = self.slot_keys.get(right_slot)
        if left is None or right is None:
            return "indeterminate", "missing_observation"
        lm, rm = (self.policy.mappings[r.mapping_ref] for r in (left, right))
        if (
            lm.usage != rm.usage
            or lm.namespace_ref != rm.namespace_ref
            or lm.operand != rm.operand
            or lm.numeric_domain != rm.numeric_domain
        ):
            return "indeterminate", "type_mismatch"
        a, b = self.values[left], self.values[right]
        if (
            a.semantic_type != b.semantic_type
            or type(a.value) is not type(b.value)
            or operator not in ("eq", "lt")
            or (operator == "lt" and lm.operand != "integer")
        ):
            return "indeterminate", "type_mismatch"
        if left.locator.occurrence_id != right.locator.occurrence_id:
            if lm.usage != "state_comparison":
                return "indeterminate", "unknown_scope"
            reason = self._scope(left, right)
            if reason is not None:
                return "indeterminate", reason
        if not self._charge_comparison():
            return "indeterminate", "comparison_limit"
        return (
            "true"
            if (a.value == b.value if operator == "eq" else a.value < b.value)
            else "false"
        ), None

    def analysis(self):
        outcomes = Counter(r.decision for r in self.outcomes)
        unserved = self.requested - len(self.outcomes)
        used = self.meter.used if self.meter else Counter()
        exhausted = self.exhausted | (self.meter.exhausted if self.meter else set())
        return FoundationAnalysis(
            status=self.status,
            manifest=self.manifest,
            coverage=self.coverage,
            operands=tuple(self.outcomes),
            diagnostics=tuple(self.diagnostics),
            summary=FoundationSummary(
                requested=self.requested,
                resolved=outcomes["resolved"],
                blocked=outcomes["block"],
                unknown=outcomes["unknown"] + unserved,
                unserved=unserved,
                preflight_nodes=self.nodes,
                preflight_bytes=self.input_bytes,
                upstream_calls=self.calls,
                coverage_calls=self.coverage_calls,
                resolver_source_bytes=used["source_bytes"],
                resolver_comparison_bytes=used["comparison_bytes"],
                extraction_attempts=self.attempts,
                transient_entries=len(self.values),
                transient_bytes=self.transient_bytes,
                cache_hits=self.cache_hits,
                comparisons=self.comparisons,
                suppressed_diagnostics=self.suppressed_diagnostics,
                suppressed_evidence=self.suppressed_evidence,
                exhausted=tuple(sorted(exhausted)),
            ),
        )

    def close(self):
        if self.context is not None:
            self.context.close()
        self.values.clear()
        self.slot_keys.clear()
        self.events.clear()
        self.observations.clear()
        self.resources.clear()
        self.resource_keys.clear()
        self.tenant_refs.clear()
        self.tenant_keys.clear()
        self.source = self.bundle = self.context = self.resolver = None
        self.options = self.profile = self.policy = None
        self.requests = ()
        self.transient_bytes = 0
        self.closed = True


@contextmanager
def _own_run(source, requests, *, options, profile, policy):
    run = _Run(source, requests, options, profile, policy)
    try:
        run.execute()
        yield run
    finally:
        run.close()


def analyze_foundation(
    import_result: ImportResult,
    requests: tuple[CoverageRequest, ...] = (),
    *,
    options: FoundationOptions | None = None,
    profile: WorkflowCorrelationProfile | None = None,
    policy: PrivacyPolicyV1 | None = None,
) -> FoundationAnalysis:
    """Build and consume one trusted bundle; never accept caller-made results."""
    with _own_run(
        import_result,
        requests,
        options=FoundationOptions() if options is None else options,
        profile=WorkflowCorrelationProfile() if profile is None else profile,
        policy=PrivacyPolicyV1() if policy is None else policy,
    ) as run:
        return run.analysis()
