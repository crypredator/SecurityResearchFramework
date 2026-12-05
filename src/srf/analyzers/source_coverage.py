"""Receipt-scoped offline privacy inspection. Public references are batch-local."""

from collections import Counter
from collections.abc import Sequence
from typing import Annotated, Literal

from pydantic import Field, ValidationError, model_validator

from srf.core.models import Digest, DomainModel
from srf.integrations.http.models import ImportResult

from ._coverage_sources import MISSING, SourceError, SourceResolver
from .sensitive_data import (
    _ANALYZER_VERSION,
    _COVERAGE_BOOLEAN_CHECKS,
    _COVERAGE_INTEGER_CHECKS,
    _COVERAGE_NAME_CHECKS,
    _COVERAGE_STRING_CHECKS,
    _RULESET_VERSION,
    inspect_integer,
    inspect_name,
    inspect_text,
)

Kind = Literal[
    "request_header",
    "request_form_param",
    "request_json_member",
    "response_json_member",
]
Usage = Literal[
    "state_comparison",
    "resource_identity_comparison",
    "idempotency_comparison",
    "effect_identity_comparison",
]
Operand = Literal["string", "integer", "boolean"]
Decision = Literal["allow", "block", "unknown"]
Outcome = Literal["checked_clear", "matched", "not_run", "incomplete"]
Reason = Literal[
    "checked_for_usage",
    "sensitive_name",
    "sensitive_value",
    "prohibited_usage",
    "prohibited_source",
    "invalid_mapping",
    "selector_mismatch",
    "invalid_requests",
    "invalid_config",
    "policy_mismatch",
    "ambiguous_mapping",
    "requests_limit",
    "record_limit",
    "locators_per_message_limit",
    "inspection_incomplete",
    "binding_invalid",
    "source_limit",
    "invalid_encoding",
    "invalid_json",
    "json_resource_limit",
    "json_depth_limit",
    "json_nodes_limit",
    "duplicate_key",
    "integer_range",
    "unsupported_representation",
    "core_refs_limit",
    "exchanges_limit",
    "messages_limit",
    "receipt_mismatch",
    "link_invalid",
    "diagnostic_loss_unknown",
    "collection_incomplete",
    "payload_comparison_limit",
    "payload_conflict",
    "collection_limit",
    "invalid_ordinals",
    "invalid_header",
    "duplicate_name",
    "source_missing",
    "ordinal_mismatch",
    "media_conflict",
    "charset_unsupported",
    "unsupported_media",
    "source_truncated",
    "representation_conflict",
    "occurrence_mismatch",
    "direction_mismatch",
    "value_missing",
    "unsupported_operand",
    "empty_value",
    "type_mismatch",
    "applicability_unknown",
    "numeric_domain",
    "value_limit",
    "candidate_limit",
    "detector_limit",
    "match_enumeration_limit",
    "match_validation_limit",
]
BudgetCode = Literal[
    "requests",
    "records",
    "locators_per_message",
    "diagnostics",
    "source_bytes",
    "candidate_bytes",
    "detector_invocations",
    "match_enumerations",
    "match_validations",
    "comparison_bytes",
    "core_refs",
    "exchanges",
    "messages",
    "collection",
    "value_bytes",
    "json_depth",
    "json_nodes",
]
CheckCode = Literal[
    *tuple(
        dict.fromkeys(
            _COVERAGE_NAME_CHECKS
            + _COVERAGE_STRING_CHECKS
            + _COVERAGE_INTEGER_CHECKS
            + _COVERAGE_BOOLEAN_CHECKS
        )
    )
]
_EXPECTED_VALUE_CHECKS = {
    "string": _COVERAGE_STRING_CHECKS,
    "integer": _COVERAGE_INTEGER_CHECKS,
    "boolean": _COVERAGE_BOOLEAN_CHECKS,
}
_BUDGET_REASONS = {
    "source_bytes": "source_limit",
    "candidate_bytes": "candidate_limit",
    "detector_invocations": "detector_limit",
    "match_enumerations": "match_enumeration_limit",
    "match_validations": "match_validation_limit",
    "comparison_bytes": "payload_comparison_limit",
}
Index = Annotated[int, Field(ge=0, le=2**31 - 1)]
Cap = Annotated[int, Field(ge=0, le=1 << 26)]
CountCap = Annotated[int, Field(ge=0, le=262144)]
Name = Annotated[str, Field(min_length=1, max_length=128)]


_LIMIT_REASON_COUNTER = {
    "source_limit": "source_bytes",
    "candidate_limit": "candidate_bytes",
    "detector_limit": "detector_invocations",
    "match_enumeration_limit": "match_enumerations",
    "match_validation_limit": "match_validations",
    "payload_comparison_limit": "comparison_bytes",
    "core_refs_limit": "core_refs",
    "exchanges_limit": "exchanges",
    "messages_limit": "messages",
    "collection_limit": "collection",
    "value_limit": "value_bytes",
    "json_depth_limit": "json_depth",
    "json_nodes_limit": "json_nodes",
}


class _Input(DomainModel):
    @classmethod
    def model_validate_json(cls, data, **kwargs):
        try:
            return super().model_validate_json(data, **kwargs)
        except ValueError:
            pass
        raise ValueError("invalid_coverage_input")

    @classmethod
    def model_validate(cls, obj, **kwargs):
        try:
            return super().model_validate(obj, **kwargs)
        except ValueError:
            pass
        raise ValueError("invalid_coverage_input")

    @classmethod
    def model_validate_strings(cls, obj, **kwargs):
        try:
            return super().model_validate_strings(obj, **kwargs)
        except ValueError:
            pass
        raise ValueError("invalid_coverage_input")

    def __init__(self, **data):
        # Pydantic error locations may contain caller-supplied extra field names.
        try:
            super().__init__(**data)
        except ValidationError:
            pass
        else:
            return
        raise ValueError("invalid_coverage_input")


class SourceLocator(_Input):
    occurrence_id: Digest
    message_id: Digest
    direction: Literal["request", "response"]
    slot: Literal[0, 1]
    kind: Kind
    ordinal: Index


class SourceMapping(_Input):
    name: Name = Field(exclude=True, repr=False)
    label: Name | None = Field(default=None, exclude=True, repr=False)
    kind: Kind
    operand: Operand
    usage: Usage
    numeric_domain: Literal[
        "unspecified", "quantity", "signed_delta", "sequence_number"
    ] = "unspecified"
    namespace_ref: Index = 0


class PrivacyPolicyV1(_Input):
    version: Literal["1"] = "1"
    profile_version: Index = 1
    mappings: Annotated[tuple[SourceMapping, ...], Field(max_length=128)] = Field(
        default=(), exclude=True, repr=False
    )


class CoverageRequest(_Input):
    locator: SourceLocator
    mapping_ref: Index
    # Reserved value provides an explicit denial during policy migration.
    usage: Usage | Literal["workflow_correlation"]


class CoverageLimits(_Input):
    max_requests: Annotated[int, Field(ge=0, le=16384)] = 1024
    max_locators_per_message: Annotated[int, Field(ge=0, le=16384)] = 16
    max_core_refs: CountCap = 100000
    max_exchanges: Annotated[int, Field(ge=0, le=20000)] = 10000
    max_messages: Annotated[int, Field(ge=0, le=40000)] = 20000
    max_collection: Annotated[int, Field(ge=0, le=4096)] = 512
    max_source_bytes: Annotated[int, Field(ge=0, le=1 << 20)] = 65536
    max_total_source_bytes: Cap = 4 << 20
    max_value_bytes: Annotated[int, Field(ge=0, le=65536)] = 4096
    max_candidate_bytes: Cap = 4 << 20
    max_detector_invocations: CountCap = 32768
    max_match_enumerations: CountCap = 65536
    max_match_validations: CountCap = 32768
    max_json_depth: Annotated[int, Field(ge=0, le=64)] = 16
    max_json_nodes: Annotated[int, Field(ge=0, le=65536)] = 2048
    max_comparison_bytes: Cap = 8 << 20
    max_records: Annotated[int, Field(ge=0, le=16384)] = 1024
    max_diagnostics: Annotated[int, Field(ge=0, le=4096)] = 100
    max_cache_entries: Annotated[int, Field(ge=0, le=4096)] = 128
    max_cache_bytes: Annotated[int, Field(ge=0, le=4 << 20)] = 256 << 10


class SourceBinding(_Input):
    case_ref: Literal[0] = 0
    receipt_id: Digest
    blob_id: Digest
    locator: SourceLocator
    mapping_ref: Index
    representation: Literal["har-normalized.v1"] = "har-normalized.v1"


class CoverageProof(_Input):
    """Completed checks for one allowed locator; not a transferable token."""

    binding_valid: Literal[True] = True
    representation_complete: Literal[True] = True
    locator_unique: Literal[True] = True
    name_done: Literal[True] = True
    value_plan_done: Literal[True] = True
    required_checks_done: Literal[True] = True
    local_interruptions_resolved: Literal[True] = True
    global_dependencies_resolved: Literal[True] = True
    name_checks: tuple[CheckCode, ...]
    value_checks: tuple[CheckCode, ...]


class SourceCoverageV1(_Input):
    request_slot: Index
    decision: Decision
    reason: Reason
    binding: SourceBinding | None = None
    usage: Usage | Literal["workflow_correlation"]
    name_outcome: Outcome = "not_run"
    value_outcome: Outcome = "not_run"
    complete: bool = False
    proof: CoverageProof | None = None
    plan: Literal["string", "integer", "boolean"] | None = None
    loss_scope: Literal["none", "isolated_elsewhere", "unknown_or_local"] = (
        "unknown_or_local"
    )

    @model_validator(mode="after")
    def check_proof(self):
        if self.decision == "allow":
            if (
                not self.complete
                or self.proof is None
                or self.binding is None
                or self.reason != "checked_for_usage"
                or self.name_outcome != "checked_clear"
                or self.value_outcome != "checked_clear"
                or self.loss_scope == "unknown_or_local"
                or self.plan is None
                or self.proof.name_checks != _COVERAGE_NAME_CHECKS
                or self.proof.value_checks != _EXPECTED_VALUE_CHECKS[self.plan]
            ):
                raise ValueError("invalid_coverage_proof")
        elif self.complete or self.proof is not None or self.plan is not None:
            raise ValueError("invalid_coverage_proof")
        return self


class CoverageDiagnostic(_Input):
    request_slot: Index | None = None
    code: Reason


class CoverageSummary(_Input):
    requested: int
    examined: int
    completed: int
    allowed: int
    blocked: int
    unknown: int
    unserved: int
    suppressed_records: int
    suppressed_diagnostics: int
    source_bytes: int
    candidate_bytes: int
    detector_invocations: int
    match_enumerations: int
    match_validations: int
    comparison_bytes: int
    cache_entries: int
    cache_bytes: int
    cache_hits: int
    exhausted: tuple[BudgetCode, ...]


class CoverageBatchV1(_Input):
    schema_version: Literal["SourceCoverage.v1"] = "SourceCoverage.v1"
    policy_version: Literal["1"] = "1"
    inspection_plan: Literal["1"] = "1"
    config_ref: Literal[0] = 0
    detector_version: str = _ANALYZER_VERSION
    ruleset_version: str = _RULESET_VERSION
    status: Literal["complete", "partial", "failed"]
    records: tuple[SourceCoverageV1, ...]
    diagnostics: tuple[CoverageDiagnostic, ...]
    summary: CoverageSummary


class _Interrupted(SourceError):
    """Only raised with internal, fixed budget codes."""


class _Budget:
    def __init__(self, limits):
        self.limits = limits
        self.used = Counter()
        self.exhausted = set()

    def charge(self, key, amount):
        limit = (
            self.limits.max_total_source_bytes
            if key == "source_bytes"
            else getattr(self.limits, "max_" + key)
        )
        if amount > limit - self.used[key]:
            self.exhausted.add(key)
            raise _Interrupted(_BUDGET_REASONS[key])
        self.used[key] += amount


def _permitted(mapping):
    json_source = mapping.kind.endswith("_json_member")
    if not json_source and mapping.operand != "string":
        return False
    if mapping.usage == "state_comparison":
        return json_source
    if mapping.operand == "boolean":
        return False
    if mapping.usage == "effect_identity_comparison":
        return mapping.kind == "response_json_member"
    if mapping.usage == "idempotency_comparison":
        return mapping.kind.startswith("request_")
    return mapping.usage == "resource_identity_comparison"


def _inspect_operand(mapping, value, budget, completed):
    if value is MISSING:
        return "unknown", "value_missing"
    if value is None:
        return "unknown", "unsupported_operand"
    if type(value) is str and not value:
        return "unknown", "empty_value"
    if type(value) is bool:
        if mapping.operand != "boolean":
            return "unknown", "type_mismatch"
        budget.charge("detector_invocations", 1)
        completed.append("boolean_type_domain")
        return "allow", "checked_for_usage"
    if type(value) is int:
        if not -(2**63) <= value < 2**63:
            return "unknown", "integer_range"
        if mapping.operand != "integer":
            return "unknown", "type_mismatch"
        if mapping.numeric_domain == "unspecified":
            return "unknown", "applicability_unknown"
        if (
            mapping.usage != "state_comparison"
            and mapping.numeric_domain != "sequence_number"
        ):
            return "unknown", "applicability_unknown"
        if mapping.numeric_domain in ("quantity", "sequence_number") and value < 0:
            return "unknown", "numeric_domain"
        if budget.limits.max_value_bytes < 20:
            return "unknown", "value_limit"
        if inspect_integer(value, budget.charge, completed=completed):
            return "block", "sensitive_value"
        # v1 numeric domains are deliberately narrower than the storage type.
        # Longer digit strings can represent identifiers whose separators were
        # lost by JSON numeric normalization. A profile label cannot override
        # the policy's domain range or establish detector applicability.
        if abs(value) > 99_999_999:
            return "unknown", "applicability_unknown"
        completed.append("numeric_domain")
        return "allow", "checked_for_usage"
    elif type(value) is not str:
        return "unknown", "unsupported_operand"
    elif mapping.operand != "string":
        return "unknown", "type_mismatch"
    if len(value) > budget.limits.max_value_bytes:
        return "unknown", "value_limit"
    if (
        sum(
            1 if ord(ch) < 128 else 2 if ord(ch) < 2048 else 3 if ord(ch) < 65536 else 4
            for ch in value
        )
        > budget.limits.max_value_bytes
    ):
        return "unknown", "value_limit"
    if inspect_text(value, None, budget.charge, completed=completed):
        return "block", "sensitive_value"
    return "allow", "checked_for_usage"


def _validated_model(value, cls):
    """Revalidate even instances created by unchecked Pydantic copy/construct."""
    if type(value) is not cls:
        raise ValueError("invalid_config")
    fields = cls.model_fields
    if len(value.__dict__) != len(fields) or any(
        name not in value.__dict__ for name in fields
    ):
        raise ValueError("invalid_config")
    return {name: getattr(value, name) for name in fields}


def _validated_policy(policy):
    data = _validated_model(policy, PrivacyPolicyV1)
    mappings = data["mappings"]
    if type(mappings) is not tuple or len(mappings) > 128:
        raise ValueError("invalid_config")
    data["mappings"] = tuple(
        SourceMapping(**_validated_model(mapping, SourceMapping))
        for mapping in mappings
    )
    return PrivacyPolicyV1(**data)


def _validated_request(request):
    data = _validated_model(request, CoverageRequest)
    data["locator"] = SourceLocator(**_validated_model(data["locator"], SourceLocator))
    return CoverageRequest(**data)


def _check_config(policy, budget):
    seen = set()
    for mapping in policy.mappings:
        name = mapping.name
        if not name or len(name) > 128 or any(ord(ch) < 32 for ch in name):
            raise _Interrupted("invalid_config")
        if mapping.kind == "request_header" and not name.isascii():
            raise _Interrupted("invalid_config")
        if mapping.label and inspect_name(mapping.label, budget.charge):
            raise _Interrupted("invalid_config")
        key = (
            mapping.kind,
            name.lower() if mapping.kind == "request_header" else name,
            mapping.usage,
        )
        if key in seen:
            raise _Interrupted("ambiguous_mapping")
        seen.add(key)


def _inspect(request, index, resolver, result, policy, budget):
    basic = {"request_slot": index, "usage": request.usage}
    loc = request.locator
    if request.mapping_ref >= len(policy.mappings):
        return SourceCoverageV1(**basic, decision="unknown", reason="invalid_mapping")
    mapping = policy.mappings[request.mapping_ref]
    if request.usage != mapping.usage or not _permitted(mapping):
        return SourceCoverageV1(**basic, decision="block", reason="prohibited_usage")
    if loc.kind != mapping.kind:
        return SourceCoverageV1(**basic, decision="unknown", reason="selector_mismatch")
    if loc.kind == "request_header" and mapping.name.lower() in (
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
    ):
        return SourceCoverageV1(**basic, decision="block", reason="prohibited_source")
    name, value = resolver.resolve(loc, mapping.name)
    binding = SourceBinding(
        receipt_id=result.receipt.id,
        blob_id=result.receipt.blob_id,
        locator=loc,
        mapping_ref=request.mapping_ref,
    )
    bound = {**basic, "binding": binding, "loss_scope": resolver.loss_scope(loc)}
    name_checks = []
    value_checks = []
    if inspect_name(name, budget.charge, completed=name_checks):
        return SourceCoverageV1(
            **bound, decision="block", reason="sensitive_name", name_outcome="matched"
        )
    decision, reason = _inspect_operand(mapping, value, budget, value_checks)
    proof = None
    if decision == "allow":
        if (
            tuple(name_checks) != _COVERAGE_NAME_CHECKS
            or tuple(value_checks) != _EXPECTED_VALUE_CHECKS[mapping.operand]
        ):
            raise _Interrupted("inspection_incomplete")
        proof = CoverageProof(
            name_checks=tuple(name_checks), value_checks=tuple(value_checks)
        )
    return SourceCoverageV1(
        **bound,
        decision=decision,
        reason=reason,
        name_outcome="checked_clear",
        complete=proof is not None,
        proof=proof,
        plan=mapping.operand if proof is not None else None,
        value_outcome={
            "allow": "checked_clear",
            "block": "matched",
            "unknown": "incomplete",
        }[decision],
    )


def inspect_source_coverage(
    import_result: ImportResult,
    requests: Sequence[CoverageRequest],
    *,
    policy: PrivacyPolicyV1,
    limits: CoverageLimits,
) -> CoverageBatchV1:
    """Inspect a bounded batch of source locators against the current import."""
    if type(requests) not in (tuple, list):
        raise ValueError("invalid_requests")
    if type(policy) is not PrivacyPolicyV1 or type(limits) is not CoverageLimits:
        raise ValueError("invalid_config")
    if type(import_result) is not ImportResult:
        raise ValueError("invalid_import")
    limits = CoverageLimits(**_validated_model(limits, CoverageLimits))
    budget = _Budget(limits)
    requested = len(requests)
    records = []
    diagnostics = []
    examined = suppressed = cache_bytes = cache_hits = 0
    per_message = Counter()
    cache = {}
    status = "complete"
    outcomes = Counter()

    def diagnostic(slot, reason):
        nonlocal suppressed
        if reason in _LIMIT_REASON_COUNTER:
            budget.exhausted.add(_LIMIT_REASON_COUNTER[reason])
        if len(diagnostics) < limits.max_diagnostics:
            diagnostics.append(CoverageDiagnostic(request_slot=slot, code=reason))
        else:
            suppressed += 1
            budget.exhausted.add("diagnostics")

    try:
        if requested > limits.max_requests:
            budget.exhausted.add("requests")
            raise _Interrupted("requests_limit")
        if type(policy.version) is not str or policy.version != "1":
            raise _Interrupted("policy_mismatch")
        try:
            policy = _validated_policy(policy)
        except ValueError:
            raise _Interrupted("invalid_config") from None
        try:
            requests = tuple(_validated_request(request) for request in requests)
        except ValueError:
            raise _Interrupted("invalid_requests") from None
        _check_config(policy, budget)
        resolver = SourceResolver(import_result, limits, budget.charge)
        for i, request in sorted(
            enumerate(requests),
            key=lambda item: (
                resolver.position(item[1].locator),
                item[1].locator.slot,
                item[1].locator.kind,
                item[1].locator.ordinal,
                item[1].mapping_ref,
                item[1].usage,
                item[0],
            ),
        ):
            if len(records) >= limits.max_records:
                status = "partial"
                budget.exhausted.add("records")
                diagnostic(None, "record_limit")
                break
            examined += 1
            key = request.locator.message_id
            per_message[key] += 1
            try:
                if per_message[key] > limits.max_locators_per_message:
                    budget.exhausted.add("locators_per_message")
                    raise _Interrupted("locators_per_message_limit")
                if request in cache:
                    record = cache[request].model_copy(update={"request_slot": i})
                    cache_hits += 1
                else:
                    record = _inspect(
                        request, i, resolver, import_result, policy, budget
                    )
                    # Cache only previously emitted records and caller-owned keys.
                    # Charge a conservative per-entry allowance for reference storage.
                    if (
                        record.complete
                        and len(cache) < limits.max_cache_entries
                        and cache_bytes + 512 <= limits.max_cache_bytes
                    ):
                        cache[request] = record
                        cache_bytes += 512
            except (SourceError, _Interrupted) as error:
                reason = error.args[0]
                record = SourceCoverageV1(
                    request_slot=i,
                    usage=request.usage,
                    decision="block" if reason == "prohibited_source" else "unknown",
                    reason=reason,
                )
            except (
                ValueError,
                TypeError,
                AttributeError,
                OverflowError,
                RecursionError,
            ):
                record = SourceCoverageV1(
                    request_slot=i,
                    usage=request.usage,
                    decision="unknown",
                    reason="inspection_incomplete",
                )
            if record.decision != "allow":
                diagnostic(i, record.reason)
            if record.decision == "unknown":
                status = "partial"
            records.append(record)
            outcomes[record.decision] += 1
    except (SourceError, _Interrupted) as error:
        status = "failed"
        diagnostic(None, error.args[0])
        records.clear()
        outcomes.clear()
    except (ValueError, TypeError, AttributeError, OverflowError, RecursionError):
        status = "failed"
        diagnostic(None, "inspection_incomplete")
        records.clear()
        outcomes.clear()
    finally:
        cache.clear()
    if suppressed:
        # Diagnostic output can be lost only after a locator's terminal
        # decision, or on global failure (which clears all records). This
        # known loss does not change independent completed source proofs.
        if status != "failed":
            status = "partial"
        records = [
            record.model_copy(update={"loss_scope": "isolated_elsewhere"})
            if record.decision == "allow" and record.complete
            else record
            for record in records
        ]
    unserved = requested - len(records)
    return CoverageBatchV1(
        status=status,
        records=tuple(records),
        diagnostics=tuple(diagnostics),
        summary=CoverageSummary(
            requested=requested,
            examined=examined,
            completed=outcomes["allow"],
            allowed=outcomes["allow"],
            blocked=outcomes["block"],
            unknown=outcomes["unknown"] + unserved,
            unserved=unserved,
            suppressed_records=unserved if "records" in budget.exhausted else 0,
            suppressed_diagnostics=suppressed,
            cache_entries=cache_bytes // 512,
            cache_bytes=cache_bytes,
            cache_hits=cache_hits,
            exhausted=tuple(sorted(budget.exhausted)),
            **{
                key: budget.used[key]
                for key in (
                    "source_bytes",
                    "candidate_bytes",
                    "detector_invocations",
                    "match_enumerations",
                    "match_validations",
                    "comparison_bytes",
                )
            },
        ),
    )


class CoverageContext:
    """Owns the results of one in-process call. Never imports external proof objects."""

    def __init__(self, result, requests, *, policy, limits):
        self._limits = CoverageLimits(**_validated_model(limits, CoverageLimits))
        if (
            type(requests) not in (tuple, list)
            or len(requests) > self._limits.max_requests
        ):
            raise ValueError("invalid_requests")
        requests = tuple(requests)
        self._result = result
        self._policy = _validated_policy(policy)
        self._batch = inspect_source_coverage(
            result, requests, policy=self._policy, limits=self._limits
        )
        self._allowed = frozenset(
            _validated_request(requests[r.request_slot])
            for r in self._batch.records
            if r.complete and r.decision == "allow" and r.proof is not None
        )

    @property
    def batch(self):
        return self._batch

    def permits(self, result, request, *, policy, limits):
        if result is not self._result or self._result is None:
            return False
        try:
            return (
                _validated_policy(policy) == self._policy
                and CoverageLimits(**_validated_model(limits, CoverageLimits))
                == self._limits
                and _validated_request(request) in self._allowed
            )
        except ValueError:
            return False

    def close(self):
        """Release private run bindings; public records are not reusable tokens."""
        self._result = self._policy = self._limits = None
        self._allowed = frozenset()
