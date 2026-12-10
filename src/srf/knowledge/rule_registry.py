"""Bounded local rule metadata registry. No rule dispatch or finding authority."""

import hashlib
import json
from typing import Annotated, Literal

from pydantic import Field, StringConstraints, field_validator

from srf.core.models import Digest, DomainModel

MAX_IMPORT_BYTES = 256 * 1024
MAX_BATCH = 64
MAX_REVISIONS = 1024

RuleId = Annotated[
    str,
    StringConstraints(
        min_length=3, max_length=96, pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]+$"
    ),
]
Title = Annotated[
    str,
    StringConstraints(
        min_length=1, max_length=120, pattern=r"^[A-Za-z0-9][A-Za-z0-9 ,()./_-]*$"
    ),
]
Revision = Annotated[int, Field(ge=1, le=2**31 - 1)]
Family = Literal[
    "access_control",
    "disclosure",
    "business_logic",
    "authentication",
    "injection",
    "configuration",
    "dependency",
]
Property = Literal[
    "owner_only_read",
    "role_only_operation_read",
    "role_only_field_read",
    "owner_only_credential_read",
    "required_equal_projection",
    "one_effect_per_key_window",
    "exclusive_outcomes_per_resource_epoch_base",
    "unspecified",
]
Requirement = Literal[
    "authorized_scope",
    "complete_capture",
    "accepted_independent_context",
    "source_binding",
    "resource_tenant_binding",
    "subject_binding",
    "role_binding",
    "delegation_absent",
    "unique_member_coverage",
    "protected_response_delivery",
    "restricted_credential_attestation",
    "authoritative_projection",
    "independent_final_record_registry",
    "idempotency_window_binding",
    "independent_outcome_registry",
    "epoch_base_binding",
    "explicit_analyst_assessment",
]
Alternative = Literal[
    "authorized_owner",
    "authorized_role",
    "permitted_delegation",
    "public_or_placeholder_credential",
    "wrong_resource_or_tenant",
    "response_not_delivered",
    "non_authoritative_projection",
    "duplicate_attempt_without_duplicate_effect",
    "permitted_dual_outcome",
    "incomplete_or_conflicting_provenance",
]
Abstention = Literal[
    "invalid_input",
    "invalid_config",
    "incomplete_capture",
    "context_missing",
    "context_unaccepted",
    "scope_mismatch",
    "coverage_missing",
    "delivery_unproven",
    "limit_reached",
    "assessment_mismatch",
    "provenance_conflict",
    "native_proof_unavailable",
    "projection_context_mismatch",
    "record_context_mismatch",
    "sensitive_evidence_unproven",
    "unsupported_rule",
]
Cwe = Annotated[str, StringConstraints(pattern=r"^CWE-[1-9][0-9]{0,4}$")]
Owasp = Literal[
    "API1:2023",
    "API2:2023",
    "API3:2023",
    "API4:2023",
    "API5:2023",
    "API6:2023",
    "API7:2023",
    "API8:2023",
    "API9:2023",
    "API10:2023",
]
NativeId = Literal[
    "I01.owner-only-read.v1",
    "I02.privileged-read.v1",
    "I03.protected-field-read.v1",
    "D01.restricted-credential-read.v1",
    "business.required-relationship.v1",
    "business.idempotency-records.v1",
    "business.exclusive-projection.v1",
]


class RuleRegistryError(ValueError):
    """Fixed diagnostic only; never interpolate imported metadata."""


class RuleDescriptor(DomainModel):
    schema_version: Literal["srf-rule-descriptor.v1"] = "srf-rule-descriptor.v1"
    rule_id: RuleId
    revision: Revision
    title: Title
    family: Family
    security_property: Property = "unspecified"
    capability: Literal["metadata_only", "existing_evidence_gate"] = "metadata_only"
    method: Literal["GET", "PATCH"] | None = None
    exchange_count: Literal[1, 2] | None = None
    requirements: Annotated[tuple[Requirement, ...], Field(max_length=32)] = ()
    alternatives: Annotated[tuple[Alternative, ...], Field(max_length=16)] = ()
    abstentions: Annotated[tuple[Abstention, ...], Field(max_length=32)] = ()
    post_readiness_gates: Annotated[tuple[Requirement, ...], Field(max_length=32)] = (
        "explicit_analyst_assessment",
    )
    cwes: Annotated[tuple[Cwe, ...], Field(max_length=16)] = ()
    owasp: Annotated[tuple[Owasp, ...], Field(max_length=10)] = ()

    @field_validator("exchange_count", mode="before")
    @classmethod
    def exact_exchange_count(cls, value):
        if value is not None and type(value) is not int:
            raise ValueError("invalid_exchange_count")
        return value

    @field_validator(
        "requirements",
        "alternatives",
        "abstentions",
        "post_readiness_gates",
        "cwes",
        "owasp",
    )
    @classmethod
    def canonical_set(cls, value):
        if len(set(value)) != len(value):
            raise ValueError("duplicate_descriptor_item")
        return tuple(sorted(value))


class RuleRecord(DomainModel):
    descriptor: RuleDescriptor
    digest: Digest
    provenance: Literal["compiled_native_catalog", "local_unreviewed_import"]
    review: Literal["reviewed_builtin", "unreviewed"]
    native_rule_id: NativeId | None = None
    # Even a reviewed entry is metadata only in 16.8A.
    dispatch_enabled: Literal[False] = False


_COMMON = (
    "authorized_scope",
    "complete_capture",
    "accepted_independent_context",
    "source_binding",
    "resource_tenant_binding",
)
_READ = _COMMON + (
    "subject_binding",
    "delegation_absent",
    "unique_member_coverage",
    "protected_response_delivery",
)
_ALTERNATIVES = ("wrong_resource_or_tenant", "incomplete_or_conflicting_provenance")
_READ_ALTERNATIVES = _ALTERNATIVES + ("permitted_delegation", "response_not_delivered")
_ABSTAIN = (
    "invalid_input",
    "invalid_config",
    "incomplete_capture",
    "context_missing",
    "context_unaccepted",
    "scope_mismatch",
    "limit_reached",
    "assessment_mismatch",
    "provenance_conflict",
    "native_proof_unavailable",
)
_READ_ABSTAIN = _ABSTAIN + ("coverage_missing", "delivery_unproven")


def _native(
    rule_id,
    title,
    family,
    security_property,
    method,
    exchange_count,
    requirements,
    alternatives,
    abstentions,
    cwes=(),
    owasp=(),
):
    return RuleDescriptor(
        rule_id=rule_id,
        revision=2,
        title=title,
        family=family,
        security_property=security_property,
        capability="existing_evidence_gate",
        method=method,
        exchange_count=exchange_count,
        requirements=requirements,
        alternatives=alternatives,
        abstentions=abstentions,
        cwes=cwes,
        owasp=owasp,
    )


# Authored metadata for the exact existing guided rules. Not a complete list
# of native proof predicates. The native decision engines remain authoritative.
_BUILTINS = (
    _native(
        "I01.owner-only-read.v1",
        "Owner-only protected read",
        "access_control",
        "owner_only_read",
        "GET",
        1,
        _READ,
        _READ_ALTERNATIVES + ("authorized_owner",),
        _READ_ABSTAIN,
        ("CWE-639",),
        ("API1:2023",),
    ),
    _native(
        "I02.privileged-read.v1",
        "Role-restricted operation read",
        "access_control",
        "role_only_operation_read",
        "GET",
        1,
        _READ + ("role_binding",),
        _READ_ALTERNATIVES + ("authorized_role",),
        _READ_ABSTAIN,
        ("CWE-863",),
        ("API5:2023",),
    ),
    _native(
        "I03.protected-field-read.v1",
        "Role-restricted field read",
        "access_control",
        "role_only_field_read",
        "GET",
        1,
        _READ + ("role_binding",),
        _READ_ALTERNATIVES + ("authorized_role",),
        _READ_ABSTAIN,
        ("CWE-863",),
        ("API3:2023",),
    ),
    _native(
        "D01.restricted-credential-read.v1",
        "Restricted credential disclosure",
        "disclosure",
        "owner_only_credential_read",
        "GET",
        1,
        _READ + ("restricted_credential_attestation",),
        _READ_ALTERNATIVES + ("authorized_owner", "public_or_placeholder_credential"),
        _READ_ABSTAIN + ("sensitive_evidence_unproven",),
        ("CWE-200",),
    ),
    _native(
        "business.required-relationship.v1",
        "Required security projection relationship",
        "business_logic",
        "required_equal_projection",
        "PATCH",
        1,
        _COMMON + ("authoritative_projection",),
        _ALTERNATIVES + ("non_authoritative_projection",),
        _ABSTAIN,
    ),
    _native(
        "business.idempotency-records.v1",
        "One effect per attested key window",
        "business_logic",
        "one_effect_per_key_window",
        "PATCH",
        2,
        _COMMON + ("independent_final_record_registry", "idempotency_window_binding"),
        _ALTERNATIVES + ("duplicate_attempt_without_duplicate_effect",),
        _ABSTAIN + ("record_context_mismatch",),
    ),
    _native(
        "business.exclusive-projection.v1",
        "Exclusive attested resource projections",
        "business_logic",
        "exclusive_outcomes_per_resource_epoch_base",
        "PATCH",
        2,
        _COMMON + ("independent_outcome_registry", "epoch_base_binding"),
        _ALTERNATIVES + ("permitted_dual_outcome",),
        _ABSTAIN + ("projection_context_mismatch",),
    ),
)
_RESERVED = frozenset(d.rule_id.casefold() for d in _BUILTINS)


def descriptor_digest(descriptor: RuleDescriptor) -> str:
    """Canonical JSON of the validated semantic descriptor, not raw input bytes."""
    if type(descriptor) is not RuleDescriptor:
        raise RuleRegistryError("invalid_descriptor")
    data = json.dumps(
        descriptor.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")
    return hashlib.sha256(data).hexdigest()


def _record(descriptor, *, builtin=False):
    return RuleRecord(
        descriptor=descriptor,
        digest=descriptor_digest(descriptor),
        provenance="compiled_native_catalog" if builtin else "local_unreviewed_import",
        review="reviewed_builtin" if builtin else "unreviewed",
        native_rule_id=descriptor.rule_id if builtin else None,
    )


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise RuleRegistryError("duplicate_json_key")
        result[key] = value
    return result


def _reject_constant(_):
    raise RuleRegistryError("invalid_json")


def _decode(raw):
    if type(raw) is not bytes:
        raise RuleRegistryError("invalid_input")
    if len(raw) > MAX_IMPORT_BYTES:
        raise RuleRegistryError("input_limit")
    try:
        data = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_pairs,
            parse_constant=_reject_constant,
        )
        if type(data) is not dict or set(data) != {"schema_version", "rules"}:
            raise RuleRegistryError("invalid_bundle")
        if data["schema_version"] != "srf-rule-bundle.v1":
            raise RuleRegistryError("invalid_bundle")
        entries = data["rules"]
        if type(entries) is not list or not 1 <= len(entries) <= MAX_BATCH:
            raise RuleRegistryError("invalid_bundle")
        # Strict JSON validation permits JSON arrays as immutable model tuples.
        return tuple(
            RuleDescriptor.model_validate_json(json.dumps(entry, allow_nan=False))
            for entry in entries
        )
    except RuleRegistryError:
        raise
    except (ValueError, TypeError, RecursionError, OverflowError):
        pass
    raise RuleRegistryError("invalid_descriptor")


class RuleRegistry:
    """Single-thread-owned in-memory registry; bounded atomic imports, no I/O."""

    def __init__(self):
        self._records = {
            (d.rule_id, d.revision): _record(d, builtin=True) for d in _BUILTINS
        }

    def records(self) -> tuple[RuleRecord, ...]:
        return tuple(self._records[key] for key in sorted(self._records))

    def lookup(self, rule_id: str, revision: int) -> RuleRecord | None:
        if type(rule_id) is not str or type(revision) is not int:
            return None
        return self._records.get((rule_id, revision))

    def latest(self, rule_id: str) -> RuleRecord | None:
        if type(rule_id) is not str:
            return None
        return max(
            (r for r in self._records.values() if r.descriptor.rule_id == rule_id),
            key=lambda r: r.descriptor.revision,
            default=None,
        )

    def import_bundle(self, raw: bytes) -> tuple[RuleRecord, ...]:
        descriptors = _decode(raw)
        pending = dict(self._records)
        result = []
        # Process in ascending revision order; input order has no authority.
        for descriptor in sorted(descriptors, key=lambda d: (d.rule_id, d.revision)):
            if descriptor.rule_id.casefold() in _RESERVED:
                raise RuleRegistryError("reserved_rule_id")
            if descriptor.capability != "metadata_only":
                raise RuleRegistryError("untrusted_capability")
            key = (descriptor.rule_id, descriptor.revision)
            candidate = _record(descriptor)
            existing = pending.get(key)
            if existing is not None:
                if existing != candidate:
                    raise RuleRegistryError("revision_conflict")
                result.append(existing)
                continue
            if any(
                rule_id == key[0] and revision > key[1] for rule_id, revision in pending
            ):
                raise RuleRegistryError("revision_rollback")
            if len(pending) >= MAX_REVISIONS:
                raise RuleRegistryError("registry_limit")
            pending[key] = candidate
            result.append(candidate)
        self._records = pending
        return tuple(result)
