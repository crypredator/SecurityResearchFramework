"""Closed Stage C declarations and pure half-open-window arithmetic.

This module does not grant coverage, resolve source values or emit candidates.
All authority declarations require exact source evidence in the owning run.
"""

import json
from collections import Counter
from typing import Annotated, Literal

from pydantic import Field, model_validator

from srf.core.models import identity

from ._foundation_config import _CONFIG_TYPES, FoundationError, SafeModel, _Meter
from ._invariant_profiles import _NAMES, Collection, Identifier, Ordinal, Version
from .sensitive_data import inspect_name
from .source_coverage import PrivacyPolicyV1, _permitted
from .workflow_correlation import WorkflowCorrelationProfile

MAX_TICK = 99_999_999  # PHASE 13.1 v1 positive numeric coverage ceiling.
Milliseconds = Annotated[int, Field(ge=0, le=MAX_TICK)]
TTL = Annotated[int, Field(ge=1, le=MAX_TICK)]
Terminal = Literal["completed", "created", "paid"]
WindowVerdict = Literal["inside", "outside", "indeterminate"]


def _require(condition):
    if not condition:
        raise FoundationError("invalid_profile")


class IdempotencyProfile(SafeModel):
    schema_version: Literal["idempotency-profile.v1"] = "idempotency-profile.v1"
    profile_id: Identifier
    version: Version
    rule_id: Identifier
    rule_version: Version
    method: Literal["POST", "PUT", "PATCH", "DELETE"]
    collection: Collection
    route_shape: Literal["item", "tenant_item"]
    operation_basis: Literal["declared_item_route"]
    policy_basis: Literal["one_effect_per_key_window"]

    resource_ref: Ordinal
    tenant_ref: Ordinal
    key_ref: Ordinal
    effect_ref: Ordinal
    request_refs: Annotated[tuple[Ordinal, ...], Field(min_length=1, max_length=8)]
    request_basis: Literal["declared_complete_retry_fields"]

    # Explicit request-attempt echo, not a correlation/trace ID or receipt.
    attempt_ref: Ordinal
    effect_attempt_ref: Ordinal
    linkage_basis: Literal["authoritative_attempt_echo"]

    # Relative, bounded authoritative clock, not an epoch Unix timestamp.
    window_ref: Ordinal
    start_ref: Ordinal
    admission_ref: Ordinal
    clock_ref: Ordinal
    clock_basis: Literal["authoritative_relative_server_ms"]
    ttl_ms: TTL | None
    start_uncertainty_ms: Milliseconds
    admission_uncertainty_ms: Milliseconds

    final_status_ref: Ordinal
    terminal_status: Terminal
    authority_ref: Ordinal
    canonical_ref: Ordinal
    reversal_ref: Ordinal
    effect_basis: Literal["canonical_final_business_record"]
    alias_basis: Literal["canonical_identity_guard"]
    reversal_basis: Literal["explicit_reversal_guard"]

    # Optional authoritative complete count for the stated key/window.
    count_ref: Ordinal | None = None
    completeness_ref: Ordinal | None = None
    count_basis: Literal["authoritative_window_count"] | None = None

    @model_validator(mode="after")
    def distinct_roles(self):
        refs = (
            self.resource_ref,
            self.tenant_ref,
            self.key_ref,
            self.effect_ref,
            *self.request_refs,
            self.attempt_ref,
            self.effect_attempt_ref,
            self.window_ref,
            self.start_ref,
            self.admission_ref,
            self.clock_ref,
            self.final_status_ref,
            self.authority_ref,
            self.canonical_ref,
            self.reversal_ref,
            self.count_ref,
            self.completeness_ref,
        )
        present = tuple(ref for ref in refs if ref is not None)
        _require(len(present) == len(set(present)))
        _require(
            (self.count_ref is None)
            == (self.completeness_ref is None)
            == (self.count_basis is None)
        )
        return self


class IdempotencyLimits(SafeModel):
    max_profiles: Annotated[int, Field(ge=0, le=4)] = 1
    max_evaluations: Annotated[int, Field(ge=0, le=100_000)] = 16_000
    max_groups: Annotated[int, Field(ge=0, le=10_000)] = 1000
    max_group_members: Annotated[int, Field(ge=0, le=512)] = 128
    max_candidates: Annotated[int, Field(ge=0, le=2048)] = 256


_EXTRA_NAMES = frozenset(
    "idempotency-key idempotency_key request_key effect_id canonical_effect_id "
    "attempt_id effect_attempt_id window_id window_start admission_tick clock_id "
    "final_status authority authoritative canonical canonical_record reversed "
    "reversal effect_count window_complete amount quantity action operation "
    "request_type effect_status".split()
)


def _validate(profile, workflow, policy, max_profile_bytes):
    _require(
        type(profile) is IdempotencyProfile
        and type(workflow) is WorkflowCorrelationProfile
        and type(policy) is PrivacyPolicyV1
        and type(max_profile_bytes) is int
        and 0 <= max_profile_bytes <= 64 << 10
    )
    meter = _Meter(8192, max_profile_bytes, 128, "config_limit")
    profile = meter.visit(profile, (IdempotencyProfile,), clone=True)
    workflow = meter.visit(workflow, _CONFIG_TYPES, clone=True)
    policy = meter.visit(policy, _CONFIG_TYPES, clone=True)
    life = workflow.lifecycle_profile
    names = [
        workflow.profile_id,
        life.profile_id,
        *life.collections,
        *life.safe_labels,
        *life.resource_fields,
        *life.tenant_fields,
        *life.state_fields,
    ]
    for item in workflow.tenant_mappings:
        names.append(item.mapping_id)
        if item.name is not None:
            names.append(item.name)
    for item in workflow.correlation_mappings:
        names.extend((item.mapping_id, item.name, item.namespace))
    for item in policy.mappings:
        names.append(item.name.lower() if item.kind == "request_header" else item.name)
        if item.label is not None:
            names.append(item.label)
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

    # Only a closed vocabulary of declared field roles may enter the digest.
    # PHASE 13 classifiers remain authoritative even for allowlisted names.
    for name in names:
        _require(name in _NAMES or name in _EXTRA_NAMES)
        _require(not inspect_name(name, charge))
    seen = set()
    for item in policy.mappings:
        key = (
            item.kind,
            item.name.lower() if item.kind == "request_header" else item.name,
        )
        _require(key not in seen and _permitted(item))
        seen.add(key)
        if item.operand == "integer":
            _require(item.numeric_domain != "unspecified")
            if item.usage != "state_comparison":
                _require(item.numeric_domain == "sequence_number")
        else:
            _require(item.numeric_domain == "unspecified")

    def mapping(ref, usage, kinds, operand=None):
        _require(ref < len(policy.mappings))
        item = policy.mappings[ref]
        _require(item.usage == usage and item.kind in kinds)
        if operand is not None:
            _require(item.operand == operand)
        return item

    response = ("response_json_member",)
    request = ("request_json_member",)

    def state(ref, kinds=response, operand=None):
        item = mapping(ref, "state_comparison", kinds, operand)
        _require(item.name in life.state_fields)
        return item

    resource = mapping(profile.resource_ref, "resource_identity_comparison", response)
    tenant = mapping(profile.tenant_ref, "resource_identity_comparison", response)
    key = mapping(
        profile.key_ref,
        "idempotency_comparison",
        ("request_header", "request_json_member", "request_form_param"),
    )
    effect = mapping(profile.effect_ref, "effect_identity_comparison", response)
    _require(key.name.lower() in ("idempotency-key", "idempotency_key", "request_key"))
    _require(effect.name in ("effect_id", "canonical_effect_id"))
    _require(
        profile.collection in life.collections
        and resource.name in life.resource_fields
        and tenant.name in life.tenant_fields
        and effect.name not in life.resource_fields + life.tenant_fields
        and len(
            {
                resource.namespace_ref,
                tenant.namespace_ref,
                key.namespace_ref,
                effect.namespace_ref,
            }
        )
        == 4
    )
    _require(
        workflow.tenant_policy == "require_known_match"
        and len(workflow.tenant_mappings) == 1
    )
    native = workflow.tenant_mappings[0]
    _require(
        native.source == "json"
        and native.direction == "response"
        and native.name == tenant.name
    )

    for ref in profile.request_refs:
        item = state(ref, request)
        _require(item.namespace_ref == resource.namespace_ref)
    attempt = state(profile.attempt_ref, request)
    echo = state(profile.effect_attempt_ref)
    _require(
        attempt.operand in ("integer", "string")
        and (attempt.operand, attempt.numeric_domain, attempt.namespace_ref)
        == (echo.operand, echo.numeric_domain, echo.namespace_ref)
        and attempt.namespace_ref
        not in (
            resource.namespace_ref,
            tenant.namespace_ref,
            key.namespace_ref,
            effect.namespace_ref,
        )
    )
    window = state(profile.window_ref)
    clock = state(profile.clock_ref)
    _require(
        window.operand in ("string", "integer")
        and clock.operand in ("string", "integer")
    )
    _require(
        window.namespace_ref == clock.namespace_ref
        and window.namespace_ref
        not in (
            resource.namespace_ref,
            tenant.namespace_ref,
            key.namespace_ref,
            effect.namespace_ref,
            attempt.namespace_ref,
        )
    )
    for ref in (profile.start_ref, profile.admission_ref):
        tick = state(ref, operand="integer")
        _require(
            tick.numeric_domain == "sequence_number"
            and tick.namespace_ref == window.namespace_ref
        )
    status = state(profile.final_status_ref, operand="string")
    _require(
        status.namespace_ref == effect.namespace_ref
        and profile.terminal_status in life.safe_labels
    )
    for ref in (profile.authority_ref, profile.canonical_ref, profile.reversal_ref):
        _require(state(ref, operand="boolean").namespace_ref == effect.namespace_ref)
    if profile.count_ref is not None:
        count = state(profile.count_ref, operand="integer")
        complete = state(profile.completeness_ref, operand="boolean")
        _require(count.numeric_domain == "quantity")
        _require(count.namespace_ref == complete.namespace_ref == effect.namespace_ref)
    return profile, workflow, policy


def prepare_profile(profile, workflow, policy, *, max_profile_bytes=16 << 10):
    """Return checked snapshots and a safe declaration digest, never source values."""
    try:
        p, w, policy = _validate(profile, workflow, policy, max_profile_bytes)
        definition = p.model_dump(mode="json")
        definition["request_refs"].sort()
        mappings = [
            dict(
                item.model_dump(mode="json"),
                name=item.name.lower() if item.kind == "request_header" else item.name,
                label=item.label,
            )
            for item in policy.mappings
        ]
        payload = [
            definition,
            w.model_dump(mode="json"),
            dict(policy.model_dump(mode="json"), mappings=mappings),
        ]
        digest = identity(
            "idempotency-config-v1",
            json.dumps(
                payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
            ),
        )
        return p, w, policy, digest
    except FoundationError as exc:
        if exc.args == ("config_limit",):
            raise
    except (
        ValueError,
        TypeError,
        AttributeError,
        KeyError,
        IndexError,
        RecursionError,
        OverflowError,
    ):
        pass
    raise FoundationError("invalid_profile") from None


def classify_window(
    start, admission, ttl_ms, start_uncertainty_ms, admission_uncertainty_ms
):
    """Classify one covered attempt; equality of window/clock is a separate premise.

    The interval is [start, start+TTL). Inputs are private, typed relative
    ticks. Uncertain boundary membership is never rounded into a result.
    """
    values = (start, admission, ttl_ms, start_uncertainty_ms, admission_uncertainty_ms)
    if any(type(value) is not int or not 0 <= value <= MAX_TICK for value in values):
        return "indeterminate"
    if ttl_ms == 0:
        return "indeterminate"
    slo, shi = start - start_uncertainty_ms, start + start_uncertainty_ms
    tlo, thi = (
        admission - admission_uncertainty_ms,
        admission + admission_uncertainty_ms,
    )
    # This clock's declared domain is deliberately bounded. Reject rather
    # than extrapolate past its representable range or before its origin.
    if min(slo, tlo) < 0 or max(shi + ttl_ms, thi) > MAX_TICK:
        return "indeterminate"
    if tlo >= shi and thi < slo + ttl_ms:
        return "inside"
    if thi < slo or tlo >= shi + ttl_ms:
        return "outside"
    return "indeterminate"
