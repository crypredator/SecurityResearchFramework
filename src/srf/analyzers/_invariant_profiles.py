"""Closed declarations for four offline invariant rules, version 1."""

import json
from typing import Annotated, Literal

from pydantic import Field, model_validator

from srf.core.models import identity

from ._foundation_config import _CONFIG_TYPES, FoundationError, SafeModel, _Meter
from .business_logic import COLLECTIONS, LABELS, PUBLIC_WORDS
from .source_coverage import PrivacyPolicyV1
from .workflow_correlation import WorkflowCorrelationProfile

Ordinal = Annotated[int, Field(ge=0, le=127)]
Identifier = Annotated[int, Field(ge=0, le=65535)]
Version = Annotated[int, Field(ge=1, le=65535)]
Label = Literal[*LABELS, "dispatched"]
Collection = Literal[*COLLECTIONS, "shipments"]
Integer = Annotated[int, Field(ge=-99_999_999, le=99_999_999)]
EnumPairs = Annotated[
    tuple[tuple[Label, Label], ...], Field(min_length=1, max_length=64)
]
Scalar = bool | Integer | Label
ValueType = Literal["integer", "boolean", "enum", "opaque_string"]


def _require(condition):
    if not condition:
        raise FoundationError("invalid_profile")


def _distinct(*refs):
    present = tuple(r for r in refs if r is not None)
    _require(len(set(present)) == len(present))


class _Rule(SafeModel):
    rule_id: Identifier
    version: Version = 1
    collection: Collection
    operation: Literal[
        "read_candidate",
        "create_or_action_candidate",
        "update_candidate",
        "delete_candidate",
    ]
    namespace_ref: Identifier = 0
    tenant_independent: bool
    resource_ref: Ordinal | None = None
    tenant_ref: Ordinal | None = None


class _Transition(_Rule):
    before_ref: Ordinal
    after_ref: Ordinal
    pairs: EnumPairs
    record_basis: Literal["explicit_transition_record", "snapshots"] = "snapshots"
    intermediate_ref: Ordinal | None = None
    projection_ref: Ordinal | None = None

    @model_validator(mode="after")
    def transition_shape(self):
        _distinct(
            self.before_ref,
            self.after_ref,
            self.intermediate_ref,
            self.projection_ref,
            getattr(self, "exception_ref", None),
        )
        _require(len(set(self.pairs)) == len(self.pairs))
        return self


class AllowedTransition(_Transition):
    tag: Literal["allowed_transition"] = "allowed_transition"


class ForbiddenTransition(_Transition):
    tag: Literal["forbidden_transition"] = "forbidden_transition"
    exception_ref: Ordinal | None = None


class MonotonicConstraint(_Rule):
    tag: Literal["monotonic_constraint"] = "monotonic_constraint"
    tenant_independent: Literal[False] = False
    value_ref: Ordinal
    order_ref: Ordinal
    epoch_ref: Ordinal
    resource_ref: Ordinal
    tenant_ref: Ordinal
    value_type: Literal["integer", "enum"] = "integer"
    enum_order: Annotated[tuple[Label, ...], Field(max_length=32)] = ()
    direction: Literal["increasing", "decreasing"] = "increasing"
    allow_equal: bool = True
    projection_ref: Ordinal | None = None
    order_basis: Literal["unknown", "authoritative_sequence"] = "unknown"
    scale: Literal["unknown", "count", "revision", "ordinal_enum"] = "unknown"

    @model_validator(mode="after")
    def ordered_shape(self):
        _distinct(
            self.value_ref,
            self.order_ref,
            self.epoch_ref,
            self.resource_ref,
            self.tenant_ref,
            self.projection_ref,
        )
        if self.value_type == "enum":
            _require(2 <= len(self.enum_order) == len(set(self.enum_order)))
            _require(self.scale in ("unknown", "ordinal_enum"))
        else:
            _require(not self.enum_order and self.scale != "ordinal_enum")
        return self


class RequiredRelationship(_Rule):
    tag: Literal["required_relationship"] = "required_relationship"
    left_ref: Ordinal
    right_ref: Ordinal
    value_type: ValueType
    relation: Literal["equal", "allowed_pairs"] = "equal"
    record_basis: Literal["unknown", "same_response_projection"] = "unknown"
    null_policy: Literal["abstain"] = "abstain"
    pairs: Annotated[tuple[tuple[Scalar, Scalar], ...], Field(max_length=64)] = ()
    projection_ref: Ordinal | None = None

    @model_validator(mode="after")
    def relation_shape(self):
        _distinct(self.left_ref, self.right_ref, self.projection_ref)
        _require(bool(self.pairs) == (self.relation == "allowed_pairs"))
        _require(len(set(self.pairs)) == len(self.pairs))
        if self.pairs:
            expected = {"enum": str, "integer": int, "boolean": bool}.get(
                self.value_type
            )
            _require(all(type(v) is expected for pair in self.pairs for v in pair))
        return self


Rule = Annotated[
    AllowedTransition
    | ForbiddenTransition
    | MonotonicConstraint
    | RequiredRelationship,
    Field(discriminator="tag"),
]


class InvariantProfile(SafeModel):
    schema_version: Literal["invariant-profile.v1"] = "invariant-profile.v1"
    profile_id: Identifier = 1
    version: Version = 1
    rules: Annotated[tuple[Rule, ...], Field(max_length=64)] = ()

    @model_validator(mode="after")
    def unique_rules(self):
        _distinct(*(rule.rule_id for rule in self.rules))
        return self


_RULE_TYPES = (
    InvariantProfile,
    AllowedTransition,
    ForbiddenTransition,
    MonotonicConstraint,
    RequiredRelationship,
)
_FIELDS = frozenset(
    "before after before_state after_state intermediate exception compensation "
    "epoch sequence projection authoritative reset cached replica stale".split()
)
_NAMES = PUBLIC_WORDS | _FIELDS | {"default", "tenant-map"}


def _validate(profile, workflow, policy, max_profile_bytes):
    _require(
        type(profile) is InvariantProfile
        and type(workflow) is WorkflowCorrelationProfile
        and type(policy) is PrivacyPolicyV1
    )
    _require(type(max_profile_bytes) is int and 0 <= max_profile_bytes <= 64 << 10)
    # Charge the typed declaration before cloning tuples or serializing it.
    profile = _Meter(16384, max_profile_bytes, 128, "config_limit").visit(
        profile, _RULE_TYPES, clone=True
    )
    meter = _Meter(8192, max_profile_bytes, 128, "config_limit")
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
    for m in workflow.tenant_mappings:
        names.append(m.mapping_id)
        if m.name is not None:
            names.append(m.name)
    for m in workflow.correlation_mappings:
        names.extend((m.mapping_id, m.name, m.namespace))
    for m in policy.mappings:
        names.append(m.name)
        if m.label is not None:
            names.append(m.label)
    _require(all(n in _NAMES for n in names))
    _require(
        len(
            {
                (m.kind, m.name.casefold() if m.kind.endswith("_header") else m.name)
                for m in policy.mappings
            }
        )
        == len(policy.mappings)
    )

    def mapping(ref):
        _require(ref < len(policy.mappings))
        return policy.mappings[ref]

    def state(ref, operand=None):
        m = mapping(ref)
        _require(
            m.usage == "state_comparison"
            and m.kind == "response_json_member"
            and m.name in life.state_fields
        )
        if operand is not None:
            _require(
                m.operand
                == {"enum": "string", "opaque_string": "string"}.get(operand, operand)
            )
        _require(m.operand != "integer" or m.numeric_domain != "unspecified")
        return m

    for r in profile.rules:
        _require(r.collection in life.collections)
        if r.tenant_independent:
            _require(r.resource_ref is None and r.tenant_ref is None)
        else:
            _require(r.resource_ref is not None and r.tenant_ref is not None)
            resource, tenant = mapping(r.resource_ref), mapping(r.tenant_ref)
            _require(
                resource.kind == "response_json_member"
                and resource.name in life.resource_fields
                and resource.usage == tenant.usage == "resource_identity_comparison"
                and resource.namespace_ref == r.namespace_ref != tenant.namespace_ref
            )
            kinds = {
                ("header", "request"): "request_header",
                ("form", "request"): "request_form_param",
                ("json", "request"): "request_json_member",
                ("json", "response"): "response_json_member",
            }
            native = workflow.tenant_mappings
            if len(native) == 1 and workflow.tenant_policy == "require_known_match":
                n = native[0]
                if kinds.get((n.source, n.direction)) is not None:
                    _require(
                        kinds[(n.source, n.direction)] == tenant.kind
                        and n.name is not None
                        and (
                            n.name.lower() == tenant.name.lower()
                            if n.source == "header"
                            else n.name == tenant.name
                        )
                    )
        if isinstance(r, _Transition):
            _distinct(
                r.before_ref,
                r.after_ref,
                r.intermediate_ref,
                r.projection_ref,
                getattr(r, "exception_ref", None),
                r.resource_ref,
                r.tenant_ref,
            )
            left, right = state(r.before_ref, "enum"), state(r.after_ref, "enum")
            _require(left.namespace_ref == right.namespace_ref == r.namespace_ref)
            _require(all(v in life.safe_labels for p in r.pairs for v in p))
            for ref in (r.intermediate_ref, getattr(r, "exception_ref", None)):
                if ref is not None:
                    _require(state(ref, "boolean").namespace_ref == r.namespace_ref)
        elif isinstance(r, RequiredRelationship):
            _distinct(
                r.left_ref, r.right_ref, r.projection_ref, r.resource_ref, r.tenant_ref
            )
            left, right = (
                state(r.left_ref, r.value_type),
                state(r.right_ref, r.value_type),
            )
            _require(
                (left.namespace_ref, left.numeric_domain)
                == (right.namespace_ref, right.numeric_domain)
                and left.namespace_ref == r.namespace_ref
            )
            if r.value_type == "enum":
                _require(all(v in life.safe_labels for p in r.pairs for v in p))
            elif r.value_type == "integer" and left.numeric_domain != "signed_delta":
                _require(all(v >= 0 for p in r.pairs for v in p))
        else:
            value = state(r.value_ref, r.value_type)
            order = state(r.order_ref, "integer")
            epoch = state(r.epoch_ref)
            _require(
                value.namespace_ref
                == order.namespace_ref
                == epoch.namespace_ref
                == r.namespace_ref
            )
            _require(order.numeric_domain == "sequence_number")
            _require(epoch.operand in ("integer", "string"))
            if r.scale in ("count", "revision"):
                _require(value.numeric_domain in ("quantity", "sequence_number"))
            _require(all(v in life.safe_labels for v in r.enum_order))
            resource, tenant = mapping(r.resource_ref), mapping(r.tenant_ref)
            _require(
                resource.kind == "response_json_member"
                and resource.name in life.resource_fields
                and resource.usage == tenant.usage == "resource_identity_comparison"
            )
            _require(resource.namespace_ref == r.namespace_ref != tenant.namespace_ref)
        if getattr(r, "projection_ref", None) is not None:
            _require(
                state(r.projection_ref, "boolean").namespace_ref == r.namespace_ref
            )
    return profile, workflow, policy


def _checked(profile, workflow, policy, max_profile_bytes):
    try:
        return _validate(profile, workflow, policy, max_profile_bytes)
    except FoundationError as err:
        if str(err) == "config_limit":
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


def validate_profile(profile, workflow, policy, *, max_profile_bytes=16 << 10):
    """Revalidate even unchecked model copies before accessing declaration fields."""
    return _checked(profile, workflow, policy, max_profile_bytes)[0]


def _prepare_snapshot(profile, workflow, policy, *, max_profile_bytes=16 << 10):
    """Compute identity from the exact validated immutable configuration."""
    profile, workflow, policy = _checked(profile, workflow, policy, max_profile_bytes)
    definition = profile.model_dump(mode="json")
    definition["rules"].sort(key=lambda rule: rule["rule_id"])
    for rule in definition["rules"]:
        if "pairs" in rule:
            rule["pairs"].sort()
    mappings = [
        dict(m.model_dump(mode="json"), name=m.name, label=m.label)
        for m in policy.mappings
    ]
    payload = [
        definition,
        workflow.model_dump(mode="json"),
        dict(policy.model_dump(mode="json"), mappings=mappings),
    ]
    return (
        profile,
        workflow,
        policy,
        identity(
            "business-invariant-config-v1",
            json.dumps(
                payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
            ),
        ),
    )


def prepare_profile(profile, workflow, policy, *, max_profile_bytes=16 << 10):
    checked, _, _, digest = _prepare_snapshot(
        profile, workflow, policy, max_profile_bytes=max_profile_bytes
    )
    return checked, digest


def semantic_id(profile, workflow, policy):
    return prepare_profile(profile, workflow, policy)[1]
