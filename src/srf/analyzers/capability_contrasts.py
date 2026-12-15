"""Offline contrasts of explicit capability and property visibility assertions."""

import re
from collections import defaultdict
from typing import Annotated, Literal

from pydantic import Field, field_validator, model_validator

from srf.core.models import Digest, DomainModel, identity
from srf.knowledge.scope_import import AcceptedScope

from .response_identity_contrasts import (
    MAX_ROWS,
    ContextHint,
    Count,
    _identifier,
    _semantic_frames,
)
from .semantic_object_projection import ObjectPath

Kind = Literal["function_policy", "property_policy"]
Relation = Literal[
    "false_capability_enabled_operation",
    "false_property_visibility_present",
    "false_permission_enabled_operation",
]
Ordinal = Annotated[int, Field(ge=0, lt=2048)]
MAX_FIELDS = 64
_TOKEN = re.compile(r"[a-z][a-z0-9_]{0,63}\Z")
_RESERVED = frozenset(
    {
        "id",
        "resource_type",
        "resource_id",
        "property_permissions",
        "role",
        "operation",
        "enabled",
        "error",
        "errors",
        "ok",
        "success",
    }
)


def _question_id(
    acceptance, anchor, target, kind, anchor_path=(), target_path=(), relation=None
):
    return identity(
        "capability-contrast.h11.v1"
        if anchor_path
        or target_path
        or relation == "false_permission_enabled_operation"
        else "capability-contrast.h8.v1",
        acceptance.case_digest,
        acceptance.receipt_id,
        acceptance.blob_id,
        acceptance.snapshot_digest,
        acceptance.scope_digest,
        anchor,
        target,
        kind,
        *(
            (str(anchor_path), str(target_path), str(relation))
            if anchor_path
            or target_path
            or relation == "false_permission_enabled_operation"
            else ()
        ),
    )


class CapabilityQuestion(DomainModel):
    id: Digest
    anchor_occurrence_id: Digest
    anchor_response_id: Digest
    target_occurrence_id: Digest
    target_response_id: Digest
    kind: Kind
    relation: Relation
    context_hint: ContextHint
    anchor_object_path: ObjectPath = ()
    target_object_path: ObjectPath = ()
    # Ordinals are relative to the projected objects, not raw field names.
    # For property/map relations the first ordinal is within the explicit
    # property_permissions/permissions map, respectively.
    field_pairs: Annotated[
        tuple[tuple[Ordinal, Ordinal], ...], Field(min_length=1, max_length=MAX_FIELDS)
    ]
    state: Literal["REVIEW_ONLY"] = "REVIEW_ONLY"
    rule_applicability: Literal["UNKNOWN"] = "UNKNOWN"
    unverified_premises: tuple[
        Literal["assertion_authenticity"],
        Literal["same_authenticated_subject"],
        Literal["operation_or_property_semantics"],
        Literal["resource_namespace"],
        Literal["applicable_policy"],
        Literal["actual_delivery_or_execution"],
    ] = (
        "assertion_authenticity",
        "same_authenticated_subject",
        "operation_or_property_semantics",
        "resource_namespace",
        "applicable_policy",
        "actual_delivery_or_execution",
    )
    unassessed_alternatives: tuple[
        Literal["ui_feature_flag_not_authorization"],
        Literal["operation_description_not_execution"],
        Literal["public_or_redacted_projection"],
        Literal["different_context_or_delegation"],
        Literal["stale_cached_or_unobserved_policy"],
    ] = (
        "ui_feature_flag_not_authorization",
        "operation_description_not_execution",
        "public_or_redacted_projection",
        "different_context_or_delegation",
        "stale_cached_or_unobserved_policy",
    )

    @model_validator(mode="after")
    def consistent(self):
        if (
            self.anchor_occurrence_id == self.target_occurrence_id
            or self.anchor_response_id == self.target_response_id
            or self.field_pairs != tuple(sorted(set(self.field_pairs)))
            or len({a for a, _ in self.field_pairs}) != len(self.field_pairs)
            or len({b for _, b in self.field_pairs}) != len(self.field_pairs)
            or (
                self.kind == "function_policy"
                and (
                    self.relation
                    not in (
                        "false_capability_enabled_operation",
                        "false_permission_enabled_operation",
                    )
                    or len(self.field_pairs) != 1
                )
            )
            or (
                self.kind == "property_policy"
                and self.relation != "false_property_visibility_present"
            )
        ):
            raise ValueError("invalid_capability_question")
        return self


class CapabilityReport(DomainModel):
    schema_version: Literal["capability-contrast.h11.v1"] = "capability-contrast.h11.v1"
    acceptance: AcceptedScope
    scoped_rows: Count
    assessed_rows: Count
    unsupported_rows: Count
    unassessed_rows: Count
    anchor_rows: Count
    ambiguous_groups: Count
    invalid_anchors: Count
    scope_gap: bool
    questions: Annotated[tuple[CapabilityQuestion, ...], Field(max_length=2 * MAX_ROWS)]
    incomplete: bool
    applicability_verified: Literal[False] = False
    authorization_verified: Literal[False] = False
    evidence_provenance_verified: Literal[False] = False
    independent_corroboration_verified: Literal[False] = False
    finding_created: Literal[False] = False
    dispatch_enabled: Literal[False] = False

    @field_validator(
        "applicability_verified",
        "authorization_verified",
        "evidence_provenance_verified",
        "independent_corroboration_verified",
        "finding_created",
        "dispatch_enabled",
        mode="before",
    )
    @classmethod
    def exact_false(cls, value):
        if value is not False:
            raise ValueError("invalid_authority_flag")
        return value

    @model_validator(mode="after")
    def consistent(self):
        keys = tuple((q.target_occurrence_id, q.kind) for q in self.questions)
        if (
            self.scoped_rows
            != self.assessed_rows + self.unsupported_rows + self.unassessed_rows
            or self.anchor_rows > self.assessed_rows
            or self.invalid_anchors > self.anchor_rows
            or self.ambiguous_groups > self.anchor_rows
            or keys != tuple(sorted(set(keys)))
            or (self.scope_gap and self.questions)
            or self.incomplete
            != bool(
                self.scope_gap
                or self.unassessed_rows
                or self.ambiguous_groups
                or self.invalid_anchors
            )
        ):
            raise ValueError("invalid_capability_accounting")
        anchors, targets, bindings = set(), set(), {}
        object_paths = {}
        for q in self.questions:
            if type(q) is not CapabilityQuestion:
                raise ValueError("invalid_capability_question")
            q = CapabilityQuestion(**dict(q))
            anchors.add(q.anchor_occurrence_id)
            targets.add(q.target_occurrence_id)
            for ref, message in (
                (q.anchor_occurrence_id, q.anchor_response_id),
                (q.target_occurrence_id, q.target_response_id),
            ):
                if bindings.setdefault(ref, message) != message:
                    raise ValueError("invalid_capability_binding")
            for ref, path in (
                (q.anchor_occurrence_id, q.anchor_object_path),
                (q.target_occurrence_id, q.target_object_path),
            ):
                if object_paths.setdefault(ref, path) != path:
                    raise ValueError("invalid_capability_binding")
            if q.id != _question_id(
                self.acceptance,
                q.anchor_occurrence_id,
                q.target_occurrence_id,
                q.kind,
                q.anchor_object_path,
                q.target_object_path,
                q.relation,
            ):
                raise ValueError("invalid_capability_id")
        if (
            anchors & targets
            or len(anchors) > self.anchor_rows
            or len(targets) > self.assessed_rows - self.anchor_rows
            or len(set(bindings.values())) != len(bindings)
        ):
            raise ValueError("invalid_capability_binding")
        return self


def _resource(root, id_key):
    namespace = _identifier(root.get("resource_type"))
    value = _identifier(root.get(id_key))
    if namespace is None or namespace[0] != "string" or value is None:
        return None
    return namespace, value


def _function_map(root):
    fields = {
        k[4:]: (v, i) for i, (k, v) in enumerate(root.items()) if k.startswith("can_")
    }
    role = _identifier(root.get("role"))
    if (
        role is None
        or role[0] != "string"
        or not 1 <= len(fields) <= MAX_FIELDS
        or any(
            not _TOKEN.fullmatch(k) or type(v) is not bool
            for k, (v, _) in fields.items()
        )
    ):
        return None
    return (role, tuple(sorted((k, v) for k, (v, _) in fields.items()))), fields


def _permission_map(root):
    fields = root.get("permissions")
    role = _identifier(root.get("role")) if "role" in root else None
    if (
        ("role" in root and (role is None or role[0] != "string"))
        or type(fields) is not dict
        or not 1 <= len(fields) <= MAX_FIELDS
        or any(
            not _TOKEN.fullmatch(k) or type(v) is not bool for k, v in fields.items()
        )
        or set(root) - {"permissions", "role", "ok", "success", "error", "errors"}
    ):
        return None
    return (role, tuple(sorted(fields.items()))), {
        k: (v, i) for i, (k, v) in enumerate(fields.items())
    }


def _property_map(root):
    fields = root.get("property_permissions")
    if (
        type(fields) is not dict
        or not 1 <= len(fields) <= MAX_FIELDS
        or any(
            k in _RESERVED or _identifier(k) is None or type(v) is not bool
            for k, v in fields.items()
        )
    ):
        return None
    return tuple(sorted(fields.items())), {
        k: (v, i) for i, (k, v) in enumerate(fields.items())
    }


def _eligible_value(value):
    # A null or empty projection need not disclose a protected value.
    return value is not None and not (type(value) in (str, list, dict) and not value)


def _capabilities_from_frames(prepared):
    """Bounded exact-key grouping; no inferred relation from similar names."""
    anchors, targets = defaultdict(list), []
    blocked_property_contexts = set()
    invalid = anchor_rows = 0
    for frame in _semantic_frames(prepared):
        root = frame.root
        property_anchor = "property_permissions" in root
        legacy_function = "role" in root and any(k.startswith("can_") for k in root)
        permission_anchor = "permissions" in root
        function_anchor = legacy_function or permission_anchor
        if property_anchor:
            anchor_rows += 1
            resource = _resource(root, "resource_id")
            result = _property_map(root)
            if (
                function_anchor
                or "id" in root
                or "operation" in root
                or resource is None
            ):
                blocked_property_contexts.add(frame.key)
                if function_anchor:
                    anchors["function_policy", frame.key].append((None, frame))
                invalid += 1
                continue
            if result is None:
                invalid += 1
            anchors["property_policy", frame.key, resource].append((result, frame))
        elif function_anchor:
            anchor_rows += 1
            result = None
            if permission_anchor and not legacy_function:
                result = _permission_map(root)
            elif not permission_anchor and "operation" not in root and "id" not in root:
                result = _function_map(root)
            if result is None:
                invalid += 1
            anchors["function_policy", frame.key].append((result, frame))
        else:
            targets.append(frame)

    selected = {}
    ambiguous = 0
    for key, candidates in anchors.items():
        signatures = {a[0][0] if a[0] is not None else None for a in candidates}
        if (
            len(signatures) != 1
            or None in signatures
            or (key[0] == "property_policy" and key[1] in blocked_property_contexts)
        ):
            ambiguous += 1
            continue
        selected[key] = min(candidates, key=lambda a: (a[1].bounds[1], a[1].ref))
    questions = []
    if not prepared.scope_gap:
        for target in targets:
            root = target.root
            ordinals = {k: i for i, k in enumerate(root)}
            operation = root.get("operation")
            options = []
            if (
                type(operation) is str
                and _TOKEN.fullmatch(operation)
                and root.get("enabled") is True
            ):
                options.append(
                    ("function_policy", ("function_policy", target.key), operation)
                )
            resource = _resource(root, "id")
            if resource is not None and "resource_id" not in root:
                options.append(
                    ("property_policy", ("property_policy", target.key, resource), None)
                )
            for kind, key, op in options:
                match = selected.get(key)
                if match is None:
                    continue
                (signature, fields), anchor = match
                if anchor.bounds[1] >= target.bounds[0]:
                    continue
                if kind == "function_policy":
                    if "role" in root and _identifier(root["role"]) != signature[0]:
                        continue
                    entry = fields.get(op)
                    if entry is None or entry[0] is not False:
                        continue
                    pairs = ((entry[1], ordinals["operation"]),)
                    relation = (
                        "false_permission_enabled_operation"
                        if "permissions" in anchor.root
                        else "false_capability_enabled_operation"
                    )
                else:
                    pairs = tuple(
                        sorted(
                            (i, ordinals[name])
                            for name, (allowed, i) in fields.items()
                            if allowed is False
                            and name in root
                            and _eligible_value(root[name])
                        )
                    )
                    if not pairs:
                        continue
                    relation = "false_property_visibility_present"
                questions.append(
                    CapabilityQuestion(
                        id=_question_id(
                            prepared.acceptance,
                            anchor.ref,
                            target.ref,
                            kind,
                            anchor.object_path,
                            target.object_path,
                            relation,
                        ),
                        anchor_occurrence_id=anchor.ref,
                        anchor_response_id=anchor.message,
                        target_occurrence_id=target.ref,
                        target_response_id=target.message,
                        kind=kind,
                        relation=relation,
                        context_hint=target.hint,
                        field_pairs=pairs,
                        anchor_object_path=anchor.object_path,
                        target_object_path=target.object_path,
                    )
                )
    return CapabilityReport(
        acceptance=prepared.acceptance,
        scoped_rows=prepared.scoped_rows,
        assessed_rows=prepared.assessed,
        unsupported_rows=prepared.unsupported,
        unassessed_rows=prepared.unassessed,
        scope_gap=prepared.scope_gap,
        anchor_rows=anchor_rows,
        ambiguous_groups=ambiguous,
        invalid_anchors=invalid,
        questions=tuple(
            sorted(questions, key=lambda q: (q.target_occurrence_id, q.kind))
        ),
        incomplete=bool(
            prepared.scope_gap or prepared.unassessed or ambiguous or invalid
        ),
    )
