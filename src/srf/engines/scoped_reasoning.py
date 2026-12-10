"""Explicit registry/scope bridge to existing offline native evaluation.

No independent policy inference, source authentication or confirmation.
"""

import hashlib
from typing import Annotated, Literal

from pydantic import Field, field_validator, model_validator

from srf.core.models import Digest, DomainModel
from srf.integrations.http.models import ImportResult
from srf.knowledge.rule_registry import (
    Revision,
    RuleId,
    RuleRegistry,
    descriptor_digest,
)
from srf.knowledge.scope_import import AcceptedScope, classify_import_scope
from srf.knowledge.scope_models import ScopeManifest

from ._decision_models import AcceptedContext
from .guided_verification import GuidedResult, evaluate_guided


class ReasoningError(ValueError):
    """Fixed diagnostic only."""


class ReasoningSelection(DomainModel):
    rule_id: RuleId
    revision: Revision
    descriptor_digest: Digest
    positions: Annotated[tuple[int, ...], Field(min_length=1, max_length=2)]
    member_ordinals: Annotated[tuple[int, ...], Field(max_length=2)] = ()

    @field_validator("positions", "member_ordinals")
    @classmethod
    def exact_unique_indices(cls, value):
        if any(type(x) is not int or not 0 <= x <= 2**31 - 1 for x in value):
            raise ValueError("invalid_index")
        if len(set(value)) != len(value):
            raise ValueError("duplicate_index")
        return value


class ScopedEvaluation(DomainModel):
    schema_version: Literal["scoped-evaluation.v1"] = "scoped-evaluation.v1"
    acceptance: AcceptedScope
    selection: ReasoningSelection
    occurrence_ids: Annotated[tuple[Digest, ...], Field(max_length=2)] = ()
    gate: Literal[
        "INCOMPLETE_IMPORT",
        "SCOPE_NOT_FULLY_MATCHED",
        "SELECTION_MISMATCH",
        "NATIVE_EVALUATION",
    ]
    native_result: GuidedResult | None = None
    submitted_context_digest: Digest | None = None
    authorization_verified: Literal[False] = False
    source_bytes_verified: Literal[False] = False
    semantic_assertions_independently_verified: Literal[False] = False
    confirmed_finding_created: Literal[False] = False
    active_requests_enabled: Literal[False] = False

    @field_validator(
        "authorization_verified",
        "source_bytes_verified",
        "semantic_assertions_independently_verified",
        "confirmed_finding_created",
        "active_requests_enabled",
        mode="before",
    )
    @classmethod
    def exact_false(cls, value):
        if value is not False:
            raise ValueError("invalid_authority_flag")
        return value

    @model_validator(mode="after")
    def consistent(self):
        if (self.gate == "NATIVE_EVALUATION") != (self.native_result is not None):
            raise ValueError("inconsistent_gate")
        if self.native_result is None and (
            self.occurrence_ids or self.submitted_context_digest
        ):
            raise ValueError("unexpected_native_binding")
        if self.native_result is not None and (
            self.native_result.rule != self.selection.rule_id
            or type(self.native_result.confirmed_count) is not int
            or self.native_result.confirmed_count != 0
            or len(self.occurrence_ids) != len(self.selection.positions)
        ):
            raise ValueError("inconsistent_native_result")
        return self


def _selection(value):
    invalid = False
    try:
        if (
            type(value) is not ReasoningSelection
            or value.__dict__.keys() != ReasoningSelection.model_fields.keys()
            or value.__pydantic_extra__ is not None
            or type(value.rule_id) is not str
            or len(value.rule_id) > 96
            or type(value.revision) is not int
            or type(value.descriptor_digest) is not str
            or len(value.descriptor_digest) != 64
            or any(
                type(xs) is not tuple
                or len(xs) > 2
                or any(type(x) is not int or not 0 <= x <= 2**31 - 1 for x in xs)
                for xs in (value.positions, value.member_ordinals)
            )
        ):
            raise ValueError("invalid_selection")
        selected = ReasoningSelection(**dict(value))
    except (ValueError, TypeError, AttributeError):
        invalid = True
    if invalid:
        raise ReasoningError("invalid_selection")
    return selected


def evaluate_scoped(
    source: ImportResult,
    *,
    manifest: ScopeManifest,
    acceptance: AcceptedScope,
    selection: ReasoningSelection,
    context_bytes: bytes | None = None,
    accepted_context: AcceptedContext | None = None,
) -> ScopedEvaluation:
    """Evaluate one explicitly selected compiled rule, never assess a finding.

    Whole observed-request scope is required because native transitive input
    dependencies are not fully isolated. Redirect targets are not verified
    requests. The existing native engine owns semantic fixture evaluation.
    """
    selected = _selection(selection)
    record = RuleRegistry().lookup(selected.rule_id, selected.revision)
    if (
        record is None
        or record.digest != selected.descriptor_digest
        or descriptor_digest(record.descriptor) != record.digest
        or record.review != "reviewed_builtin"
        or record.provenance != "compiled_native_catalog"
        or record.descriptor.capability != "existing_evidence_gate"
        or record.native_rule_id != selected.rule_id
        or record.dispatch_enabled is not False
    ):
        raise ReasoningError("untrusted_rule")
    scope = classify_import_scope(manifest, source, acceptance)
    common = dict(acceptance=scope.acceptance, selection=selected)
    if not scope.import_complete:
        return ScopedEvaluation(**common, gate="INCOMPLETE_IMPORT")
    if not scope.exchanges or not scope.all_observed_requests_match:
        return ScopedEvaluation(**common, gate="SCOPE_NOT_FULLY_MATCHED")
    if len(selected.positions) != record.descriptor.exchange_count or any(
        i >= len(source.exchanges) for i in selected.positions
    ):
        return ScopedEvaluation(**common, gate="SELECTION_MISMATCH")
    refs = tuple(source.exchanges[i].occurrence_id for i in selected.positions)
    result = evaluate_guided(
        source,
        rule=selected.rule_id,
        positions=selected.positions,
        member_ordinals=selected.member_ordinals,
        context_bytes=context_bytes,
        accepted_context=accepted_context,
    )
    if (
        type(result) is not GuidedResult
        or result.rule != selected.rule_id
        or type(result.confirmed_count) is not int
        or result.confirmed_count != 0
    ):
        raise ReasoningError("invalid_native_result")
    return ScopedEvaluation(
        **common,
        occurrence_ids=refs,
        gate="NATIVE_EVALUATION",
        native_result=result,
        submitted_context_digest=(
            hashlib.sha256(context_bytes).hexdigest()
            if type(context_bytes) is bytes and 0 < len(context_bytes) <= 16384
            else None
        ),
    )
