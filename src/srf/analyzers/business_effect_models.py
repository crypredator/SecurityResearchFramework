"""Closed metadata-only C2 result models; no backend effect inference."""

from typing import Annotated, Literal

from pydantic import Field, field_validator, model_validator

from srf.core.models import Digest, DomainModel, identity

from .business_effect_context import MAX_ROWS, BusinessEffectContext

Outcome = Literal["different_snapshot_values", "equal_snapshot_values", "abstained"]
Reason = Literal[
    "ordered_adjacent_snapshots",
    "capture_scope_gap",
    "unknown_order",
    "overlapping_intervals",
    "missing_neighbor",
    "barrier_neighbor",
    "unavailable_snapshot",
]
Count = Annotated[int, Field(ge=0, le=MAX_ROWS)]


def effect_evaluation_id(
    acceptance, operation_id, before_id, after_id, outcome, reason
):
    return identity(
        "business-effect-evaluation-v1",
        acceptance.receipt_id,
        acceptance.snapshot_digest,
        acceptance.scope_digest,
        operation_id,
        before_id or "",
        after_id or "",
        outcome,
        reason,
    )


class BusinessEffectEvaluation(DomainModel):
    id: Digest
    operation_id: Digest
    before_id: Digest | None = None
    after_id: Digest | None = None
    outcome: Outcome
    reason: Reason
    state: Literal["REVIEW_ONLY"] = "REVIEW_ONLY"
    questions: tuple[
        Literal["resource_and_subject_identity"],
        Literal["cache_or_projection_difference"],
        Literal["concurrent_or_unobserved_operations"],
        Literal["asynchronous_processing"],
        Literal["business_policy_and_backend_effect"],
    ] = (
        "resource_and_subject_identity",
        "cache_or_projection_difference",
        "concurrent_or_unobserved_operations",
        "asynchronous_processing",
        "business_policy_and_backend_effect",
    )

    @model_validator(mode="after")
    def consistent(self):
        if self.outcome == "abstained":
            if (
                self.before_id is not None
                or self.after_id is not None
                or self.reason == "ordered_adjacent_snapshots"
            ):
                raise ValueError("invalid_effect_abstention")
        elif (
            self.reason != "ordered_adjacent_snapshots"
            or self.before_id is None
            or self.after_id is None
            or len({self.operation_id, self.before_id, self.after_id}) != 3
        ):
            raise ValueError("invalid_effect_evidence")
        return self


class BusinessEffectReport(DomainModel):
    schema_version: Literal["business-effect-report.v1"] = "business-effect-report.v1"
    context: BusinessEffectContext
    evaluations: Annotated[
        tuple[BusinessEffectEvaluation, ...], Field(max_length=MAX_ROWS)
    ]
    mutation_rows: Count
    different_rows: Count
    equal_rows: Count
    abstained_rows: Count
    incomplete: bool
    backend_effect_verified: Literal[False] = False
    resource_identity_verified: Literal[False] = False
    causality_verified: Literal[False] = False
    authorization_verified: Literal[False] = False
    evidence_provenance_verified: Literal[False] = False
    invariant_violation_verified: Literal[False] = False
    finding_created: Literal[False] = False
    dispatch_enabled: Literal[False] = False

    @field_validator(
        "backend_effect_verified",
        "resource_identity_verified",
        "causality_verified",
        "authorization_verified",
        "evidence_provenance_verified",
        "invariant_violation_verified",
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
        rows = {r.occurrence_id: r for r in self.context.rows}
        mutations = tuple(
            r.occurrence_id for r in self.context.rows if r.role == "mutation_response"
        )
        if tuple(e.operation_id for e in self.evaluations) != mutations:
            raise ValueError("invalid_effect_membership")
        counts = tuple(
            sum(e.outcome == kind for e in self.evaluations)
            for kind in (
                "different_snapshot_values",
                "equal_snapshot_values",
                "abstained",
            )
        )
        if (
            self.mutation_rows != len(mutations)
            or counts != (self.different_rows, self.equal_rows, self.abstained_rows)
            or self.incomplete != bool(self.context.incomplete or self.abstained_rows)
        ):
            raise ValueError("invalid_effect_accounting")
        for item in self.evaluations:
            if item.id != effect_evaluation_id(
                self.context.acceptance,
                item.operation_id,
                item.before_id,
                item.after_id,
                item.outcome,
                item.reason,
            ):
                raise ValueError("invalid_effect_evaluation_id")
            if item.outcome == "abstained":
                continue
            before, operation, after = (
                rows.get(item.before_id),
                rows[item.operation_id],
                rows.get(item.after_id),
            )
            if (
                before is None
                or after is None
                or before.role != "read_snapshot"
                or after.role != "read_snapshot"
                or before.snapshot != "available"
                or after.snapshot != "available"
                or not before.target_group_id
                == operation.target_group_id
                == after.target_group_id
                or any(r.exporter_bounds_us is None for r in (before, operation, after))
            ):
                raise ValueError("invalid_effect_evidence")
            if not (
                before.exporter_bounds_us[1] < operation.exporter_bounds_us[0]
                and operation.exporter_bounds_us[1] < after.exporter_bounds_us[0]
            ):
                raise ValueError("invalid_effect_order")
            expected = (
                "equal_snapshot_values"
                if before.state_group_id == after.state_group_id
                else "different_snapshot_values"
            )
            if item.outcome != expected:
                raise ValueError("invalid_effect_outcome")
        return self
