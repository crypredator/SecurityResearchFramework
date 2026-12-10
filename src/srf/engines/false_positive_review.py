"""Review disposition over fresh conditional native evaluation.

This is a fixed workflow policy, not a new detector or independent proof.
No scenario is discarded and no caller-provided report grants authority.
"""

from typing import Annotated, Literal

from pydantic import Field, field_validator, model_validator

from srf.core.models import Digest, DomainModel
from srf.integrations.http.models import ImportResult
from srf.knowledge.scope_import import AcceptedScope
from srf.knowledge.scope_models import ScopeManifest

from .context_reasoning import (
    MAX_SCENARIOS,
    ContextReasoningReport,
    ReasoningScenario,
    reason_over_contexts,
)
from .scoped_reasoning import ReasoningSelection

Action = Literal[
    "CHECK_SCOPE_OR_SELECTION",
    "OBTAIN_OR_REVIEW_POLICY_CONTEXT",
    "RECONCILE_CONTEXT_BINDING",
    "CHECK_CAPTURE_COVERAGE",
    "REVIEW_NATIVE_DEPENDENCY",
    "REVIEW_INPUT_OR_CONFIGURATION",
    "REVIEW_CONDITIONAL_SUPPORT",
    "REVIEW_CONDITIONAL_REFUTATION",
]
Disposition = Literal[
    "BLOCKED",
    "HOLD_UNRESOLVED",
    "HOLD_CONFLICTING_CONTEXT_OUTCOMES",
    "HOLD_CONDITIONAL_SUPPORT",
    "CONDITIONAL_REFUTATION_ONLY",
]
Explanation = Literal[
    "owner_authorized",
    "role_authorized",
    "projection_consistent",
    "attested_effect_consistent",
    "attested_projection_consistent",
]


class ScenarioReview(DomainModel):
    submitted_context_digest: Digest | None
    action: Action
    conditional_refutation: Explanation | None = None

    @model_validator(mode="after")
    def consistent(self):
        if (self.conditional_refutation is not None) != (
            self.action == "REVIEW_CONDITIONAL_REFUTATION"
        ):
            raise ValueError("invalid_refutation_action")
        return self


def _action(row):
    if row.status == "blocked":
        return "CHECK_SCOPE_OR_SELECTION"
    if row.status == "context_required":
        return "OBTAIN_OR_REVIEW_POLICY_CONTEXT"
    if row.status == "refuted":
        return "REVIEW_CONDITIONAL_REFUTATION"
    if row.status == "evidence_satisfied":
        return "REVIEW_CONDITIONAL_SUPPORT"
    if row.diagnostic in (
        "scope_mismatch",
        "projection_context_mismatch",
        "record_context_mismatch",
        "provenance_conflict",
        "context_unaccepted",
    ):
        return "RECONCILE_CONTEXT_BINDING"
    if row.diagnostic in (
        "coverage_missing",
        "delivery_unproven",
        "incomplete_capture",
        "sensitive_evidence_unproven",
        "limit_reached",
    ):
        return "CHECK_CAPTURE_COVERAGE"
    if row.diagnostic in ("native_proof_unavailable", "dependency_error"):
        return "REVIEW_NATIVE_DEPENDENCY"
    return "REVIEW_INPUT_OR_CONFIGURATION"


def _reviews(reasoning):
    return tuple(
        ScenarioReview(
            submitted_context_digest=row.submitted_context_digest,
            action=_action(row),
            conditional_refutation=row.diagnostic if row.status == "refuted" else None,
        )
        for row in reasoning.outcomes
    )


_DISPOSITIONS = {
    "BLOCKED": "BLOCKED",
    "UNRESOLVED": "HOLD_UNRESOLVED",
    "CONTEXT_DEPENDENT": "HOLD_CONFLICTING_CONTEXT_OUTCOMES",
    "CONDITIONAL_SUPPORT": "HOLD_CONDITIONAL_SUPPORT",
    "CONDITIONAL_REFUTATION": "CONDITIONAL_REFUTATION_ONLY",
}


class FalsePositiveReview(DomainModel):
    schema_version: Literal["false-positive-review.v1"] = "false-positive-review.v1"
    reasoning: ContextReasoningReport
    disposition: Disposition
    scenarios: Annotated[
        tuple[ScenarioReview, ...], Field(min_length=1, max_length=MAX_SCENARIOS)
    ]
    confirmation_allowed: Literal[False] = False
    global_suppression_allowed: Literal[False] = False

    @field_validator(
        "confirmation_allowed", "global_suppression_allowed", mode="before"
    )
    @classmethod
    def exact_false(cls, value):
        if value is not False:
            raise ValueError("invalid_authority_flag")
        return value

    @model_validator(mode="after")
    def consistent(self):
        if self.disposition != _DISPOSITIONS[
            self.reasoning.conclusion
        ] or self.scenarios != _reviews(self.reasoning):
            raise ValueError("invalid_review_projection")
        return self


def review_false_positives(
    source: ImportResult,
    *,
    raw: bytes,
    manifest: ScopeManifest,
    acceptance: AcceptedScope,
    selection: ReasoningSelection,
    scenarios: tuple[ReasoningScenario, ...] = (ReasoningScenario(),),
) -> FalsePositiveReview:
    """Recompute conditional evidence and return an explicit review disposition.

    Native negative controls are conditional refutations, not evidence that
    every alternative is independently excluded. Even unanimous positive
    outcomes remain on hold. Missing and conflicting results stay visible.
    """
    reasoning = reason_over_contexts(
        source,
        raw=raw,
        manifest=manifest,
        acceptance=acceptance,
        selection=selection,
        scenarios=scenarios,
    )
    return FalsePositiveReview(
        reasoning=reasoning,
        disposition=_DISPOSITIONS[reasoning.conclusion],
        scenarios=_reviews(reasoning),
    )
