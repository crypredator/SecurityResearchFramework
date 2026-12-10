"""Opt-in B2b plan alongside the unchanged B2a review inventory."""

from typing import Literal

from pydantic import model_validator

from srf.core.models import DomainModel
from srf.integrations.http.models import ImportResult
from srf.knowledge.scope_import import AcceptedScope
from srf.knowledge.scope_models import ScopeManifest

from .contextual_review import ContextualReview, build_contextual_review
from .review_priority import prioritize_review
from .review_priority_context import _project_priority_context
from .review_priority_models import (
    MAX_PRIORITY_ROWS,
    ReviewPriorityError,
    ReviewPriorityPlan,
)


class PrioritizedReview(DomainModel):
    schema_version: Literal["prioritized-review.v1"] = "prioritized-review.v1"
    inventory: ContextualReview
    plan: ReviewPriorityPlan

    @model_validator(mode="after")
    def consistent(self):
        inv, ctx = self.inventory, self.plan.context
        if (
            inv.extra_budget != 0
            or inv.business.acceptance != ctx.acceptance
            or inv.incomplete != ctx.upstream_incomplete
        ):
            raise ValueError("invalid_priority_binding")
        membership = {r.occurrence_id: r for r in inv.rows}
        expected = tuple(
            (
                o.occurrence_id,
                o.id,
                o.request_message_id,
                o.response_message_id,
                o.category,
                membership[o.occurrence_id].disposition == "EXISTING_REVIEW",
            )
            for o in inv.business.observations
        )
        actual = tuple(
            (
                r.occurrence_id,
                r.business_id,
                r.request_message_id,
                r.response_message_id,
                r.category,
                r.existing_review,
            )
            for r in ctx.rows
        )
        if actual != expected:
            raise ValueError("invalid_priority_membership")
        return self


def build_prioritized_review(
    source: ImportResult,
    *,
    manifest: ScopeManifest,
    acceptance: AcceptedScope,
    extra_budget: int = 0,
) -> PrioritizedReview:
    """Preserve all original tasks and B1 inventory; plan optional review only."""
    if type(extra_budget) is not int or not 0 <= extra_budget <= MAX_PRIORITY_ROWS:
        raise ReviewPriorityError("invalid_priority_budget")
    inventory = build_contextual_review(
        source, manifest=manifest, acceptance=acceptance, extra_budget=0
    )
    context = _project_priority_context(source, inventory)
    plan = prioritize_review(context, budget=extra_budget)
    if plan.context != context or plan.budget != extra_budget:
        raise ReviewPriorityError("invalid_priority_plan_binding")
    return PrioritizedReview(inventory=inventory, plan=plan)
