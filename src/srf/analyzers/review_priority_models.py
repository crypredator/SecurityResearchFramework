"""Bounded review diversity plan; no security risk or identity inference."""

from typing import Annotated, Literal

from pydantic import Field, field_validator, model_validator

from srf.core.models import Digest, DomainModel
from srf.knowledge.scope_import import AcceptedScope

from .business_data_models import MAX_OBSERVATIONS, Category

MAX_PRIORITY_ROWS = MAX_OBSERVATIONS
PriorityBudget = Annotated[int, Field(ge=0, le=MAX_PRIORITY_ROWS)]


class ReviewPriorityError(ValueError):
    """Fixed diagnostic for invalid priority input."""


class ReviewPriorityRow(DomainModel):
    occurrence_id: Digest
    business_id: Digest
    request_message_id: Digest
    response_message_id: Digest
    target_group_id: Digest
    category: Category
    existing_review: bool

    @model_validator(mode="after")
    def consistent(self):
        if self.request_message_id == self.response_message_id:
            raise ValueError("invalid_priority_message")
        return self


class ReviewPriorityContext(DomainModel):
    schema_version: Literal["review-priority-context.v1"] = "review-priority-context.v1"
    acceptance: AcceptedScope
    rows: Annotated[tuple[ReviewPriorityRow, ...], Field(max_length=MAX_PRIORITY_ROWS)]
    upstream_incomplete: bool

    @model_validator(mode="after")
    def consistent(self):
        refs = tuple(r.occurrence_id for r in self.rows)
        groups = {}
        for row in self.rows:
            groups.setdefault(row.target_group_id, []).append(row.occurrence_id)
        if (
            refs != tuple(sorted(set(refs)))
            or len({r.business_id for r in self.rows}) != len(refs)
            or len(
                {
                    m
                    for r in self.rows
                    for m in (r.request_message_id, r.response_message_id)
                }
            )
            != 2 * len(refs)
            or any(group != min(members) for group, members in groups.items())
            or self.acceptance.analyst_accepted is not True
            or self.acceptance.authorization_verified is not False
        ):
            raise ValueError("invalid_priority_context")
        return self


class ReviewPrioritySelection(DomainModel):
    occurrence_id: Digest
    novel_target_category: bool
    novel_category: bool
    novel_target: bool
    prior_pair_count: Annotated[int, Field(ge=0, le=MAX_PRIORITY_ROWS)]
    prior_target_count: Annotated[int, Field(ge=0, le=MAX_PRIORITY_ROWS)]
    state: Literal["REVIEW_ONLY"] = "REVIEW_ONLY"

    @model_validator(mode="after")
    def consistent(self):
        if (
            self.novel_target_category != (self.prior_pair_count == 0)
            or self.novel_target != (self.prior_target_count == 0)
            or self.prior_pair_count > self.prior_target_count
            or (self.novel_category and not self.novel_target_category)
        ):
            raise ValueError("invalid_priority_reason")
        return self


class ReviewPriorityPlan(DomainModel):
    schema_version: Literal["review-priority-plan.v1"] = "review-priority-plan.v1"
    context: ReviewPriorityContext
    budget: PriorityBudget
    ordering: Literal["review_context_diversity_not_risk"] = (
        "review_context_diversity_not_risk"
    )
    selected: Annotated[
        tuple[ReviewPrioritySelection, ...], Field(max_length=MAX_PRIORITY_ROWS)
    ]
    deferred: Annotated[tuple[Digest, ...], Field(max_length=MAX_PRIORITY_ROWS)]
    incomplete: bool
    risk_ranked: Literal[False] = False
    sensitivity_verified: Literal[False] = False
    authorization_verified: Literal[False] = False
    evidence_provenance_verified: Literal[False] = False
    finding_created: Literal[False] = False
    dispatch_enabled: Literal[False] = False

    @field_validator(
        "risk_ranked",
        "sensitivity_verified",
        "authorization_verified",
        "evidence_provenance_verified",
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
        candidates = {
            r.occurrence_id for r in self.context.rows if not r.existing_review
        }
        picked = tuple(r.occurrence_id for r in self.selected)
        if (
            len(picked) != min(self.budget, len(candidates))
            or len(set(picked)) != len(picked)
            or not set(picked) <= candidates
            or self.deferred != tuple(sorted(candidates - set(picked)))
            or self.incomplete != self.context.upstream_incomplete
        ):
            raise ValueError("invalid_priority_plan")
        # Validate the recorded reason against actual previous coverage,
        # without implementing the greedy choice in the output model.
        rows = {r.occurrence_id: r for r in self.context.rows}
        pairs, targets, categories = {}, {}, set()
        for row in self.context.rows:
            if row.existing_review:
                key = (row.target_group_id, row.category)
                pairs[key] = pairs.get(key, 0) + 1
                targets[row.target_group_id] = targets.get(row.target_group_id, 0) + 1
                categories.add(row.category)
        for selection in self.selected:
            row = rows[selection.occurrence_id]
            key = (row.target_group_id, row.category)
            p, t = pairs.get(key, 0), targets.get(row.target_group_id, 0)
            if (
                selection.prior_pair_count != p
                or selection.prior_target_count != t
                or selection.novel_category != (row.category not in categories)
            ):
                raise ValueError("invalid_priority_reason")
            pairs[key] = p + 1
            targets[row.target_group_id] = t + 1
            categories.add(row.category)
        return self
