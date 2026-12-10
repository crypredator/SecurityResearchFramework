"""Occurrence-level review inventory and explicit incremental workload budget."""

from collections import defaultdict
from typing import Annotated, Literal

from pydantic import Field, field_validator, model_validator

from srf.core.models import Digest, DomainModel
from srf.integrations.http.models import ImportResult
from srf.knowledge.scope_import import AcceptedScope, classify_import_scope
from srf.knowledge.scope_models import ScopeManifest

from .business_data_classification import analyze_business_data
from .business_data_models import BusinessDataReport
from .structural_review import StructuralReview, build_structural_review

MAX_ROWS = 2048
MAX_EXTRA = 512
Budget = Annotated[int, Field(ge=0, le=MAX_EXTRA)]


class ContextualReviewError(ValueError):
    """Fixed diagnostic for invalid local review input."""


class ContextualReviewRow(DomainModel):
    occurrence_id: Digest
    task_ids: Annotated[tuple[Digest, ...], Field(max_length=512)]
    structural_id: Digest | None
    business_id: Digest | None
    disposition: Literal["EXISTING_REVIEW", "OPTIONAL_REVIEW", "INVENTORY_ONLY"]

    @model_validator(mode="after")
    def consistent(self):
        if self.task_ids != tuple(sorted(set(self.task_ids))):
            raise ValueError("invalid_task_membership")
        prior = bool(self.task_ids or self.structural_id is not None)
        if prior != (self.disposition == "EXISTING_REVIEW"):
            raise ValueError("invalid_review_disposition")
        if not prior and self.business_id is None:
            raise ValueError("empty_review_row")
        return self


def _project(prior, business, budget):
    task_ids = defaultdict(set)
    for task in prior.queue.tasks:
        for ref in task.occurrence_ids:
            task_ids[ref].add(task.id)
    shapes = {o.occurrence_id: o.id for o in prior.shapes.observations}
    data = {o.occurrence_id: o.id for o in business.observations}
    existing = set(task_ids) | set(shapes)
    additional = sorted(set(data) - existing)
    selected = set(additional[:budget])
    return tuple(
        ContextualReviewRow(
            occurrence_id=ref,
            task_ids=tuple(sorted(task_ids.get(ref, ()))),
            structural_id=shapes.get(ref),
            business_id=data.get(ref),
            disposition=(
                "EXISTING_REVIEW"
                if ref in existing
                else "OPTIONAL_REVIEW"
                if ref in selected
                else "INVENTORY_ONLY"
            ),
        )
        for ref in sorted(existing | set(data))
    )


class ContextualReview(DomainModel):
    schema_version: Literal["contextual-review.b2a.v1"] = "contextual-review.b2a.v1"
    prior: StructuralReview
    business: BusinessDataReport
    extra_budget: Budget
    ordering: Literal["occurrence_id_not_risk"] = "occurrence_id_not_risk"
    rows: Annotated[tuple[ContextualReviewRow, ...], Field(max_length=MAX_ROWS)]
    existing_count: Annotated[int, Field(ge=0, le=MAX_ROWS)]
    optional_count: Annotated[int, Field(ge=0, le=MAX_EXTRA)]
    inventory_count: Annotated[int, Field(ge=0, le=MAX_EXTRA)]
    incomplete: bool
    risk_ranked: Literal[False] = False
    finding_created: Literal[False] = False
    authorization_verified: Literal[False] = False
    dispatch_enabled: Literal[False] = False

    @field_validator(
        "risk_ranked",
        "finding_created",
        "authorization_verified",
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
        if self.prior.shapes.acceptance != self.business.acceptance:
            raise ValueError("contextual_binding_mismatch")
        if self.rows != _project(self.prior, self.business, self.extra_budget):
            raise ValueError("invalid_contextual_projection")
        counts = tuple(
            sum(row.disposition == state for row in self.rows)
            for state in ("EXISTING_REVIEW", "OPTIONAL_REVIEW", "INVENTORY_ONLY")
        )
        if counts != (self.existing_count, self.optional_count, self.inventory_count):
            raise ValueError("invalid_contextual_counts")
        if self.incomplete != (self.prior.incomplete or self.business.incomplete):
            raise ValueError("invalid_contextual_completeness")
        return self


def build_contextual_review(
    source: ImportResult,
    *,
    manifest: ScopeManifest,
    acceptance: AcceptedScope,
    extra_budget: int = 0,
) -> ContextualReview:
    """Preserve prior tasks and all retained B1 observations; no risk ranking."""
    if type(extra_budget) is not int or not 0 <= extra_budget <= MAX_EXTRA:
        raise ContextualReviewError("invalid_review_budget")
    scope = classify_import_scope(manifest, source, acceptance)
    prior = build_structural_review(source, manifest=manifest, acceptance=acceptance)
    business = analyze_business_data(source, manifest=manifest, acceptance=acceptance)
    return _assemble_contextual_review(source, scope, prior, business, extra_budget)


def _assemble_contextual_review(source, scope, prior, business, extra_budget):
    allowed = {
        r.occurrence_id: r.request_message_id
        for r in scope.exchanges
        if r.request.status == "IN_SCOPE"
    }
    if (
        prior.shapes.acceptance != scope.acceptance
        or business.acceptance != scope.acceptance
    ):
        raise ContextualReviewError("contextual_binding_mismatch")
    exchanges = {e.occurrence_id: e for e in source.exchanges}
    rows = _project(prior, business, extra_budget)
    if any(row.occurrence_id not in allowed for row in rows):
        raise ContextualReviewError("contextual_scope_mismatch")
    for item in (*prior.shapes.observations, *business.observations):
        exchange = exchanges[item.occurrence_id]
        responses = tuple(
            m.core.id for m in exchange.messages if m.core.direction == "response"
        )
        if item.request_message_id != allowed[item.occurrence_id] or responses != (
            item.response_message_id,
        ):
            raise ContextualReviewError("contextual_message_mismatch")
    return ContextualReview(
        prior=prior,
        business=business,
        extra_budget=extra_budget,
        rows=rows,
        existing_count=sum(r.disposition == "EXISTING_REVIEW" for r in rows),
        optional_count=sum(r.disposition == "OPTIONAL_REVIEW" for r in rows),
        inventory_count=sum(r.disposition == "INVENTORY_ONLY" for r in rows),
        incomplete=prior.incomplete or business.incomplete,
    )
