"""Opt-in companion to the existing review queue; no lead promotion."""

from typing import Annotated, Literal

from pydantic import Field, model_validator

from srf.core.models import DomainModel
from srf.integrations.http.models import ImportResult
from srf.knowledge.scope_import import AcceptedScope
from srf.knowledge.scope_models import ScopeManifest

from .resource_shape_context import prepare_resource_shape_context
from .resource_shape_detection import discover_resource_shapes
from .resource_shape_models import ResourceShapeReport
from .review_queue import ReviewQueue, build_review_queue


def _coverage(queue, shapes):
    baseline = {ref for task in queue.tasks for ref in task.occurrence_ids}
    structural = {item.occurrence_id for item in shapes.observations}
    return len(baseline), len(structural), len(structural - baseline)


class StructuralReview(DomainModel):
    schema_version: Literal["structural-review.v1"] = "structural-review.v1"
    queue: ReviewQueue
    shapes: ResourceShapeReport
    baseline_occurrences: Annotated[int, Field(ge=0)]
    structural_occurrences: Annotated[int, Field(ge=0)]
    additional_occurrences: Annotated[int, Field(ge=0)]
    incomplete: bool

    @model_validator(mode="after")
    def consistent(self):
        if self.queue.discovery.acceptance != self.shapes.acceptance:
            raise ValueError("review_binding_mismatch")
        if (
            self.baseline_occurrences,
            self.structural_occurrences,
            self.additional_occurrences,
        ) != _coverage(self.queue, self.shapes):
            raise ValueError("invalid_review_coverage")
        if self.incomplete != (
            self.queue.discovery.incomplete or self.shapes.incomplete
        ):
            raise ValueError("invalid_review_completeness")
        return self


def build_structural_review(
    source: ImportResult, *, manifest: ScopeManifest, acceptance: AcceptedScope
) -> StructuralReview:
    """Combine review reports without changing the existing queue schema.

    Structural observations remain separate from leads, native verification
    rules and findings. Occurrence counts measure workload coverage only.
    The existing pipeline runs once; structural preparation has its own bounds.
    """
    context = prepare_resource_shape_context(
        source, manifest=manifest, acceptance=acceptance
    )
    shapes = discover_resource_shapes(context)
    queue = build_review_queue(source, manifest=manifest, acceptance=acceptance)
    return _assemble_structural_review(queue, shapes)


def _assemble_structural_review(queue, shapes):
    baseline, structural, additional = _coverage(queue, shapes)
    return StructuralReview(
        queue=queue,
        shapes=shapes,
        baseline_occurrences=baseline,
        structural_occurrences=structural,
        additional_occurrences=additional,
        incomplete=queue.discovery.incomplete or shapes.incomplete,
    )
