"""Offline research queue; ordering estimates review effort, not security risk."""

from collections import defaultdict
from typing import Annotated, Literal

from pydantic import Field, model_validator

from srf.core.models import Digest, DomainModel, identity
from srf.integrations.http.models import ImportResult
from srf.knowledge.scope_import import AcceptedScope
from srf.knowledge.scope_models import ScopeManifest

from .discovery_context import prepare_discovery_context
from .review_discovery import discover_review_leads
from .review_lead_models import MAX_LEADS, OpenQuestion, ReviewDiscoveryReport


class ReviewTask(DomainModel):
    id: Digest
    occurrence_ids: Annotated[tuple[Digest, ...], Field(min_length=1, max_length=2)]
    lead_ids: Annotated[tuple[Digest, ...], Field(min_length=1, max_length=MAX_LEADS)]
    open_questions: Annotated[
        tuple[OpenQuestion, ...], Field(min_length=3, max_length=9)
    ]
    context_truncated: bool
    state: Literal["REVIEW_ONLY"] = "REVIEW_ONLY"


def _order(task):
    return (
        task.context_truncated,
        len(task.occurrence_ids),
        len(task.open_questions),
        task.occurrence_ids,
        task.id,
    )


def _tasks(discovery):
    groups = defaultdict(list)
    for lead in discovery.leads:
        groups[lead.occurrence_ids].append(lead)
    tasks = []
    binding = discovery.acceptance
    for refs, leads in groups.items():
        ids = tuple(sorted(lead.id for lead in leads))
        tasks.append(
            ReviewTask(
                id=identity(
                    "review-task",
                    binding.case_digest,
                    binding.receipt_id,
                    binding.blob_id,
                    binding.snapshot_digest,
                    binding.scope_digest,
                    *refs,
                    "leads",
                    *ids,
                ),
                occurrence_ids=refs,
                lead_ids=ids,
                open_questions=tuple(
                    sorted({q for lead in leads for q in lead.open_questions})
                ),
                context_truncated=any(lead.omitted_related > 0 for lead in leads),
            )
        )
    return tuple(sorted(tasks, key=_order))


class ReviewQueue(DomainModel):
    schema_version: Literal["review-queue.v1"] = "review-queue.v1"
    ordering: Literal["local_review_effort"] = "local_review_effort"
    discovery: ReviewDiscoveryReport
    tasks: Annotated[tuple[ReviewTask, ...], Field(max_length=MAX_LEADS)]

    @model_validator(mode="after")
    def consistent_projection(self):
        if self.tasks != _tasks(self.discovery):
            raise ValueError("invalid_review_queue")
        return self


def build_review_queue(
    source: ImportResult, *, manifest: ScopeManifest, acceptance: AcceptedScope
) -> ReviewQueue:
    """Run one scoped discovery pass and group leads without discarding any.

    Sort by local context truncation, occurrence count, question count and
    stable IDs. This is a fixed workflow heuristic, not confidence or severity.
    Global incompleteness remains visible in the embedded discovery report.
    No source authentication, dispatch or finding promotion is performed.
    """
    context = prepare_discovery_context(
        source, manifest=manifest, acceptance=acceptance
    )
    return _queue_from_context(context)


def _queue_from_context(context):
    discovery = discover_review_leads(context)
    return ReviewQueue(discovery=discovery, tasks=_tasks(discovery))
