"""Consolidated scoped native and policy review, with no new proof gates."""

from typing import Literal

from pydantic import model_validator

from srf.core.models import DomainModel
from srf.integrations.http.models import ImportResult
from srf.knowledge.scope_import import AcceptedScope
from srf.knowledge.scope_models import ScopeManifest

from ._shared_application_analysis import _compose_application_bundle
from .application_reconstruction import _assemble_application
from .business_invariant_review import _project_business_invariants
from .capability_contrasts import _capabilities_from_frames
from .captured_link_inventory import _project_captured_links
from .extended_policy_review import (
    ExtendedPolicyReview,
    _assemble_extended_policy_review,
)
from .response_identity_contrasts import _identity_from_frames, _prepare_response_frames
from .review_queue import ReviewQueue
from .scoped_inventory_review import ScopedInventoryReview


class ResearchReview(DomainModel):
    schema_version: Literal["research-review.h12.v1"] = "research-review.h12.v1"
    queue: ReviewQueue
    policy: ExtendedPolicyReview
    inventory: ScopedInventoryReview
    incomplete: bool

    @model_validator(mode="after")
    def consistent(self):
        context = self.policy.base.context
        app = self.inventory.application
        if (
            not self.queue.discovery.acceptance
            == context.acceptance
            == app.graph.context.acceptance
        ):
            raise ValueError("invalid_research_review_binding")
        if tuple(
            (r.occurrence_id, r.request_message_id, r.method) for r in app.rows
        ) != tuple(
            (
                r.transport.occurrence_id,
                r.transport.request_message_id,
                r.transport.method,
            )
            for r in context.rows
        ):
            raise ValueError("invalid_research_review_membership")
        transport = {r.transport.occurrence_id: r.transport for r in context.rows}
        if any(
            r.occurrence_id not in transport
            or transport[r.occurrence_id].response_message_id != r.response_message_id
            for r in (
                *self.inventory.business.observations,
                *self.inventory.effects.context.rows,
                *self.inventory.references.links,
            )
        ):
            raise ValueError("invalid_research_review_membership")
        for q in (
            *self.inventory.response_identity.questions,
            *self.inventory.capabilities.questions,
        ):
            for ref, message in (
                (q.anchor_occurrence_id, q.anchor_response_id),
                (q.target_occurrence_id, q.target_response_id),
            ):
                r = transport.get(ref)
                if (
                    r is None
                    or r.response_message_id != message
                    or r.method != "GET"
                    or r.response_status != 200
                    or r.redirect_observed
                    or r.representation != "available"
                ):
                    raise ValueError("invalid_contrast_membership")
        native = {}
        for row in context.rows:
            for g in row.graph:
                if g.kind == "native_task":
                    native.setdefault(g.id, set()).add(row.transport.occurrence_id)
        if native != {t.id: set(t.occurrence_ids) for t in self.queue.tasks}:
            raise ValueError("invalid_research_review_membership")
        if self.incomplete != bool(
            self.queue.discovery.incomplete
            or self.policy.incomplete
            or self.inventory.incomplete
        ):
            raise ValueError("invalid_research_review_completeness")
        return self


def build_research_review(
    source: ImportResult, *, manifest: ScopeManifest, acceptance: AcceptedScope
) -> ResearchReview:
    """Reuse the existing queue and extended policy questions in one pass."""
    scope, graph, refs, identity, delivery, queue, business, effects = (
        _compose_application_bundle(
            source,
            manifest=manifest,
            acceptance=acceptance,
            include_identity=True,
            include_delivery=True,
        )
    )
    policy = _assemble_extended_policy_review(
        source, scope, graph, refs, identity, delivery, acceptance
    )
    application = _assemble_application(source, scope, graph, refs)
    references = _project_captured_links(source, scope, manifest, application)
    frames = _prepare_response_frames(source, scope, policy.base)
    response_identity = _identity_from_frames(frames)
    capabilities = _capabilities_from_frames(frames)
    invariants = _project_business_invariants(source, frames, effects)
    del frames
    inventory = ScopedInventoryReview(
        application=application,
        business=business,
        effects=effects,
        references=references,
        response_identity=response_identity,
        capabilities=capabilities,
        invariants=invariants,
        incomplete=bool(
            application.incomplete
            or business.incomplete
            or effects.incomplete
            or references.incomplete
            or response_identity.incomplete
            or capabilities.incomplete
            or invariants.incomplete
        ),
    )
    return ResearchReview(
        queue=queue,
        policy=policy,
        inventory=inventory,
        incomplete=bool(
            queue.discovery.incomplete or policy.incomplete or inventory.incomplete
        ),
    )
