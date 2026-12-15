"""G3a fresh subject/resource candidate review; not a policy inference engine."""

from typing import Literal

from pydantic import model_validator

from srf.core.models import DomainModel
from srf.integrations.http.models import ImportResult
from srf.knowledge.scope_import import AcceptedScope
from srf.knowledge.scope_models import ScopeManifest

from ._shared_application_analysis import _compose_application
from .application_reconstruction import ApplicationReconstruction, _assemble_application
from .identity_relation_projection import (
    IdentityProjectionError,
    ScopedIdentityRelations,
)


class SubjectResourceReview(DomainModel):
    schema_version: Literal["subject-resource-review.g3a.v1"] = (
        "subject-resource-review.g3a.v1"
    )
    application: ApplicationReconstruction
    identity: ScopedIdentityRelations
    incomplete: bool

    @model_validator(mode="after")
    def consistent(self):
        requests = {
            r.occurrence_id: r.request_message_id for r in self.application.rows
        }
        if (
            self.identity.acceptance != self.application.graph.context.acceptance
            or self.identity.scoped_exchanges != len(requests)
            or self.identity.excluded_exchanges
            != self.application.references.excluded_exchanges
            or self.identity.unknown_exchanges
            != self.application.references.unknown_exchanges
            or self.identity.import_complete
            != self.application.references.import_complete
            or self.identity.stage_status != self.application.references.identity_status
            or self.incomplete
            != (self.application.incomplete or self.identity.incomplete)
            or any(
                requests.get(m.occurrence_id) != m.request_message_id
                for c in self.identity.candidates
                for m in c.members
            )
        ):
            raise ValueError("invalid_subject_resource_binding")
        return self


def build_subject_resource_review(
    source: ImportResult, *, manifest: ScopeManifest, acceptance: AcceptedScope
) -> SubjectResourceReview:
    """One native pass with complete retained candidate memberships."""
    scope, graph, references, identity = _compose_application(
        source, manifest=manifest, acceptance=acceptance, include_identity=True
    )
    return _assemble_subject_resource_review(source, scope, graph, references, identity)


def _assemble_subject_resource_review(source, scope, graph, references, identity):
    if identity is None or identity.acceptance != scope.acceptance:
        raise IdentityProjectionError("invalid_subject_resource_binding")
    application = _assemble_application(source, scope, graph, references)
    return SubjectResourceReview(
        application=application,
        identity=identity,
        incomplete=application.incomplete or identity.incomplete,
    )
