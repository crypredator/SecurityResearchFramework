"""Typed exact membership edges, never inferred security relationships."""

from typing import Annotated, Literal

from pydantic import Field, field_validator, model_validator

from srf.core.models import Digest, DomainModel
from srf.integrations.http.models import ImportResult
from srf.knowledge.scope_import import AcceptedScope
from srf.knowledge.scope_models import ScopeManifest

from .application_reconstruction import (
    ApplicationReconstruction,
    reconstruct_application,
)
from .evidence_dependency_models import MAX_MEMBERSHIPS, MAX_OCCURRENCES
from .resource_observations import MAX_OBSERVATIONS

MAX_RELATIONS = MAX_OCCURRENCES * 3 + MAX_MEMBERSHIPS + MAX_OBSERVATIONS
Relation = Literal[
    "occurrence_target",
    "occurrence_operation",
    "operation_target",
    "native_task_occurrence",
    "structural_occurrence",
    "business_data_occurrence",
    "effect_evaluation_occurrence",
    "reference_occurrence",
]
# Predicate defines both endpoint namespaces. Equal digest strings in different
# namespaces do not identify the same vertex.
_RELATION = {
    "native_task": "native_task_occurrence",
    "structural": "structural_occurrence",
    "business_data": "business_data_occurrence",
    "effect_evaluation": "effect_evaluation_occurrence",
}


class ApplicationRelation(DomainModel):
    predicate: Relation
    source_id: Digest
    target_id: Digest


def _relations(application):
    keys = set()
    for row in application.rows:
        keys.update(
            (
                ("occurrence_target", row.occurrence_id, row.target_group_id),
                ("occurrence_operation", row.occurrence_id, row.operation_group_id),
                ("operation_target", row.operation_group_id, row.target_group_id),
            )
        )
    for observation in application.graph.context.observations:
        keys.update(
            (_RELATION[observation.kind], observation.id, ref)
            for ref in observation.occurrence_ids
        )
    for observation in application.references.observations:
        keys.add(("reference_occurrence", observation.id, observation.occurrence_id))
    return tuple(
        ApplicationRelation(predicate=k, source_id=s, target_id=t)
        for k, s, t in sorted(keys)
    )


class ApplicationRelationReport(DomainModel):
    schema_version: Literal["application-relations.g2b.v1"] = (
        "application-relations.g2b.v1"
    )
    application: ApplicationReconstruction
    relations: Annotated[
        tuple[ApplicationRelation, ...], Field(max_length=MAX_RELATIONS)
    ]
    incomplete: bool
    semantic_relationship_verified: Literal[False] = False
    independent_corroboration_verified: Literal[False] = False
    policy_verified: Literal[False] = False
    authorization_verified: Literal[False] = False
    evidence_provenance_verified: Literal[False] = False
    finding_created: Literal[False] = False
    dispatch_enabled: Literal[False] = False

    @field_validator(
        "semantic_relationship_verified",
        "independent_corroboration_verified",
        "policy_verified",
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
        if self.relations != _relations(self.application):
            raise ValueError("invalid_application_relations")
        if self.incomplete != self.application.incomplete:
            raise ValueError("invalid_relation_completeness")
        return self


def build_application_relations(
    source: ImportResult, *, manifest: ScopeManifest, acceptance: AcceptedScope
) -> ApplicationRelationReport:
    """Fresh reconstruction plus typed incidence; no additional native pass."""
    application = reconstruct_application(
        source, manifest=manifest, acceptance=acceptance
    )
    return ApplicationRelationReport(
        application=application,
        relations=_relations(application),
        incomplete=application.incomplete,
    )
