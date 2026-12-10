"""Bounded observation/occurrence incidence graph metadata, not proof."""

from typing import Annotated, Literal

from pydantic import Field, field_validator, model_validator

from srf.core.models import Digest, DomainModel
from srf.knowledge.scope_import import AcceptedScope

MAX_OCCURRENCES = 2048
MAX_OBSERVATIONS = 4096
MAX_MEMBERSHIPS = 32768
MAX_REFS = 256
Kind = Literal["native_task", "structural", "business_data", "effect_evaluation"]


class EvidenceDependencyError(ValueError):
    """Fixed diagnostic only."""


class DependencyObservation(DomainModel):
    id: Digest
    kind: Kind
    occurrence_ids: Annotated[
        tuple[Digest, ...], Field(min_length=1, max_length=MAX_REFS)
    ]

    @field_validator("occurrence_ids")
    @classmethod
    def canonical(cls, value):
        if value != tuple(sorted(set(value))):
            raise ValueError("invalid_dependency_membership")
        return value


class EvidenceDependencyContext(DomainModel):
    schema_version: Literal["evidence-dependency-context.v1"] = (
        "evidence-dependency-context.v1"
    )
    acceptance: AcceptedScope
    occurrence_ids: Annotated[tuple[Digest, ...], Field(max_length=MAX_OCCURRENCES)]
    observations: Annotated[
        tuple[DependencyObservation, ...], Field(max_length=MAX_OBSERVATIONS)
    ]
    upstream_incomplete: bool

    @model_validator(mode="after")
    def consistent(self):
        obs = tuple(o.id for o in self.observations)
        refs = set(self.occurrence_ids)
        if (
            self.occurrence_ids != tuple(sorted(refs))
            or obs != tuple(sorted(set(obs)))
            or refs.intersection(obs)
            or sum(len(o.occurrence_ids) for o in self.observations) > MAX_MEMBERSHIPS
            or any(not refs.issuperset(o.occurrence_ids) for o in self.observations)
            or self.acceptance.analyst_accepted is not True
            or self.acceptance.authorization_verified is not False
        ):
            raise ValueError("invalid_dependency_context")
        return self


class DependencyComponent(DomainModel):
    occurrence_ids: Annotated[
        tuple[Digest, ...], Field(min_length=1, max_length=MAX_OCCURRENCES)
    ]
    observation_ids: Annotated[tuple[Digest, ...], Field(max_length=MAX_OBSERVATIONS)]
    articulation_occurrences: Annotated[
        tuple[Digest, ...], Field(max_length=MAX_OCCURRENCES)
    ]
    articulation_observations: Annotated[
        tuple[Digest, ...], Field(max_length=MAX_OBSERVATIONS)
    ]

    @model_validator(mode="after")
    def consistent(self):
        for seq in (
            self.occurrence_ids,
            self.observation_ids,
            self.articulation_occurrences,
            self.articulation_observations,
        ):
            if seq != tuple(sorted(set(seq))):
                raise ValueError("invalid_dependency_component")
        if not set(self.articulation_occurrences) <= set(
            self.occurrence_ids
        ) or not set(self.articulation_observations) <= set(self.observation_ids):
            raise ValueError("invalid_dependency_articulation")
        return self


class EvidenceDependencyReport(DomainModel):
    schema_version: Literal["evidence-dependency-report.v1"] = (
        "evidence-dependency-report.v1"
    )
    context: EvidenceDependencyContext
    components: Annotated[
        tuple[DependencyComponent, ...], Field(max_length=MAX_OCCURRENCES)
    ]
    membership_count: Annotated[int, Field(ge=0, le=MAX_MEMBERSHIPS)]
    incomplete: bool
    independent_corroboration_verified: Literal[False] = False
    semantic_relationship_verified: Literal[False] = False
    evidence_provenance_verified: Literal[False] = False
    authorization_verified: Literal[False] = False
    finding_created: Literal[False] = False
    dispatch_enabled: Literal[False] = False

    @field_validator(
        "independent_corroboration_verified",
        "semantic_relationship_verified",
        "evidence_provenance_verified",
        "authorization_verified",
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
        anchors = tuple(c.occurrence_ids[0] for c in self.components)
        occurrences = [r for c in self.components for r in c.occurrence_ids]
        observations = [r for c in self.components for r in c.observation_ids]
        lookup = {o.id: o for o in self.context.observations}
        if (
            anchors != tuple(sorted(set(anchors)))
            or tuple(sorted(occurrences)) != self.context.occurrence_ids
            or tuple(sorted(observations)) != tuple(lookup)
            or self.membership_count
            != sum(len(o.occurrence_ids) for o in lookup.values())
            or self.incomplete != self.context.upstream_incomplete
        ):
            raise ValueError("invalid_dependency_report")
        for component in self.components:
            refs = set(component.occurrence_ids)
            if any(
                not refs.issuperset(lookup[o].occurrence_ids)
                for o in component.observation_ids
            ):
                raise ValueError("invalid_dependency_partition")
        return self
