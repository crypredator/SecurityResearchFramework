"""Review-only hypothesis preparation models, without assertion authority."""

from typing import Annotated, Literal

from pydantic import Field, field_validator

from srf.core.models import Digest, DomainModel
from srf.knowledge.rule_registry import Alternative, Requirement, Revision, RuleId
from srf.knowledge.scope_import import AcceptedScope

MAX_SIGNALS = 16
MAX_OCCURRENCES = 256


class HypothesisError(ValueError):
    """Fixed diagnostic only."""


class HypothesisSelection(DomainModel):
    rule_id: RuleId
    revision: Revision
    descriptor_digest: Digest
    signal_ids: Annotated[
        tuple[Digest, ...], Field(min_length=1, max_length=MAX_SIGNALS)
    ]

    @field_validator("signal_ids")
    @classmethod
    def unique_signals(cls, value):
        if len(set(value)) != len(value):
            raise ValueError("duplicate_signal")
        return tuple(sorted(value))


class HypothesisSeed(DomainModel):
    schema_version: Literal["hypothesis-seed.v1"] = "hypothesis-seed.v1"
    id: Digest
    acceptance: AcceptedScope
    selection: HypothesisSelection
    occurrence_ids: Annotated[
        tuple[Digest, ...], Field(min_length=1, max_length=MAX_OCCURRENCES)
    ]
    shape_blockers: Annotated[
        tuple[Literal["EXCHANGE_COUNT_MISMATCH", "METHOD_MISMATCH"], ...],
        Field(max_length=2),
    ]
    missing_requirements: Annotated[tuple[Requirement, ...], Field(max_length=32)]
    unassessed_alternatives: Annotated[tuple[Alternative, ...], Field(max_length=16)]
    post_readiness_gates: Annotated[tuple[Requirement, ...], Field(max_length=32)]
    import_complete: bool
    catalog_incomplete: bool
    assessment: Literal["UNASSESSED"] = "UNASSESSED"
    semantic_applicability_verified: Literal[False] = False
    contradictions_assessed: Literal[False] = False
    authorization_verified: Literal[False] = False
    evidence_provenance_verified: Literal[False] = False
    finding_created: Literal[False] = False
    dispatch_enabled: Literal[False] = False
    source_scope_isolated: Literal[False] = False

    @field_validator(
        "occurrence_ids",
        "shape_blockers",
        "missing_requirements",
        "unassessed_alternatives",
        "post_readiness_gates",
    )
    @classmethod
    def canonical_set(cls, value):
        if value != tuple(sorted(set(value))):
            raise ValueError("noncanonical_seed")
        return value

    @field_validator(
        "semantic_applicability_verified",
        "contradictions_assessed",
        "authorization_verified",
        "evidence_provenance_verified",
        "finding_created",
        "dispatch_enabled",
        "source_scope_isolated",
        mode="before",
    )
    @classmethod
    def exact_false(cls, value):
        if value is not False:
            raise ValueError("invalid_authority_flag")
        return value
