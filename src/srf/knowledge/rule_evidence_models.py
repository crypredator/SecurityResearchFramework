"""Strict typed boundary models for deterministic evidence-readiness assessment."""

from typing import Annotated, Literal

from pydantic import Field, field_validator, model_validator

from srf.core.models import Digest, DomainModel
from srf.knowledge.rule_registry import (
    Alternative,
    Requirement,
    Revision,
    RuleId,
)

MAX_REQUIREMENTS = 32
MAX_ALTERNATIVES = 16
MAX_EVIDENCE_REFERENCES = 32


class EvidenceBinding(DomainModel):
    """Opaque exact identity of one local case, scope and accepted context."""

    case_id: Digest
    scope_id: Digest
    context_digest: Digest


RequirementState = Literal["satisfied", "unsatisfied", "unknown", "conflicting"]
AlternativeState = Literal[
    "excluded", "possible", "established", "unknown", "conflicting"
]


class RequirementAssertion(DomainModel):
    requirement: Requirement
    state: RequirementState
    binding: EvidenceBinding
    evidence_ids: Annotated[
        tuple[Digest, ...], Field(max_length=MAX_EVIDENCE_REFERENCES)
    ] = ()

    @field_validator("evidence_ids")
    @classmethod
    def unique_evidence_ids(cls, value):
        if len(set(value)) != len(value):
            raise ValueError("duplicate_evidence_reference")
        return value

    @model_validator(mode="after")
    def require_verified_references(self):
        if self.state in ("satisfied", "unsatisfied") and not self.evidence_ids:
            raise ValueError("verified_assertion_requires_evidence")
        return self


class AlternativeAssertion(DomainModel):
    alternative: Alternative
    state: AlternativeState
    binding: EvidenceBinding
    evidence_ids: Annotated[
        tuple[Digest, ...], Field(max_length=MAX_EVIDENCE_REFERENCES)
    ] = ()

    @field_validator("evidence_ids")
    @classmethod
    def unique_evidence_ids(cls, value):
        if len(set(value)) != len(value):
            raise ValueError("duplicate_evidence_reference")
        return value

    @model_validator(mode="after")
    def require_verified_references(self):
        if (
            self.state in ("excluded", "possible", "established")
            and not self.evidence_ids
        ):
            raise ValueError("assessed_alternative_requires_evidence")
        return self


class RuleEvidenceSpec(DomainModel):
    """A spec projected only after the caller resolves an exact registry record."""

    rule_id: RuleId
    revision: Revision
    descriptor_digest: Digest
    requirements: Annotated[tuple[Requirement, ...], Field(max_length=MAX_REQUIREMENTS)]
    alternatives: Annotated[tuple[Alternative, ...], Field(max_length=MAX_ALTERNATIVES)]
    post_readiness_gates: Annotated[
        tuple[Requirement, ...], Field(max_length=MAX_REQUIREMENTS)
    ] = ()


class RuleEvidenceInput(DomainModel):
    spec: RuleEvidenceSpec
    binding: EvidenceBinding
    requirement_assertions: Annotated[
        tuple[RequirementAssertion, ...], Field(max_length=MAX_REQUIREMENTS)
    ] = ()
    alternative_assertions: Annotated[
        tuple[AlternativeAssertion, ...], Field(max_length=MAX_ALTERNATIVES)
    ] = ()


class RegisteredRuleEvidenceInput(DomainModel):
    """Caller input bound to an exact compiled rule identity, without caller spec."""

    rule_id: RuleId
    revision: Revision
    descriptor_digest: Digest
    binding: EvidenceBinding
    requirement_assertions: Annotated[
        tuple[RequirementAssertion, ...], Field(max_length=MAX_REQUIREMENTS)
    ] = ()
    alternative_assertions: Annotated[
        tuple[AlternativeAssertion, ...], Field(max_length=MAX_ALTERNATIVES)
    ] = ()


EvidenceLinkState = Literal[
    "satisfied",
    "unsatisfied",
    "excluded",
    "possible",
    "established",
    "unknown",
    "conflicting",
    "context_mismatch",
]
EvidenceLinkKind = Literal["requirement", "alternative"]


class EvidenceReferenceSet(DomainModel):
    kind: EvidenceLinkKind
    code: Requirement | Alternative
    state: EvidenceLinkState
    evidence_ids: Annotated[
        tuple[Digest, ...], Field(max_length=MAX_EVIDENCE_REFERENCES)
    ] = ()


RuleEvidenceStatus = Literal[
    "READY_FOR_NATIVE_REVIEW", "NOT_READY", "UNKNOWN", "UNSUPPORTED"
]
RuleEvidenceDiagnostic = Literal[
    "READY_FOR_NATIVE_REVIEW",
    "REQUIRED_ASSERTION_MISSING",
    "REQUIRED_ASSERTION_UNSATISFIED",
    "REQUIRED_ASSERTION_UNRESOLVED",
    "ALTERNATIVE_ASSERTION_MISSING",
    "ALTERNATIVE_POSSIBLE",
    "ALTERNATIVE_ASSERTION_UNRESOLVED",
    "ALTERNATIVE_ESTABLISHED",
    "CONTEXT_MISMATCH",
    "DUPLICATE_ASSERTION",
    "ASSERTION_OUTSIDE_SPEC",
    "EMPTY_REQUIREMENTS",
    "EMPTY_ALTERNATIVES",
    "UNSUPPORTED_RULE_SPEC",
    "LIMIT_REACHED",
]


class RuleEvidenceAssessment(DomainModel):
    rule_id: RuleId
    revision: Revision
    descriptor_digest: Digest
    binding: EvidenceBinding
    status: RuleEvidenceStatus
    diagnostics: Annotated[tuple[RuleEvidenceDiagnostic, ...], Field(max_length=15)]
    supporting_evidence: Annotated[
        tuple[EvidenceReferenceSet, ...], Field(max_length=48)
    ] = ()
    blocking_evidence: Annotated[
        tuple[EvidenceReferenceSet, ...], Field(max_length=48)
    ] = ()
    unresolved_evidence: Annotated[
        tuple[EvidenceReferenceSet, ...], Field(max_length=48)
    ] = ()
    missing_requirements: Annotated[
        tuple[Requirement, ...], Field(max_length=MAX_REQUIREMENTS)
    ] = ()
    missing_alternatives: Annotated[
        tuple[Alternative, ...], Field(max_length=MAX_ALTERNATIVES)
    ] = ()
    post_readiness_gates: Annotated[
        tuple[Requirement, ...], Field(max_length=MAX_REQUIREMENTS)
    ] = ()
    finding_created: Literal[False] = False
    dispatch_enabled: Literal[False] = False


class RuleEvidenceError(ValueError):
    """Fixed diagnostic only; never interpolate evidence or caller input."""
