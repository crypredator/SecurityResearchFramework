"""Inputs are local. Only DecisionResult's fixed-code projection is exportable."""

from typing import Annotated, Literal

from pydantic import AwareDatetime, Field, StringConstraints

from srf.core.models import Digest, DomainModel
from srf.core.validation import ResearchCase

Label = Annotated[
    str, StringConstraints(min_length=1, max_length=256, pattern=r"^\S(?:.*\S)?$")
]
Scalar = Label | int | bool


class AcceptedContext(DomainModel):
    """Analyst acceptance of a specific document for a specific local case."""

    case: Label
    document_digest: Digest
    authority: Literal["accepted_fixture_owner"]


class OwnerDocument(DomainModel):
    schema_version: Literal["owner-only-read.v1"]
    case: Label
    blob_id: Digest
    receipt_id: Digest
    occurrence_id: Digest
    request_id: Digest
    response_id: Digest
    origin: Label
    path: Label
    tenant: Label
    subject_tenant: Label
    resource_tenant: Label
    effective_subject: Label
    owner: Label
    delegation: Literal["absent", "present", "unknown"]
    policy: Literal["owner_only_read"]
    policy_version: Label
    resource_field: Label
    resource_id: Label | int
    protected_field: Label
    protected_value: Scalar


class AssessmentInput(DomainModel):
    claim_id: Digest
    evidence_ids: Annotated[tuple[Digest, ...], Field(min_length=4, max_length=4)]
    analyst: Label
    at: AwareDatetime
    policy_version: Label
    rationale: Label
    verified_impact: Literal["disclosure_of_bound_protected_state"]
    alternatives_reviewed: Literal["reviewed_and_excluded"]
    decision: Literal["confirmed"]


class DecisionResult(DomainModel):
    rule: Literal["I01.owner-only-read.v1"] = "I01.owner-only-read.v1"
    status: Literal["evidence_satisfied", "refuted", "inconclusive"]
    diagnostic: Literal[
        "protected_state_disclosed",
        "owner_authorized",
        "invalid_input",
        "invalid_config",
        "incomplete_capture",
        "context_unaccepted",
        "scope_mismatch",
        "coverage_missing",
        "delivery_unproven",
        "limit_reached",
        "assessment_mismatch",
        "analyst_confirmed",
        "provenance_conflict",
    ]
    case: ResearchCase | None = Field(default=None, exclude=True, repr=False)
    claim_id: Digest | None = Field(default=None, exclude=True, repr=False)
