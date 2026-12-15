"""Inputs are local. Only DecisionResult's fixed-code projection is exportable."""

from typing import Annotated, Literal

from pydantic import AwareDatetime, Field, StringConstraints, model_validator

from srf.core.models import Digest, DomainModel
from srf.core.validation import ResearchCase

Label = Annotated[
    str, StringConstraints(min_length=1, max_length=256, pattern=r"^\S(?:.*\S)?$")
]
Scalar = Label | int | bool
_UNKNOWN_LABELS = frozenset(
    {
        "unknown",
        "none",
        "null",
        "unverified",
        "anonymous",
        "n/a",
        "not_applicable",
    }
)


def _known_label(value):
    return value.casefold() not in _UNKNOWN_LABELS


class AcceptedContext(DomainModel):
    """Analyst acceptance of a specific document for a specific local case."""

    case: Label
    document_digest: Digest
    authority: Literal["accepted_fixture_owner"]


class _ReadBinding(DomainModel):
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
    delegation: Literal["absent", "present", "unknown"]
    policy_version: Label
    resource_field: Label
    resource_id: Label | int
    resource_numeric_domain: Literal["unspecified", "sequence_number"] = "unspecified"

    @model_validator(mode="after")
    def check_known_context(self):
        if (
            self.resource_numeric_domain == "sequence_number"
            and type(self.resource_id) is not int
        ):
            raise ValueError("invalid_resource_numeric_domain")
        if not all(
            _known_label(value)
            for value in (
                self.tenant,
                self.subject_tenant,
                self.resource_tenant,
                self.effective_subject,
                self.policy_version,
            )
        ):
            raise ValueError("unestablished_context")
        return self


class _ReadDocument(_ReadBinding):
    protected_field: Label
    protected_value: Scalar


class OwnerDocument(_ReadDocument):
    schema_version: Literal["owner-only-read.v1"]
    owner: Label
    policy: Literal["owner_only_read"]

    @model_validator(mode="after")
    def check_known_owner(self):
        if not _known_label(self.owner):
            raise ValueError("unestablished_owner")
        return self


ReadRule = Literal[
    "I01.owner-only-read.v1",
    "I02.privileged-read.v1",
    "I03.protected-field-read.v1",
    "D01.restricted-credential-read.v1",
]


class RoleReadDocument(_ReadDocument):
    """Accepted fixture policy: exactly one effective role, no delegation."""

    schema_version: Literal["role-restricted-read.v1"]
    policy: Literal["role_only_operation_read", "role_only_field_read"]
    effective_role: Label
    allowed_role: Label
    denied_role: Label
    authenticated: Literal[True]
    single_effective_role: Literal[True]
    operation_policy: Literal["allowed_role_only", "both_declared_roles"]

    @model_validator(mode="before")
    @classmethod
    def check_explicit_context(cls, data):
        if type(data) is not dict or any(
            data.get(name) is not True
            for name in ("authenticated", "single_effective_role")
        ):
            raise ValueError("unestablished_role_context")
        return data

    @model_validator(mode="after")
    def check_policy(self):
        expected = (
            "allowed_role_only"
            if self.policy == "role_only_operation_read"
            else "both_declared_roles"
        )
        if (
            self.operation_policy != expected
            or self.allowed_role == self.denied_role
            or self.effective_role not in (self.allowed_role, self.denied_role)
            or any(
                not _known_label(role) for role in (self.allowed_role, self.denied_role)
            )
        ):
            raise ValueError("inconsistent_role_policy")
        return self


class SecretReadDocument(_ReadBinding):
    """Owner-attested classification of an exact redacted fixture match."""

    schema_version: Literal["restricted-credential-read.v1"]
    policy: Literal["owner_only_credential_read"]
    operation_policy: Literal["both_declared_subjects"]
    owner: Label
    excluded_subject: Label
    classification: Literal["attested_nonplaceholder_restricted_fixture_credential"]
    protected_field: Literal["authorization"]
    sensitive_evidence_id: Digest
    sensitive_ordinal: Annotated[int, Field(ge=1000, le=20_000_127)]
    detector_version: Literal["1"]
    ruleset_version: Literal["1"]

    @model_validator(mode="after")
    def check_audience(self):
        if (
            self.owner == self.excluded_subject
            or self.effective_subject not in (self.owner, self.excluded_subject)
            or any(
                not _known_label(subject)
                for subject in (self.owner, self.excluded_subject)
            )
        ):
            raise ValueError("inconsistent_credential_audience")
        return self


class AssessmentInput(DomainModel):
    claim_id: Digest
    evidence_ids: Annotated[tuple[Digest, ...], Field(min_length=4, max_length=4)]
    analyst: Label
    at: AwareDatetime
    policy_version: Label
    rationale: Label
    verified_impact: Literal[
        "disclosure_of_bound_protected_state",
        "disclosure_of_attested_restricted_credential",
    ]
    alternatives_reviewed: Literal["reviewed_and_excluded"]
    decision: Literal["confirmed"]


class DecisionResult(DomainModel):
    rule: ReadRule = "I01.owner-only-read.v1"
    status: Literal["evidence_satisfied", "refuted", "inconclusive"]
    diagnostic: Literal[
        "protected_state_disclosed",
        "restricted_credential_disclosed",
        "sensitive_evidence_unproven",
        "owner_authorized",
        "role_authorized",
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
