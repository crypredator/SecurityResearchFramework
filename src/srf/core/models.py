"""Immutable, offline domain objects for a single research case."""

import hashlib
import json
from enum import StrEnum
from typing import Annotated, Literal, Self
from uuid import uuid4

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
    computed_field,
    model_validator,
)

Text = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]
Digest = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
References = Annotated[tuple[Digest, ...], Field(min_length=1)]


def identity(kind: str, *parts: str | int, version: int = 1) -> str:
    """Hash a versioned, ordered UTF-8 JSON array without whitespace."""
    encoded = json.dumps(
        [f"srf-id-v{version}", kind, *parts], ensure_ascii=False, separators=(",", ":")
    )
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


class DomainModel(BaseModel):
    model_config = ConfigDict(
        frozen=True,
        strict=True,
        extra="forbid",
        hide_input_in_errors=True,
        allow_inf_nan=False,
    )

    def __repr__(self) -> str:
        return f"<{type(self).__name__}>"

    def __str__(self) -> str:
        return repr(self)


class Entity(DomainModel):
    id: Digest = Field(default_factory=lambda: identity("entity", uuid4().hex))


def diagnostic(value: DomainModel | ValidationError) -> dict[str, str | int]:
    """Allowlisted log metadata. Never traverse values, field names or error paths."""
    if isinstance(value, ValidationError):
        return {"kind": "validation_error", "count": value.error_count()}
    return {"kind": "domain_model", "model": type(value).__name__}


def diagnostic_json(value: DomainModel | ValidationError) -> str:
    return json.dumps(diagnostic(value), separators=(",", ":"))


class ArtifactBlob(DomainModel):
    id: Digest
    size: Annotated[int, Field(ge=0)]

    @classmethod
    def from_bytes(cls, raw: bytes) -> Self:
        return cls(id=hashlib.sha256(raw).hexdigest(), size=len(raw))


class ArtifactReceipt(DomainModel):
    case: Text
    blob_id: Digest
    registration_key: Text = Field(default_factory=lambda: uuid4().hex)
    source: Text

    @computed_field
    @property
    def id(self) -> str:
        return identity("receipt", self.case, self.registration_key)


class SourceRecordOccurrence(DomainModel):
    case: Text
    blob_id: Digest
    locator_profile: Text
    position: Annotated[int, Field(ge=0)]

    @computed_field
    @property
    def id(self) -> str:
        return identity(
            "occurrence",
            self.case,
            self.blob_id,
            self.locator_profile,
            self.position,
            version=2,
        )


class ReceiptOccurrenceLink(DomainModel):
    receipt_id: Digest
    occurrence_id: Digest

    @computed_field
    @property
    def id(self) -> str:
        return identity(
            "receipt-occurrence", self.receipt_id, self.occurrence_id, version=2
        )


class Knowledge(StrEnum):
    OBSERVED = "Observed"
    INFERRED = "Inferred"
    UNKNOWN = "Unknown"


class Availability(StrEnum):
    UNASSESSED = "Not Assessed"
    PRESENT = "Present"
    ABSENT = "Not Present in Captured Data"
    UNAVAILABLE = "Unavailable"
    TRUNCATED = "Truncated"
    PARSE_ERROR = "Parse Error"


class Consistency(StrEnum):
    CONSISTENT = "Consistent"
    CONFLICTING = "Conflicting"
    UNASSESSED = "Not Assessed"


class Datum(DomainModel):
    knowledge: Knowledge = Knowledge.UNKNOWN
    value: str | bool | int | float | None = None
    availability: Availability = Availability.UNASSESSED
    consistency: Consistency = Consistency.UNASSESSED

    @model_validator(mode="after")
    def check_value(self) -> Self:
        if self.knowledge == Knowledge.UNKNOWN and self.value is not None:
            raise ValueError("unknown datum carries a value")
        if self.knowledge != Knowledge.UNKNOWN and "value" not in self.model_fields_set:
            raise ValueError("known datum needs an explicit value, including JSON null")
        return self


class Timing(DomainModel):
    request_started_at: AwareDatetime | None = None
    request_completed_at: AwareDatetime | None = None
    response_received_at: AwareDatetime | None = None
    timestamp_source: Text
    timestamp_precision: Text
    uncertainty_seconds: Annotated[float, Field(ge=0)] | None = None

    @model_validator(mode="after")
    def check_interval(self) -> Self:
        start = self.request_started_at
        for end in (self.request_completed_at, self.response_received_at):
            if start and end and end < start:
                raise ValueError("event precedes request start in this clock context")
        return self


class ProtocolMessage(DomainModel):
    occurrence_ids: References
    protocol: Text
    direction: Literal["request", "response", "inbound", "outbound", "unknown"]
    exchange: Text
    stream: Text | None = None
    position: Annotated[int, Field(ge=0)]
    timing: Timing | None = None

    @computed_field
    @property
    def id(self) -> str:
        """Anchor at the starting source occurrence and its absolute message ordinal."""
        return identity("message", self.occurrence_ids[0], self.position, version=2)


class Evidence(Entity):
    occurrence_id: Digest
    selector: Text
    representation: Literal["raw", "normalized", "redacted"]
    transformations: tuple[Text, ...] = ()

    @model_validator(mode="after")
    def check_history(self) -> Self:
        if self.representation != "raw" and not self.transformations:
            raise ValueError("derived evidence requires transformation history")
        return self


class IdentityAttribute(DomainModel):
    datum: Datum = Field(default_factory=Datum)
    evidence_ids: tuple[Digest, ...] = ()
    valid_from: AwareDatetime | None = None
    valid_until: AwareDatetime | None = None

    @model_validator(mode="after")
    def check_context(self) -> Self:
        if self.datum.knowledge != Knowledge.UNKNOWN and not self.evidence_ids:
            raise ValueError("identity assertion requires evidence")
        if self.valid_from and self.valid_until and self.valid_until < self.valid_from:
            raise ValueError("invalid validity interval")
        return self


class JwtClaim(IdentityAttribute):
    name: Text


class IdentityContext(Entity):
    user: IdentityAttribute = Field(default_factory=IdentityAttribute)
    service_account: IdentityAttribute = Field(default_factory=IdentityAttribute)
    initiating_subject: IdentityAttribute = Field(default_factory=IdentityAttribute)
    effective_subject: IdentityAttribute = Field(default_factory=IdentityAttribute)
    delegated_subject: IdentityAttribute = Field(default_factory=IdentityAttribute)
    tenant: IdentityAttribute = Field(default_factory=IdentityAttribute)
    role: IdentityAttribute = Field(default_factory=IdentityAttribute)
    session: IdentityAttribute = Field(default_factory=IdentityAttribute)
    resource_owner: IdentityAttribute = Field(default_factory=IdentityAttribute)
    jwt_claims: tuple[JwtClaim, ...] = ()


class Observation(Entity):
    message_ids: tuple[Digest, ...] = ()
    additional_occurrence_ids: tuple[Digest, ...] = ()
    context_ids: tuple[Digest, ...] = ()
    subject: Text
    aspect: Text
    datum: Datum
    evidence_ids: References

    @model_validator(mode="after")
    def direct_only(self) -> Self:
        if self.datum.knowledge == Knowledge.INFERRED:
            raise ValueError("record inference as a claim")
        return self


class Claim(Entity):
    statement: Text
    subject: Text
    result: Datum
    observation_ids: References
    evidence_ids: References
    opposing_evidence_ids: tuple[Digest, ...] = ()

    @model_validator(mode="after")
    def check_conflict(self) -> Self:
        if set(self.evidence_ids).intersection(self.opposing_evidence_ids):
            raise ValueError("same evidence on both sides")
        if bool(self.opposing_evidence_ids) != (
            self.result.consistency == Consistency.CONFLICTING
        ):
            raise ValueError("conflict status must retain opposing evidence")
        return self


class AnalystAssessment(Entity):
    analyst: Text
    at: AwareDatetime
    claim_ids: References
    rationale: Text
    policy: Text
    impact: Text
    decision: Literal["potential", "confirmed", "inconclusive"]


class Finding(Entity):
    claim_ids: References
    status: Literal["Potential Finding", "Confirmed Vulnerability"]
    assessment_id: Digest | None = None

    @model_validator(mode="after")
    def check_confirmation(self) -> Self:
        if self.status == "Confirmed Vulnerability" and not self.assessment_id:
            raise ValueError("confirmation requires analyst assessment")
        return self
