"""Bounded evidence source-linkage contract; not a vulnerability proof."""

from typing import Annotated, Literal

from pydantic import Field, field_validator, model_validator

from srf.core.models import Digest, DomainModel

MAX_SOURCE_BYTES = 32 << 20
MAX_EVIDENCE_IDS = 256
MAX_GRAPH_ITEMS = 200_000
MAX_GRAPH_TEXT_CHARS = 32 << 20
MAX_TEXT_CHARS = 4096
MAX_SELECTOR_CHARS = 2048
MAX_TRANSFORMATIONS = 16
MAX_JSON_DEPTH = 64
MAX_JSON_NODES = 250_000
MAX_HAR_ENTRIES = 100_000
MAX_POINTER_TOKENS = 64


class ProvenanceError(ValueError):
    """Fixed diagnostic only; never expose source contents or selectors."""


class ProvenanceQuery(DomainModel):
    receipt_id: Digest
    evidence_ids: Annotated[
        tuple[Digest, ...], Field(min_length=1, max_length=MAX_EVIDENCE_IDS)
    ]

    @field_validator("evidence_ids")
    @classmethod
    def unique_ids(cls, value):
        if len(set(value)) != len(value):
            raise ValueError("duplicate_evidence_id")
        return value


ProvenanceStatus = Literal["RAW_LOCATOR_RESOLVED", "SOURCE_BOUND_ONLY", "UNRESOLVED"]
ProvenanceDiagnostic = Literal[
    "RAW_LOCATOR_RESOLVED",
    "DERIVED_EVIDENCE",
    "UNSUPPORTED_PROFILE",
    "UNSUPPORTED_SELECTOR",
    "SELECTOR_INVALID",
    "SELECTOR_NOT_FOUND",
    "OCCURRENCE_OUT_OF_RANGE",
    "EVIDENCE_NOT_FOUND",
    "RECEIPT_NOT_LINKED",
]


class EvidenceProvenanceItem(DomainModel):
    evidence_id: Digest
    occurrence_id: Digest | None = None
    descriptor_digest: Digest | None = None
    status: ProvenanceStatus
    diagnostic: ProvenanceDiagnostic

    @model_validator(mode="after")
    def consistent_resolution(self):
        if self.diagnostic == "RAW_LOCATOR_RESOLVED":
            expected = "RAW_LOCATOR_RESOLVED"
        elif self.diagnostic in (
            "DERIVED_EVIDENCE",
            "UNSUPPORTED_PROFILE",
            "UNSUPPORTED_SELECTOR",
        ):
            expected = "SOURCE_BOUND_ONLY"
        else:
            expected = "UNRESOLVED"
        if self.status != expected:
            raise ValueError("inconsistent_provenance_status")
        if self.diagnostic in ("EVIDENCE_NOT_FOUND", "RECEIPT_NOT_LINKED"):
            if self.occurrence_id is not None or self.descriptor_digest is not None:
                raise ValueError("unexpected_source_link")
        elif self.occurrence_id is None or self.descriptor_digest is None:
            raise ValueError("missing_source_link")
        return self


class ProvenanceReport(DomainModel):
    case_digest: Digest
    receipt_id: Digest
    blob_id: Digest
    items: Annotated[
        tuple[EvidenceProvenanceItem, ...],
        Field(min_length=1, max_length=MAX_EVIDENCE_IDS),
    ]
    blob_integrity_verified: Literal[True]
    assertion_truth_verified: Literal[False] = False
    authorization_verified: Literal[False] = False
    context_verified: Literal[False] = False
    finding_created: Literal[False] = False
    dispatch_enabled: Literal[False] = False

    @field_validator(
        "blob_integrity_verified",
        "assertion_truth_verified",
        "authorization_verified",
        "context_verified",
        "finding_created",
        "dispatch_enabled",
        mode="before",
    )
    @classmethod
    def exact_boolean_flags(cls, value):
        if type(value) is not bool:
            raise ValueError("invalid_provenance_flag")
        return value

    @model_validator(mode="after")
    def ordered_unique_items(self):
        ids = tuple(item.evidence_id for item in self.items)
        if ids != tuple(sorted(set(ids))):
            raise ValueError("unordered_or_duplicate_evidence")
        return self
