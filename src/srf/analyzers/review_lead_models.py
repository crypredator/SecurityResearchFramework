"""Bounded review leads, not verified security predicates or findings."""

from typing import Annotated, Literal

from pydantic import Field, field_validator, model_validator

from srf.core.models import Digest, DomainModel, identity
from srf.knowledge.scope_import import AcceptedScope

MAX_LEADS = 512
MAX_ANCHORS = 32
MAX_RELATED = 32

LeadKind = Literal[
    "response_consistency_review",
    "sensitive_delivery_review",
    "state_response_review",
]
LeadDetail = Literal[
    "not_available",
    "credential",
    "personal_data",
    "financial_data",
    "cryptographic_material",
]
OpenQuestion = Literal[
    "independent_policy_context",
    "source_and_assertion_provenance",
    "counterevidence_and_capture_coverage",
    "application_response_semantics",
    "authorized_or_public_delivery",
    "classification_and_actual_delivery",
    "resource_and_projection_identity",
    "intervening_events_and_cache",
    "backend_effect_and_temporal_order",
]


def questions_for(kind: LeadKind) -> tuple[OpenQuestion, ...]:
    common = (
        "independent_policy_context",
        "source_and_assertion_provenance",
        "counterevidence_and_capture_coverage",
    )
    additional = {
        "response_consistency_review": ("application_response_semantics",),
        "sensitive_delivery_review": (
            "authorized_or_public_delivery",
            "classification_and_actual_delivery",
        ),
        "state_response_review": (
            "application_response_semantics",
            "resource_and_projection_identity",
            "intervening_events_and_cache",
            "backend_effect_and_temporal_order",
        ),
    }
    return tuple(sorted(common + additional[kind]))


def review_lead_id(acceptance, kind, detail, refs, anchors):
    return identity(
        "passive-review-lead",
        acceptance.case_digest,
        acceptance.receipt_id,
        acceptance.blob_id,
        acceptance.snapshot_digest,
        acceptance.scope_digest,
        kind,
        detail,
        *refs,
        "anchors",
        *anchors,
    )


class ReviewLead(DomainModel):
    id: Digest
    kind: LeadKind
    detail: LeadDetail
    occurrence_ids: Annotated[tuple[Digest, ...], Field(min_length=1, max_length=2)]
    anchor_signal_ids: Annotated[
        tuple[Digest, ...], Field(min_length=1, max_length=MAX_ANCHORS)
    ]
    related_signal_ids: Annotated[
        tuple[Digest, ...], Field(max_length=MAX_RELATED)
    ] = ()
    omitted_related: Annotated[int, Field(ge=0)]
    open_questions: Annotated[
        tuple[OpenQuestion, ...], Field(min_length=3, max_length=9)
    ]
    assessment: Literal["UNASSESSED"] = "UNASSESSED"
    rule_applicability: Literal["UNKNOWN"] = "UNKNOWN"

    @model_validator(mode="after")
    def consistent(self):
        for values in (
            self.occurrence_ids,
            self.anchor_signal_ids,
            self.related_signal_ids,
            self.open_questions,
        ):
            if values != tuple(sorted(set(values))):
                raise ValueError("noncanonical_lead")
        if set(self.anchor_signal_ids) & set(self.related_signal_ids):
            raise ValueError("overlapping_signal_roles")
        if (self.kind == "sensitive_delivery_review") != (
            self.detail != "not_available"
        ):
            raise ValueError("invalid_lead_detail")
        if len(self.occurrence_ids) != (
            2 if self.kind == "state_response_review" else 1
        ):
            raise ValueError("invalid_lead_occurrence_count")
        if self.open_questions != questions_for(self.kind):
            raise ValueError("invalid_open_questions")
        return self


class ReviewDiscoveryReport(DomainModel):
    schema_version: Literal["review-discovery.v1"] = "review-discovery.v1"
    acceptance: AcceptedScope
    leads: Annotated[tuple[ReviewLead, ...], Field(max_length=MAX_LEADS)]
    input_incomplete: bool
    oversized_groups: Annotated[int, Field(ge=0)]
    omitted_leads: Annotated[int, Field(ge=0)]
    incomplete: bool
    assertion_truth_verified: Literal[False] = False
    contradictions_assessed: Literal[False] = False
    authorization_verified: Literal[False] = False
    evidence_provenance_verified: Literal[False] = False
    source_scope_isolated: Literal[False] = False
    finding_created: Literal[False] = False
    dispatch_enabled: Literal[False] = False

    @field_validator(
        "assertion_truth_verified",
        "contradictions_assessed",
        "authorization_verified",
        "evidence_provenance_verified",
        "source_scope_isolated",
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
        keys = tuple((x.kind, x.detail, x.occurrence_ids) for x in self.leads)
        if keys != tuple(sorted(set(keys))) or len({x.id for x in self.leads}) != len(
            keys
        ):
            raise ValueError("noncanonical_report")
        expected = bool(
            self.input_incomplete
            or self.oversized_groups
            or self.omitted_leads
            or any(x.omitted_related for x in self.leads)
        )
        if self.incomplete != expected:
            raise ValueError("invalid_completeness")
        return self
