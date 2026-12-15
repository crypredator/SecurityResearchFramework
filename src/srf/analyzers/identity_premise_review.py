"""G3b exact evidence inventory; no semantic identity or policy inference."""

from collections import defaultdict
from typing import Annotated, Literal

from pydantic import Field, field_validator, model_validator

from srf.core.models import Digest, DomainModel
from srf.integrations.http.models import ImportResult
from srf.knowledge.scope_import import AcceptedScope
from srf.knowledge.scope_models import ScopeManifest

from .identity_relation_projection import MAX_CANDIDATES, MAX_MEMBERS, Role
from .resource_observations import MAX_OBSERVATIONS
from .subject_resource_review import (
    SubjectResourceReview,
    build_subject_resource_review,
)

_ROLE_PAIRS = {
    "subject_equals_user_reference": ("subject", "user_reference"),
    "subject_equals_resource_reference": ("subject", "resource_reference"),
    "tenant_equals_tenant_reference": ("tenant", "tenant_reference"),
    "resource_owner_hint_equals_resource_reference": (
        "resource_owner_hint",
        "resource_reference",
    ),
}
MemberIds = Annotated[tuple[Digest, ...], Field(min_length=1, max_length=MAX_MEMBERS)]
OccurrenceIds = Annotated[tuple[Digest, ...], Field(max_length=MAX_MEMBERS)]


class IdentityPremiseRow(DomainModel):
    candidate_id: Digest
    left_role: Role
    right_role: Role
    left_signal_ids: MemberIds
    right_signal_ids: MemberIds
    shared_occurrence_ids: OccurrenceIds
    relation_context: Literal["same_occurrence_present", "distributed_only"]
    assertion_authenticity: Literal["unknown"] = "unknown"
    identifier_namespace: Literal["unknown"] = "unknown"
    subject_resource_binding: Literal["unknown"] = "unknown"
    applicable_policy: Literal["unknown"] = "unknown"
    state: Literal["REVIEW_ONLY"] = "REVIEW_ONLY"


class ReferencePremiseRow(DomainModel):
    reference_id: Digest
    candidate_ids: Annotated[tuple[Digest, ...], Field(max_length=MAX_CANDIDATES)]
    coverage: Literal["retained_relevant_candidate", "no_retained_relevant_candidate"]
    identity_binding: Literal["unknown"] = "unknown"
    applicable_policy: Literal["unknown"] = "unknown"


def _project(review):
    # Only role-relevant members count, not unrelated roles in the native group.
    by_signal = defaultdict(set)
    candidates = []
    for c in review.identity.candidates:
        left, right = _ROLE_PAIRS[c.relation]
        a = tuple(m for m in c.members if m.role == left)
        b = tuple(m for m in c.members if m.role == right)
        shared = tuple(
            sorted({m.occurrence_id for m in a} & {m.occurrence_id for m in b})
        )
        for m in (*a, *b):
            by_signal[m.native_signal_id].add(c.native_relation_id)
        candidates.append(
            IdentityPremiseRow(
                candidate_id=c.native_relation_id,
                left_role=left,
                right_role=right,
                left_signal_ids=tuple(m.native_signal_id for m in a),
                right_signal_ids=tuple(m.native_signal_id for m in b),
                shared_occurrence_ids=shared,
                relation_context="same_occurrence_present"
                if shared
                else "distributed_only",
            )
        )
    references = []
    for ref in review.application.references.observations:
        ids = tuple(sorted(by_signal.get(ref.native_signal_id, ())))
        references.append(
            ReferencePremiseRow(
                reference_id=ref.id,
                candidate_ids=ids,
                coverage="retained_relevant_candidate"
                if ids
                else "no_retained_relevant_candidate",
            )
        )
    return tuple(candidates), tuple(references)


class IdentityPremiseReview(DomainModel):
    schema_version: Literal["identity-premise-review.g3b.v1"] = (
        "identity-premise-review.g3b.v1"
    )
    review: SubjectResourceReview
    candidates: Annotated[
        tuple[IdentityPremiseRow, ...], Field(max_length=MAX_CANDIDATES)
    ]
    references: Annotated[
        tuple[ReferencePremiseRow, ...], Field(max_length=MAX_OBSERVATIONS)
    ]
    incomplete: bool
    semantic_identity_verified: Literal[False] = False
    policy_verified: Literal[False] = False
    authorization_verified: Literal[False] = False
    finding_created: Literal[False] = False
    dispatch_enabled: Literal[False] = False

    @field_validator(
        "semantic_identity_verified",
        "policy_verified",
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
        if (self.candidates, self.references) != _project(self.review):
            raise ValueError("invalid_premise_projection")
        if self.incomplete != self.review.incomplete:
            raise ValueError("invalid_premise_completeness")
        return self


def build_identity_premise_review(
    source: ImportResult, *, manifest: ScopeManifest, acceptance: AcceptedScope
) -> IdentityPremiseReview:
    """One fresh native pass; no policy assumptions or new findings."""
    review = build_subject_resource_review(
        source, manifest=manifest, acceptance=acceptance
    )
    return _assemble_identity_premise_review(review)


def _assemble_identity_premise_review(review):
    candidates, references = _project(review)
    return IdentityPremiseReview(
        review=review,
        candidates=candidates,
        references=references,
        incomplete=review.incomplete,
    )
