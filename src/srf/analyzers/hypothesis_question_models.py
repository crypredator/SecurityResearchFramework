"""H1b typed review questions; no inferred authorization or rule applicability."""

from typing import Annotated, Literal

from pydantic import Field, field_validator, model_validator

from srf.core.models import Digest, DomainModel, identity
from srf.knowledge.scope_import import AcceptedScope

from .evidence_dependency_models import (
    MAX_MEMBERSHIPS,
    MAX_OBSERVATIONS,
    MAX_OCCURRENCES,
    Kind,
)
from .hypothesis_feature_context import HypothesisFeatureRow
from .resource_observations import MAX_OBSERVATIONS as MAX_REFERENCES
from .resource_observations import ResourceObservation

QuestionKind = Literal["object_policy", "tenant_policy"]
Disposition = Literal[
    "transport_unknown",
    "unsupported_transport",
    "representation_unavailable",
    "no_supported_anchor",
    "review_questions",
]
Premise = Literal[
    "assertion_authenticity",
    "identifier_namespace",
    "resource_identity",
    "subject_entitlement",
    "tenant_membership",
    "applicable_policy",
    "actual_delivery",
]
Alternative = Literal[
    "authorized_or_public_delivery",
    "delegated_access",
    "shared_tenant_policy",
    "unrelated_identifier",
    "nonprotected_projection",
]
QuestionGap = Literal[
    "independent_object_policy_context", "independent_tenant_policy_context"
]


class HypothesisQuestionError(ValueError):
    """Fixed local diagnostic."""


class GraphMembership(DomainModel):
    id: Digest
    kind: Kind


class QuestionFeatureRow(DomainModel):
    transport: HypothesisFeatureRow
    graph: Annotated[tuple[GraphMembership, ...], Field(max_length=MAX_OBSERVATIONS)]
    references: Annotated[
        tuple[ResourceObservation, ...], Field(max_length=MAX_REFERENCES)
    ]

    @model_validator(mode="after")
    def consistent(self):
        row = self.transport
        if (
            tuple(g.id for g in self.graph) != row.graph_observation_ids
            or tuple(r.id for r in self.references) != row.reference_ids
            or any(
                (r.occurrence_id, r.request_message_id)
                != (row.occurrence_id, row.request_message_id)
                for r in self.references
            )
        ):
            raise ValueError("invalid_question_membership")
        return self


class QuestionContext(DomainModel):
    schema_version: Literal["hypothesis-question-context.h1b.v1"] = (
        "hypothesis-question-context.h1b.v1"
    )
    acceptance: AcceptedScope
    rows: Annotated[tuple[QuestionFeatureRow, ...], Field(max_length=MAX_OCCURRENCES)]
    upstream_incomplete: bool

    @model_validator(mode="after")
    def consistent(self):
        ids = tuple(r.transport.occurrence_id for r in self.rows)
        messages = [
            m
            for r in self.rows
            for m in (r.transport.request_message_id, r.transport.response_message_id)
            if m is not None
        ]
        graph = {}
        for r in self.rows:
            for g in r.graph:
                if graph.setdefault(g.id, g.kind) != g.kind:
                    raise ValueError("inconsistent_graph_kind")
        ref_ids = [ref.id for r in self.rows for ref in r.references]
        if (
            ids != tuple(sorted(set(ids)))
            or len(messages) != len(set(messages))
            or len(ref_ids) != len(set(ref_ids))
            or len(ref_ids) > MAX_REFERENCES
            or len(graph) > MAX_OBSERVATIONS
            or sum(len(r.graph) for r in self.rows) > MAX_MEMBERSHIPS
            or sum(len(r.transport.identity_candidate_ids) for r in self.rows) > 16384
            or self.acceptance.analyst_accepted is not True
            or self.acceptance.authorization_verified is not False
            or (
                not self.upstream_incomplete
                and any(
                    r.transport.representation in ("unknown", "unavailable")
                    for r in self.rows
                )
            )
        ):
            raise ValueError("invalid_question_context")
        return self


def question_contract(kind: QuestionKind):
    common = (
        "actual_delivery",
        "applicable_policy",
        "assertion_authenticity",
        "identifier_namespace",
        "resource_identity",
    )
    alternatives = (
        "authorized_or_public_delivery",
        "nonprotected_projection",
        "unrelated_identifier",
    )
    if kind == "object_policy":
        return (
            tuple(sorted((*common, "subject_entitlement"))),
            tuple(sorted((*alternatives, "delegated_access"))),
            "independent_object_policy_context",
        )
    if kind == "tenant_policy":
        return (
            tuple(sorted((*common, "tenant_membership"))),
            tuple(sorted((*alternatives, "shared_tenant_policy"))),
            "independent_tenant_policy_context",
        )
    raise ValueError("invalid_question_kind")


def question_id(acceptance, occurrence_id, kind):
    return identity(
        "hypothesis-review-question.h1b.v1",
        acceptance.case_digest,
        acceptance.receipt_id,
        acceptance.blob_id,
        acceptance.snapshot_digest,
        acceptance.scope_digest,
        occurrence_id,
        kind,
    )


class ReviewQuestion(DomainModel):
    id: Digest
    kind: QuestionKind
    reference_ids: Annotated[tuple[Digest, ...], Field(max_length=MAX_REFERENCES)]
    structural_ids: Annotated[tuple[Digest, ...], Field(max_length=MAX_OBSERVATIONS)]
    unverified_premises: Annotated[tuple[Premise, ...], Field(max_length=7)]
    unassessed_alternatives: Annotated[tuple[Alternative, ...], Field(max_length=5)]
    evidence_gap: QuestionGap
    state: Literal["REVIEW_ONLY"] = "REVIEW_ONLY"
    rule_applicability: Literal["UNKNOWN"] = "UNKNOWN"

    @model_validator(mode="after")
    def consistent(self):
        for ids in (self.reference_ids, self.structural_ids):
            if ids != tuple(sorted(set(ids))):
                raise ValueError("invalid_question_anchors")
        if not (self.reference_ids or self.structural_ids):
            raise ValueError("missing_question_anchors")
        if self.kind == "tenant_policy" and self.structural_ids:
            raise ValueError("invalid_tenant_anchors")
        if (
            self.unverified_premises,
            self.unassessed_alternatives,
            self.evidence_gap,
        ) != question_contract(self.kind):
            raise ValueError("invalid_question_contract")
        return self


class QuestionEvaluation(DomainModel):
    occurrence_id: Digest
    disposition: Disposition
    questions: Annotated[tuple[ReviewQuestion, ...], Field(max_length=2)]

    @model_validator(mode="after")
    def consistent(self):
        kinds = tuple(q.kind for q in self.questions)
        if kinds != tuple(sorted(set(kinds))) or bool(kinds) != (
            self.disposition == "review_questions"
        ):
            raise ValueError("invalid_question_evaluation")
        return self


class QuestionReport(DomainModel):
    schema_version: Literal["hypothesis-question-report.h1b.v1"] = (
        "hypothesis-question-report.h1b.v1"
    )
    context: QuestionContext
    evaluations: Annotated[
        tuple[QuestionEvaluation, ...], Field(max_length=MAX_OCCURRENCES)
    ]
    incomplete: bool
    applicability_verified: Literal[False] = False
    authorization_verified: Literal[False] = False
    independent_corroboration_verified: Literal[False] = False
    evidence_provenance_verified: Literal[False] = False
    finding_created: Literal[False] = False
    dispatch_enabled: Literal[False] = False

    @field_validator(
        "applicability_verified",
        "authorization_verified",
        "independent_corroboration_verified",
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
        if (
            tuple(e.occurrence_id for e in self.evaluations)
            != tuple(r.transport.occurrence_id for r in self.context.rows)
            or self.incomplete != self.context.upstream_incomplete
        ):
            raise ValueError("invalid_question_report")
        for evaluation, row in zip(self.evaluations, self.context.rows, strict=True):
            for q in evaluation.questions:
                if (
                    q.id
                    != question_id(
                        self.context.acceptance, evaluation.occurrence_id, q.kind
                    )
                    or not set(q.reference_ids) <= {r.id for r in row.references}
                    or not set(q.structural_ids)
                    <= {g.id for g in row.graph if g.kind == "structural"}
                ):
                    raise ValueError("invalid_question_binding")
        return self
