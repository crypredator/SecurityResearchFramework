"""Question-level investigation routes, not evidence truth or suppression."""

from dataclasses import dataclass
from typing import Literal

from srf.knowledge.scope_import import AcceptedScope

from .cross_evidence_review import project_cross_evidence
from .research_review import ResearchReview

Route = Literal[
    "LOCAL_REVIEW_AND_CONTEXT", "INDEPENDENT_CONTEXT_REQUIRED", "UNKNOWN_ROUTE"
]

_LOCAL = frozenset(
    """
    actual_delivery actual_delivery_or_execution assertion_authenticity
    identifier_namespace resource_namespace resource_identity
    principal_like_response_identifies_caller target_assertion_meaning
    property_semantics operation_or_property_semantics classification
    capture_completeness backend_effect_and_causality intervening_event_influence
    """.split()
)
_INDEPENDENT = frozenset(
    """
    subject_entitlement tenant_membership applicable_policy business_policy
    same_authenticated_subject independent_object_policy_context
    independent_tenant_policy_context independent_classification_and_delivery_policy
    """.split()
)


def _route(token: str) -> Route:
    if token in _LOCAL:
        return "LOCAL_REVIEW_AND_CONTEXT"
    if token in _INDEPENDENT:
        return "INDEPENDENT_CONTEXT_REQUIRED"
    return "UNKNOWN_ROUTE"


@dataclass(frozen=True, repr=False)
class Obligation:
    token: str
    route: Route
    status: Literal["UNVERIFIED"] = "UNVERIFIED"


@dataclass(frozen=True, repr=False)
class QuestionObligations:
    question_id: str
    family: str
    kind: str
    occurrence_ids: tuple[str, ...]
    intervening_ids: tuple[str, ...]
    target_occurrence_id: str
    messages: tuple[tuple[str, str, str | None], ...]
    obligations: tuple[Obligation, ...]
    alternatives: tuple[str, ...]
    alternatives_status: Literal["UNASSESSED"] = "UNASSESSED"


@dataclass(frozen=True, repr=False)
class QuestionObligationReport:
    acceptance: AcceptedScope
    rows: tuple[QuestionObligations, ...]
    incomplete: bool


def project_question_obligations(review: ResearchReview) -> QuestionObligationReport:
    """Project exact questions from a fresh report; no raw-source authentication."""
    if type(review) is not ResearchReview:
        raise ValueError("invalid_obligation_report")
    # Revalidate nested model data, not merely existing model instances.
    review = ResearchReview.model_validate(review.model_dump())
    groups = project_cross_evidence(review)
    transport = {
        row.transport.occurrence_id: row.transport
        for row in review.policy.base.context.rows
    }
    membership = {}
    for group in groups:
        for question_id in group.question_ids + group.contrast_ids:
            if question_id in membership:
                raise ValueError("duplicate_obligation_question")
            membership[question_id] = group.occurrence_ids
    rows = {}

    def add(q, family, members, target, intervening=()):
        all_ids = members + intervening
        if (
            q.id in rows
            or len(all_ids) != len(set(all_ids))
            or target not in members
            or membership.get(q.id) != tuple(sorted(all_ids))
            or not set(all_ids) <= transport.keys()
        ):
            raise ValueError("invalid_obligation_membership")
        premises = set(q.unverified_premises)
        alternatives = set(q.unassessed_alternatives)
        if family in ("identity_policy", "delivery"):
            premises.add(q.evidence_gap)
        if intervening:
            premises.add("intervening_event_influence")
            alternatives.add("intervening_read_may_have_side_effects")
        messages = tuple(
            (ref, transport[ref].request_message_id, transport[ref].response_message_id)
            for ref in all_ids
        )
        rows[q.id] = QuestionObligations(
            q.id,
            family,
            q.kind,
            members,
            intervening,
            target,
            messages,
            tuple(Obligation(token, _route(token)) for token in sorted(premises)),
            tuple(sorted(alternatives)),
        )

    for evaluation in review.policy.base.evaluations:
        for q in evaluation.questions:
            add(
                q,
                "identity_policy",
                (evaluation.occurrence_id,),
                evaluation.occurrence_id,
            )
    for q in review.policy.questions:
        add(q, "delivery", (q.occurrence_id,), q.occurrence_id)
    inv = review.inventory
    for family, questions in (
        ("response_identity", inv.response_identity.questions),
        ("capability", inv.capabilities.questions),
    ):
        for q in questions:
            add(
                q,
                family,
                (q.anchor_occurrence_id, q.target_occurrence_id),
                q.target_occurrence_id,
            )
    for q in inv.invariants.questions:
        add(
            q,
            "business_invariant",
            q.occurrence_ids,
            q.target_occurrence_id,
            q.intervening_ids,
        )
    if rows.keys() != membership.keys():
        raise ValueError("invalid_obligation_coverage")
    return QuestionObligationReport(
        review.policy.base.context.acceptance,
        tuple(rows[key] for key in sorted(rows)),
        review.incomplete,
    )
