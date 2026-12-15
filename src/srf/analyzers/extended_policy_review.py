"""One-pass object/tenant review plus native-sensitive delivery questions."""

from collections import defaultdict
from typing import Annotated, Literal

from pydantic import Field, field_validator, model_validator

from srf.core.models import Digest, DomainModel, identity
from srf.integrations.http.models import ImportResult
from srf.knowledge.scope_import import AcceptedScope
from srf.knowledge.scope_models import ScopeManifest

from ._shared_application_analysis import _compose_application_full
from .delivery_policy_context import DeliveryPolicyContext, DeliveryPolicyError
from .evidence_dependency_models import MAX_OCCURRENCES
from .hypothesis_feature_context import _project_hypothesis_features
from .hypothesis_question_context import _project_question_context
from .hypothesis_question_discovery import discover_policy_questions
from .hypothesis_question_models import QuestionReport
from .identity_premise_review import _assemble_identity_premise_review
from .passive_catalog import MAX_ITEMS
from .subject_resource_review import _assemble_subject_resource_review

DeliveryKind = Literal["property_policy", "sensitive_policy"]


class DeliveryQuestion(DomainModel):
    id: Digest
    occurrence_id: Digest
    response_message_id: Digest
    kind: DeliveryKind
    signal_ids: Annotated[tuple[Digest, ...], Field(min_length=1, max_length=MAX_ITEMS)]
    state: Literal["REVIEW_ONLY"] = "REVIEW_ONLY"
    rule_applicability: Literal["UNKNOWN"] = "UNKNOWN"
    evidence_gap: Literal["independent_classification_and_delivery_policy"] = (
        "independent_classification_and_delivery_policy"
    )
    unverified_premises: tuple[
        Literal["classification"],
        Literal["actual_delivery"],
        Literal["subject_entitlement"],
        Literal["applicable_policy"],
        Literal["property_semantics"],
    ] = (
        "classification",
        "actual_delivery",
        "subject_entitlement",
        "applicable_policy",
        "property_semantics",
    )
    unassessed_alternatives: tuple[
        Literal["authorized_or_public_delivery"],
        Literal["placeholder_or_false_pattern"],
        Literal["nonprotected_projection"],
    ] = (
        "authorized_or_public_delivery",
        "placeholder_or_false_pattern",
        "nonprotected_projection",
    )


def _questions(base, delivery):
    binding = base.context.acceptance
    if delivery.acceptance != binding:
        raise ValueError("invalid_delivery_binding")
    rows = {r.transport.occurrence_id: r.transport for r in base.context.rows}
    grouped = defaultdict(list)
    for anchor in delivery.anchors:
        row = rows.get(anchor.occurrence_id)
        if row is None or row.response_message_id != anchor.response_message_id:
            raise ValueError("invalid_delivery_message")
        if (
            row.method != "GET"
            or row.response_status != 200
            or row.redirect_observed
            or row.representation != "available"
        ):
            continue
        grouped[row.occurrence_id, "sensitive_policy"].append(anchor.signal_id)
        if anchor.json_property_hint:
            grouped[row.occurrence_id, "property_policy"].append(anchor.signal_id)
    return tuple(
        DeliveryQuestion(
            id=identity(
                "delivery-policy-question.h2.v1",
                binding.case_digest,
                binding.receipt_id,
                binding.blob_id,
                binding.snapshot_digest,
                binding.scope_digest,
                occurrence,
                kind,
            ),
            occurrence_id=occurrence,
            response_message_id=rows[occurrence].response_message_id,
            kind=kind,
            signal_ids=tuple(sorted(ids)),
        )
        for (occurrence, kind), ids in sorted(grouped.items())
    )


class ExtendedPolicyReview(DomainModel):
    schema_version: Literal["extended-policy-review.h2.v1"] = (
        "extended-policy-review.h2.v1"
    )
    base: QuestionReport
    delivery: DeliveryPolicyContext
    questions: Annotated[
        tuple[DeliveryQuestion, ...], Field(max_length=2 * MAX_OCCURRENCES)
    ]
    incomplete: bool
    applicability_verified: Literal[False] = False
    authorization_verified: Literal[False] = False
    evidence_provenance_verified: Literal[False] = False
    finding_created: Literal[False] = False
    dispatch_enabled: Literal[False] = False

    @field_validator(
        "applicability_verified",
        "authorization_verified",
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
        if self.questions != _questions(
            self.base, self.delivery
        ) or self.incomplete != bool(
            self.base.incomplete or self.delivery.unresolved_count
        ):
            raise ValueError("invalid_extended_review")
        return self


def build_extended_policy_review(
    source: ImportResult, *, manifest: ScopeManifest, acceptance: AcceptedScope
) -> ExtendedPolicyReview:
    """One native pass. Existing H1b output unchanged; no new finding logic."""
    scope, graph, refs, identity_report, delivery = _compose_application_full(
        source,
        manifest=manifest,
        acceptance=acceptance,
        include_identity=True,
        include_delivery=True,
    )
    return _assemble_extended_policy_review(
        source, scope, graph, refs, identity_report, delivery, acceptance
    )


def _assemble_extended_policy_review(
    source, scope, graph, refs, identity_report, delivery, acceptance
):
    if delivery is None or delivery.acceptance != acceptance:
        raise DeliveryPolicyError("invalid_delivery_binding")
    subject = _assemble_subject_resource_review(
        source, scope, graph, refs, identity_report
    )
    premise = _assemble_identity_premise_review(subject)
    features = _project_hypothesis_features(source, scope, premise)
    context = _project_question_context(features, acceptance)
    base = discover_policy_questions(context)
    if type(base) is not QuestionReport or base.context != context:
        raise DeliveryPolicyError("invalid_question_binding")
    return ExtendedPolicyReview(
        base=base,
        delivery=delivery,
        questions=_questions(base, delivery),
        incomplete=bool(base.incomplete or delivery.unresolved_count),
    )
