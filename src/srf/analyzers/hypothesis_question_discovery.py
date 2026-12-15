"""Generate bounded review questions from retained occurrence memberships."""

from typing import get_args

from srf.knowledge.scope_import import AcceptedScope

from .hypothesis_feature_context import MAX_CANDIDATES, HypothesisFeatureRow
from .hypothesis_question_models import (
    MAX_MEMBERSHIPS,
    MAX_OBSERVATIONS,
    MAX_OCCURRENCES,
    MAX_REFERENCES,
    GraphMembership,
    HypothesisQuestionError,
    QuestionContext,
    QuestionEvaluation,
    QuestionFeatureRow,
    QuestionKind,
    QuestionReport,
    ReviewQuestion,
    question_contract,
    question_id,
)
from .resource_observations import ResourceObservation


def _fields(model, cls):
    if type(model) is not cls or model.model_extra is not None:
        raise ValueError
    fields = model.__dict__
    declared = cls.model_fields
    if len(fields) != len(declared) or any(type(key) is not str for key in fields):
        raise ValueError
    if fields.keys() != declared.keys():
        raise ValueError
    return fields


def _labels(fields, cls, *names):
    for name in names:
        value = fields[name]
        if type(value) is not str or value not in get_args(
            cls.model_fields[name].annotation
        ):
            raise ValueError


def _digest(value):
    # The reconstructed model enforces the Digest alphabet.
    if type(value) is not str or len(value) != 64:
        raise ValueError


def _bounded_tuple(items, limit):
    if type(items) is not tuple or len(items) > limit:
        raise ValueError


def _checked_scope(scope: AcceptedScope) -> AcceptedScope:
    fields = _fields(scope, AcceptedScope)
    if scope.analyst_accepted is not True or scope.authorization_verified is not False:
        raise ValueError
    for name in (
        "case_digest",
        "receipt_id",
        "blob_id",
        "snapshot_digest",
        "scope_digest",
    ):
        _digest(fields[name])
    return AcceptedScope(**fields)


def _checked_graph(member: GraphMembership) -> GraphMembership:
    fields = _fields(member, GraphMembership)
    _digest(member.id)
    _labels(fields, GraphMembership, "kind")
    return GraphMembership(**fields)


def _checked_reference(reference: ResourceObservation) -> ResourceObservation:
    fields = _fields(reference, ResourceObservation)
    for name in ("id", "occurrence_id", "request_message_id", "native_signal_id"):
        _digest(fields[name])
    _labels(fields, ResourceObservation, "role", "source_field", "trust_label", "state")
    return ResourceObservation(**fields)


def _checked_row(
    row: QuestionFeatureRow, graph_left: int, references_left: int, candidates_left: int
) -> QuestionFeatureRow:
    _fields(row, QuestionFeatureRow)
    _bounded_tuple(row.graph, min(MAX_OBSERVATIONS, graph_left))
    _bounded_tuple(row.references, min(MAX_REFERENCES, references_left))

    transport = row.transport
    fields = _fields(transport, HypothesisFeatureRow)
    _digest(transport.occurrence_id)
    _digest(transport.request_message_id)
    if transport.response_message_id is not None:
        _digest(transport.response_message_id)
    status = transport.response_status
    if status is not None and (type(status) is not int or not 100 <= status <= 599):
        raise ValueError
    if type(transport.redirect_observed) is not bool:
        raise ValueError
    _labels(fields, HypothesisFeatureRow, "method", "response_class", "representation")
    _bounded_tuple(transport.graph_observation_ids, len(row.graph))
    _bounded_tuple(transport.reference_ids, len(row.references))
    _bounded_tuple(
        transport.identity_candidate_ids, min(MAX_CANDIDATES, candidates_left)
    )
    for ids in (
        transport.graph_observation_ids,
        transport.reference_ids,
        transport.identity_candidate_ids,
    ):
        for ref in ids:
            _digest(ref)

    return QuestionFeatureRow(
        transport=HypothesisFeatureRow(**fields),
        graph=tuple(_checked_graph(member) for member in row.graph),
        references=tuple(_checked_reference(ref) for ref in row.references),
    )


def _validated_context(context: QuestionContext) -> QuestionContext:
    try:
        fields = _fields(context, QuestionContext)
        _labels(fields, QuestionContext, "schema_version")
        _bounded_tuple(context.rows, MAX_OCCURRENCES)
        if type(context.upstream_incomplete) is not bool:
            raise ValueError
        scope = _checked_scope(context.acceptance)

        # Charge aggregate memberships before expanding the next unchecked row.
        graph_left = MAX_MEMBERSHIPS
        references_left = MAX_REFERENCES
        candidates_left = 16384  # QuestionContext's total identity membership cap.
        rows = []
        for item in context.rows:
            checked = _checked_row(item, graph_left, references_left, candidates_left)
            rows.append(checked)
            graph_left -= len(checked.graph)
            references_left -= len(checked.references)
            candidates_left -= len(checked.transport.identity_candidate_ids)

        # Enforces cross-row uniqueness, consistent graph kinds and completeness.
        return QuestionContext(**(fields | {"acceptance": scope, "rows": tuple(rows)}))
    except (ValueError, TypeError, KeyError, AttributeError, OverflowError):
        pass
    raise HypothesisQuestionError("invalid_question_context")


def _question(
    scope: AcceptedScope,
    occurrence_id: str,
    kind: QuestionKind,
    references: tuple[str, ...],
    structural: tuple[str, ...] = (),
) -> ReviewQuestion:
    premises, alternatives, gap = question_contract(kind)
    return ReviewQuestion(
        id=question_id(scope, occurrence_id, kind),
        kind=kind,
        reference_ids=references,
        structural_ids=structural,
        unverified_premises=premises,
        unassessed_alternatives=alternatives,
        evidence_gap=gap,
    )


def _evaluate(scope: AcceptedScope, row: QuestionFeatureRow) -> QuestionEvaluation:
    transport = row.transport
    occurrence_id = transport.occurrence_id
    questions = []
    if transport.response_status is None:
        disposition = "transport_unknown"
    elif (
        transport.method != "GET"
        or transport.response_status != 200
        or transport.redirect_observed
    ):
        disposition = "unsupported_transport"
    elif transport.representation != "available":
        disposition = "representation_unavailable"
    else:
        # Filtering the validated tuples preserves every anchor in canonical order.
        objects = tuple(
            ref.id
            for ref in row.references
            if ref.role in ("user_reference", "resource_reference")
        )
        tenants = tuple(
            ref.id for ref in row.references if ref.role == "tenant_reference"
        )
        structural = tuple(
            member.id for member in row.graph if member.kind == "structural"
        )
        if objects or structural:
            questions.append(
                _question(scope, occurrence_id, "object_policy", objects, structural)
            )
        if tenants:
            questions.append(_question(scope, occurrence_id, "tenant_policy", tenants))
        disposition = "review_questions" if questions else "no_supported_anchor"

    return QuestionEvaluation(
        occurrence_id=occurrence_id, disposition=disposition, questions=tuple(questions)
    )


def discover_policy_questions(context: QuestionContext) -> QuestionReport:
    """Keep the complete inventory and ask only occurrence-local policy questions."""
    context = _validated_context(context)
    return QuestionReport(
        context=context,
        evaluations=tuple(_evaluate(context.acceptance, row) for row in context.rows),
        incomplete=context.upstream_incomplete,
    )
