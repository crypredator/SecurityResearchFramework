"""Compare declared premises of bounded, already evaluated read-rule scenarios."""

from collections import defaultdict
from itertools import combinations
from operator import attrgetter

from srf.core.models import identity

from .policy_premise_models import (
    MAX_NATIVE_EVIDENCE_IDS,
    MAX_PREMISE_FIELDS,
    MAX_PREMISE_VALUE_CHARS,
    MAX_SCENARIOS,
    PolicyPremiseInput,
    PolicyPremiseReasoningError,
    PolicyPremiseReport,
    PolicyPremiseScenarioInput,
    PolicyPremiseScenarioSummary,
    PremiseComparison,
    PremiseValue,
    SemanticContextGroup,
    _conclusion,
    _interpretation,
    _outcome_relation,
)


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


def _tuple(value, limit, *, minimum=0):
    if type(value) is not tuple or not minimum <= len(value) <= limit:
        raise ValueError


def _label(value):
    # All closed vocabularies fit within this bound. The rebuilt model applies
    # the exact Literal constraint after the primitive type and size check.
    if type(value) is not str or not 0 < len(value) <= MAX_PREMISE_VALUE_CHARS:
        raise ValueError


def _digest(value):
    if type(value) is not str or len(value) != 64:
        raise ValueError


def _premise(item: PremiseValue) -> PremiseValue:
    fields = _fields(item, PremiseValue)
    _label(fields["field"])
    # The model's pre-validator checks exact scalar types and bounds; its
    # private value field must be supplied even though serialization omits it.
    return PremiseValue(**fields)


def _scenario(row: PolicyPremiseScenarioInput) -> PolicyPremiseScenarioInput:
    fields = _fields(row, PolicyPremiseScenarioInput)
    if row.context_digest is not None:
        _digest(row.context_digest)
    for label in (row.native_outcome, row.diagnostic, row.premise_document_status):
        _label(label)
    _tuple(row.premises, MAX_PREMISE_FIELDS)
    _tuple(row.native_evidence_ids, MAX_NATIVE_EVIDENCE_IDS)
    for evidence_id in row.native_evidence_ids:
        _digest(evidence_id)
    premises = tuple(_premise(item) for item in row.premises)
    return PolicyPremiseScenarioInput(**(fields | {"premises": premises}))


def _request(request: PolicyPremiseInput) -> PolicyPremiseInput:
    fields = _fields(request, PolicyPremiseInput)
    _label(request.schema_version)
    _label(request.rule_id)
    _digest(request.descriptor_digest)
    if type(request.revision) is not int:
        raise ValueError
    _tuple(request.requirements, 32, minimum=1)
    _tuple(request.alternatives, 16, minimum=1)
    _tuple(request.scenarios, MAX_SCENARIOS, minimum=1)
    for label in (*request.requirements, *request.alternatives):
        _label(label)
    scenarios = tuple(_scenario(row) for row in request.scenarios)
    return PolicyPremiseInput(**(fields | {"scenarios": scenarios}))


def _summary(row: PolicyPremiseScenarioInput) -> PolicyPremiseScenarioSummary:
    candidate = None
    if row.native_outcome == "refuted":
        # Input validation has checked the diagnostic against the selected rule.
        candidate = {
            "owner_authorized": "authorized_owner",
            "role_authorized": "authorized_role",
        }[row.diagnostic]
    return PolicyPremiseScenarioSummary(
        context_digest=row.context_digest,
        native_outcome=row.native_outcome,
        diagnostic=row.diagnostic,
        premise_document_status=row.premise_document_status,
        premise_fields=tuple(item.field for item in row.premises),
        native_evidence_ids=row.native_evidence_ids,
        conditional_alternative_candidate=candidate,
        alternative_basis="accepted_context_native_refutation" if candidate else None,
    )


def _typed_value(item: PremiseValue):
    # Including the type prevents Python's True == 1 and False == 0 aliases
    # both in pairwise equality and in the local semantic-group dictionary.
    return type(item.value), item.value


def _comparison(
    left: PolicyPremiseScenarioInput, right: PolicyPremiseScenarioInput
) -> PremiseComparison:
    parsed = left.premise_document_status == right.premise_document_status == "parsed"
    changed = []
    unchanged = []
    if parsed:
        # Both inputs have the same complete, canonical field sequence.
        for a, b in zip(left.premises, right.premises, strict=True):
            if _typed_value(a) == _typed_value(b):
                unchanged.append(a.field)
            else:
                changed.append(a.field)
    return PremiseComparison(
        left_context_digest=left.context_digest,
        right_context_digest=right.context_digest,
        changed_fields=tuple(changed),
        unchanged_fields=tuple(unchanged),
        outcome_relation=_outcome_relation(left.native_outcome, right.native_outcome),
        interpretation=_interpretation(left, right, changed, parsed),
    )


def _semantic_groups(request: PolicyPremiseInput) -> tuple[SemanticContextGroup, ...]:
    members = defaultdict(list)
    for row in request.scenarios:
        if row.premise_document_status == "parsed":
            vector = tuple(_typed_value(item) for item in row.premises)
            members[vector].append(row)

    groups = []
    for rows in members.values():
        if len(rows) >= 2:
            # Members retain the validated input's digest order. Only document
            # identities, never the transient vector, enter the public group ID.
            digests = tuple(row.context_digest for row in rows)
            groups.append(
                SemanticContextGroup(
                    group_id=identity(
                        "policy-premise-semantic-group.g3c.v1",
                        request.rule_id,
                        *digests,
                    ),
                    context_digests=digests,
                    outcome_variation=len({row.native_outcome for row in rows}) > 1,
                )
            )
    return tuple(sorted(groups, key=attrgetter("group_id")))


def analyze_policy_premises(request: PolicyPremiseInput) -> PolicyPremiseReport:
    """Describe conditional outcome and premise variation without assigning cause."""
    try:
        request = _request(request)
        documents = (row for row in request.scenarios if row.context_digest is not None)
        return PolicyPremiseReport(
            rule_id=request.rule_id,
            revision=request.revision,
            descriptor_digest=request.descriptor_digest,
            requirements=request.requirements,
            alternatives=request.alternatives,
            scenarios=tuple(_summary(row) for row in request.scenarios),
            comparisons=tuple(_comparison(a, b) for a, b in combinations(documents, 2)),
            equivalent_context_groups=_semantic_groups(request),
            conclusion=_conclusion(row.native_outcome for row in request.scenarios),
            incomplete=any(
                row.premise_document_status != "parsed"
                or row.native_outcome not in ("evidence_satisfied", "refuted")
                for row in request.scenarios
            ),
        )
    except (ValueError, TypeError, KeyError, AttributeError, OverflowError):
        pass
    raise PolicyPremiseReasoningError("invalid_input")
