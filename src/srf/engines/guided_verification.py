"""Local-only orchestration of the seven bounded policy decision rules.

Shape matches are suggestions, never findings or inferred policy. A draft
contains source identity only, with missing independent premises left null.
"""

import hashlib
import json
from dataclasses import dataclass
from typing import Annotated, Literal

from pydantic import Field

from srf.analyzers import CoverageRequest, PrivacyPolicyV1, SourceLocator, SourceMapping
from srf.analyzers.pipeline import PipelineOptions, _preflight
from srf.core.models import DomainModel
from srf.core.validation import ResearchCase

from . import conflict_decision as conflict
from . import evidence_decision as access
from . import idempotency_decision as idem
from . import invariant_decision as invariant
from ._decision_models import (
    AcceptedContext,
    AssessmentInput,
    DecisionResult,
    OwnerDocument,
    RoleReadDocument,
    SecretReadDocument,
)
from .evidence_decision import _unique

Rule = Literal[
    "I01.owner-only-read.v1",
    "I02.privileged-read.v1",
    "I03.protected-field-read.v1",
    "D01.restricted-credential-read.v1",
    "business.required-relationship.v1",
    "business.idempotency-records.v1",
    "business.exclusive-projection.v1",
]
Ordinal = Annotated[int, Field(ge=0, le=511)]


@dataclass(frozen=True)
class _Rule:
    document: type
    assessment: type
    result: type
    evaluate: object
    assess: object
    method: str
    members: int
    coverage_slots: int
    schema: str
    policy: str
    nested: type | None = None
    semantic_id: object = None


_RULES = {
    "I01.owner-only-read.v1": _Rule(
        OwnerDocument,
        AssessmentInput,
        DecisionResult,
        access.evaluate_owner_only_read,
        access.assess_owner_only_read,
        "GET",
        1,
        2,
        "owner-only-read.v1",
        "owner_only_read",
    ),
    "I02.privileged-read.v1": _Rule(
        RoleReadDocument,
        AssessmentInput,
        DecisionResult,
        access.evaluate_privileged_read,
        access.assess_privileged_read,
        "GET",
        1,
        2,
        "role-restricted-read.v1",
        "role_only_operation_read",
    ),
    "I03.protected-field-read.v1": _Rule(
        RoleReadDocument,
        AssessmentInput,
        DecisionResult,
        access.evaluate_protected_field_read,
        access.assess_protected_field_read,
        "GET",
        1,
        2,
        "role-restricted-read.v1",
        "role_only_field_read",
    ),
    "D01.restricted-credential-read.v1": _Rule(
        SecretReadDocument,
        AssessmentInput,
        DecisionResult,
        access.evaluate_restricted_credential_read,
        access.assess_restricted_credential_read,
        "GET",
        1,
        1,
        "restricted-credential-read.v1",
        "owner_only_credential_read",
    ),
    "business.required-relationship.v1": _Rule(
        invariant.RelationshipDocument,
        invariant.RelationshipAssessment,
        invariant.RelationshipDecision,
        invariant.evaluate_required_relationship,
        invariant.assess_required_relationship,
        "PATCH",
        1,
        0,
        "required-relationship-context.v1",
        "required_equal_projection",
    ),
    "business.idempotency-records.v1": _Rule(
        idem.IdempotencyDocument,
        idem.IdempotencyAssessment,
        idem.IdempotencyDecision,
        idem.evaluate_idempotency_records,
        idem.assess_idempotency_records,
        "PATCH",
        2,
        0,
        "idempotency-record-context.v1",
        "one_effect_per_key_window",
        idem.AttestedRecord,
        idem.idempotency_fixture_profile_id,
    ),
    "business.exclusive-projection.v1": _Rule(
        conflict.ConflictDocument,
        conflict.ConflictAssessment,
        conflict.ConflictDecision,
        conflict.evaluate_conflicting_projections,
        conflict.assess_conflicting_projections,
        "PATCH",
        2,
        0,
        "exclusive-projection-context.v1",
        "exclusive_outcomes_per_resource_epoch_base",
        conflict.AttestedProjection,
        conflict.conflict_fixture_profile_id,
    ),
}

# Closed authored guidance. No exception messages, user strings, paths or
# captured fields are interpolated into the public projection.
_HINTS = {
    "invalid_input": "Check the local input and the declared context schema.",
    "invalid_config": (
        "Check the selected rule, exchange count and exact member locators."
    ),
    "incomplete_capture": (
        "Supply a complete local capture with the required exchanges."
    ),
    "context_missing": (
        "Complete the independent policy context using authorized local evidence."
    ),
    "context_unaccepted": (
        "Review the independent source and explicitly accept its exact digest."
    ),
    "scope_mismatch": (
        "Reconcile the case, origin, tenant, resource and operation policy."
    ),
    "coverage_missing": (
        "Check complete unique member coverage and privacy restrictions; do "
        "not bypass them."
    ),
    "delivery_unproven": (
        "Supply a complete matching observed response, not just a success status."
    ),
    "limit_reached": (
        "Use a bounded complete supported capture; do not ignore excluded evidence."
    ),
    "assessment_mismatch": (
        "Review the current claim, evidence references, policy and verified impact."
    ),
    "provenance_conflict": (
        "Use a fresh source case with consistent receipt and message provenance."
    ),
    "native_proof_unavailable": (
        "Review the native rule prerequisites and unresolved or incomplete proofs."
    ),
    "projection_context_mismatch": (
        "Reconcile the independent projection registry with the observed records."
    ),
    "record_context_mismatch": (
        "Reconcile the independent final-record registry and complete effect counts."
    ),
    "sensitive_evidence_unproven": (
        "Review the redacted detector evidence and independent audience classification."
    ),
    "unsupported_rule": "Select one of the registered decision rules.",
    "shape_mismatch": (
        "Select the supported operation and required complete exchange group."
    ),
    "context_ready": (
        "Complete the missing independent premises, then review and accept "
        "the document."
    ),
    "protected_state_disclosed": (
        "Review policy applicability, delivery, alternatives and impact "
        "before assessment."
    ),
    "restricted_credential_disclosed": (
        "Review the restricted audience and redacted disclosure evidence "
        "before assessment."
    ),
    "projection_violation": (
        "Review the declared projection policy and observed deviation before "
        "assessment."
    ),
    "attested_effect_violation": (
        "Review the independent final-record registry and one-effect policy "
        "before assessment."
    ),
    "attested_projection_conflict": (
        "Review the exclusive-outcome policy and registry; temporal relation "
        "is unknown."
    ),
    "owner_authorized": (
        "The selected owner allegation is refuted under the accepted context."
    ),
    "role_authorized": (
        "The selected role allegation is refuted under the accepted context."
    ),
    "projection_consistent": "Only the selected relationship allegation is refuted.",
    "attested_effect_consistent": (
        "Only the selected attested one-effect allegation is refuted."
    ),
    "attested_projection_consistent": (
        "Only the selected attested projection allegation is refuted."
    ),
    "analyst_confirmed": (
        "The explicit assessment applies to this evidence-bound finding only."
    ),
    "dependency_error": (
        "The local decision dependency returned an unusable result; review "
        "its contract."
    ),
}


class RuleOption(DomainModel):
    rule: Rule
    matching_shape: bool
    selectable_exchanges: Annotated[int, Field(ge=0, le=1000)]
    required_exchanges: Literal[1, 2]
    required_member_locators: Literal[0, 1, 2]


class GuidedCatalog(DomainModel):
    status: Literal["ready", "inconclusive"]
    diagnostic: str
    rules: tuple[RuleOption, ...] = ()


class VerificationPlan(DomainModel):
    rule: Rule | None = None
    status: Literal["context_required", "inconclusive"]
    diagnostic: str
    guidance: str
    missing_fields: tuple[str, ...] = ()
    required_member_locators: Literal[0, 1, 2] = 0
    draft_bytes: bytes | None = Field(default=None, exclude=True, repr=False)


class GuidedResult(DomainModel):
    rule: Rule | None = None
    status: Literal["context_required", "evidence_satisfied", "refuted", "inconclusive"]
    diagnostic: str
    guidance: str
    finding_count: Literal[0, 1] = 0
    confirmed_count: Literal[0, 1] = 0
    case: ResearchCase | None = Field(default=None, exclude=True, repr=False)
    native: (
        DecisionResult
        | invariant.RelationshipDecision
        | idem.IdempotencyDecision
        | conflict.ConflictDecision
        | None
    ) = Field(default=None, exclude=True, repr=False)


def _rule(value):
    return _RULES.get(value) if type(value) is str and len(value) <= 64 else None


def _gate(source):
    error = _preflight(source, PipelineOptions())
    if error in ("input_limit", "exchange_limit"):
        return "limit_reached"
    if error is not None:
        return "invalid_input"
    if source.status != "complete":
        return "incomplete_capture"
    c = source.case
    if (
        len(c.receipts) != 1
        or len(c.blobs) != 1
        or any(
            type(getattr(c, n)) is not tuple or getattr(c, n)
            for n in (
                "evidence",
                "contexts",
                "observations",
                "claims",
                "assessments",
                "findings",
            )
        )
    ):
        return "provenance_conflict"
    try:
        c.validate_links()
    except (ValueError, TypeError, AttributeError, KeyError):
        return "provenance_conflict"
    return None


def _pair(messages, row):
    if len(row.messages) != 2:
        return None
    req, resp = sorted(row.messages, key=lambda x: x.core.position)
    for slot, direction, msg in ((0, "request", req), (1, "response", resp)):
        if (
            msg.core.position != slot
            or msg.core.direction != direction
            or msg.core.occurrence_ids != (row.occurrence_id,)
            or messages.get(msg.core.id) != msg.core
        ):
            return None
    return req, resp


def _matching(source, spec, pairs):
    # Shape is intentionally not an assertion of policy applicability.
    count = sum(
        p is not None and p[0].method == spec.method and p[1].status == 200
        for p in pairs
    )
    if spec.coverage_slots:
        return count
    return count if count == len(source.exchanges) == spec.members else 0


def list_verification_options(source):
    """Suggest rule shapes without exposing traffic or inferring authorization."""
    try:
        error = _gate(source)
        if error:
            return GuidedCatalog(status="inconclusive", diagnostic=error)
        messages = {m.id: m for m in source.case.messages}
        pairs = tuple(_pair(messages, row) for row in source.exchanges)
        options = []
        for name, spec in _RULES.items():
            n = _matching(source, spec, pairs)
            options.append(
                RuleOption(
                    rule=name,
                    matching_shape=n > 0,
                    selectable_exchanges=n,
                    required_exchanges=spec.members,
                    required_member_locators=spec.coverage_slots,
                )
            )
        return GuidedCatalog(
            status="ready", diagnostic="context_ready", rules=tuple(options)
        )
    except (
        ValueError,
        TypeError,
        AttributeError,
        KeyError,
        IndexError,
        RecursionError,
    ):
        return GuidedCatalog(status="inconclusive", diagnostic="invalid_input")


def _binding(row, pair):
    return dict(
        occurrence_id=row.occurrence_id,
        request_id=pair[0].core.id,
        response_id=pair[1].core.id,
    )


def _selection(source, spec, positions):
    if (
        type(positions) is not tuple
        or len(positions) != spec.members
        or any(
            type(i) is not int or not 0 <= i < len(source.exchanges) for i in positions
        )
        or len(set(positions)) != len(positions)
        or (
            not spec.coverage_slots and positions != tuple(range(len(source.exchanges)))
        )
    ):
        return None
    messages = {m.id: m for m in source.case.messages}
    selected = tuple(
        (source.exchanges[i], _pair(messages, source.exchanges[i])) for i in positions
    )
    if any(
        p is None or p[0].method != spec.method or p[1].status != 200
        for _, p in selected
    ):
        return None
    return selected


def _plan_error(rule, code):
    return VerificationPlan(
        rule=rule, status="inconclusive", diagnostic=code, guidance=_HINTS[code]
    )


def prepare_verification(source, *, rule, positions):
    """Create an intentionally incomplete local JSON draft, never an attestation."""
    spec = _rule(rule)
    if spec is None:
        return _plan_error(None, "unsupported_rule")
    try:
        error = _gate(source)
        if error:
            return _plan_error(rule, error)
        selected = _selection(source, spec, positions)
        if selected is None:
            return _plan_error(rule, "shape_mismatch")
        draft = dict.fromkeys(spec.document.model_fields)
        draft.update(
            schema_version=spec.schema,
            policy=spec.policy,
            case=source.case.case,
            blob_id=source.receipt.blob_id,
            receipt_id=source.receipt.id,
        )
        if spec.coverage_slots:
            draft["resource_numeric_domain"] = "unspecified"
        if spec.members == 1:
            draft.update(_binding(*selected[0]))
        else:
            for name, item in zip(("first", "second"), selected, strict=True):
                member = dict.fromkeys(spec.nested.model_fields)
                member.update(_binding(*item))
                draft[name] = member
            draft["profile_semantic_id"] = spec.semantic_id()
        missing = []
        for name, value in draft.items():
            if value is None:
                missing.append(name)
            elif type(value) is dict:
                missing.extend(name + "." + k for k, v in value.items() if v is None)
        raw = json.dumps(draft, indent=2, ensure_ascii=True).encode("utf-8")
        if len(raw) > 16384:
            return _plan_error(rule, "limit_reached")
        return VerificationPlan(
            rule=rule,
            status="context_required",
            diagnostic="context_ready",
            guidance=_HINTS["context_ready"],
            missing_fields=tuple(missing),
            required_member_locators=spec.coverage_slots,
            draft_bytes=raw,
        )
    except (
        ValueError,
        TypeError,
        AttributeError,
        KeyError,
        IndexError,
        RecursionError,
    ):
        return _plan_error(rule, "invalid_input")


def _result(rule, code, status="inconclusive"):
    return GuidedResult(
        rule=rule, status=status, diagnostic=code, guidance=_HINTS[code]
    )


def _matches_document(source, doc, spec, selected):
    if (doc.case, doc.blob_id, doc.receipt_id) != (
        source.case.case,
        source.receipt.blob_id,
        source.receipt.id,
    ):
        return False
    members = (doc,) if spec.members == 1 else (doc.first, doc.second)
    return all(
        _binding(*item)
        == {
            "occurrence_id": member.occurrence_id,
            "request_id": member.request_id,
            "response_id": member.response_id,
        }
        for item, member in zip(selected, members, strict=True)
    )


def _read_configuration(doc, spec, ordinals):
    # This constructs mapping requests from explicit accepted document fields
    # and explicitly selected ordinals. It never searches for secret values.
    if (
        type(ordinals) is not tuple
        or len(ordinals) != spec.coverage_slots
        or any(type(i) is not int or not 0 <= i <= 511 for i in ordinals)
        or len(set(ordinals)) != len(ordinals)
    ):
        raise ValueError("invalid_config")
    fields = ((doc.resource_field, doc.resource_id, "resource_identity_comparison"),)
    if spec.coverage_slots == 2:
        fields += ((doc.protected_field, doc.protected_value, "state_comparison"),)
    mappings = tuple(
        SourceMapping(
            name=name,
            kind="response_json_member",
            operand={str: "string", int: "integer", bool: "boolean"}[type(value)],
            usage=usage,
            numeric_domain=(
                "sequence_number"
                if type(value) is int
                and usage == "resource_identity_comparison"
                and doc.resource_numeric_domain == "sequence_number"
                else "quantity"
                if type(value) is int
                else "unspecified"
            ),
        )
        for name, value, usage in fields
    )
    requests = tuple(
        CoverageRequest(
            mapping_ref=i,
            usage=m.usage,
            locator=SourceLocator(
                occurrence_id=doc.occurrence_id,
                message_id=doc.response_id,
                direction="response",
                slot=1,
                kind="response_json_member",
                ordinal=ordinal,
            ),
        )
        for i, (m, ordinal) in enumerate(zip(mappings, ordinals, strict=True))
    )
    return dict(requests=requests, policy=PrivacyPolicyV1(mappings=mappings))


_POSITIVE = {
    "I01.owner-only-read.v1": "protected_state_disclosed",
    "I02.privileged-read.v1": "protected_state_disclosed",
    "I03.protected-field-read.v1": "protected_state_disclosed",
    "D01.restricted-credential-read.v1": "restricted_credential_disclosed",
    "business.required-relationship.v1": "projection_violation",
    "business.idempotency-records.v1": "attested_effect_violation",
    "business.exclusive-projection.v1": "attested_projection_conflict",
}
_NEGATIVE = {
    "I01.owner-only-read.v1": "owner_authorized",
    "I02.privileged-read.v1": "role_authorized",
    "I03.protected-field-read.v1": "role_authorized",
    "D01.restricted-credential-read.v1": "owner_authorized",
    "business.required-relationship.v1": "projection_consistent",
    "business.idempotency-records.v1": "attested_effect_consistent",
    "business.exclusive-projection.v1": "attested_projection_consistent",
}
_INCONCLUSIVE = frozenset(
    {
        "invalid_input",
        "invalid_config",
        "incomplete_capture",
        "context_unaccepted",
        "scope_mismatch",
        "coverage_missing",
        "delivery_unproven",
        "limit_reached",
        "assessment_mismatch",
        "provenance_conflict",
        "native_proof_unavailable",
        "projection_context_mismatch",
        "record_context_mismatch",
        "sensitive_evidence_unproven",
    }
)


def _project(rule, spec, native, reviewed, source):
    # All evaluations are fresh and own their source/configuration.
    if type(native) is not spec.result or native.rule != rule:
        return _result(rule, "dependency_error")
    code, status, case = native.diagnostic, native.status, native.case
    expected = {
        "evidence_satisfied": {"analyst_confirmed" if reviewed else _POSITIVE[rule]},
        "refuted": {_NEGATIVE[rule]},
        "inconclusive": _INCONCLUSIVE,
    }
    if status not in expected or code not in expected[status]:
        return _result(rule, "dependency_error")
    if status != "evidence_satisfied":
        if case is not None or native.claim_id is not None:
            return _result(rule, "dependency_error")
        return _result(rule, code, status)
    if (
        type(case) is not ResearchCase
        or case.case != source.case.case
        or source.receipt not in case.receipts
        or len(case.findings) != 1
        or len(case.claims) != 1
    ):
        return _result(rule, "dependency_error")
    case.validate_links()
    finding = case.findings[0]
    confirmed = finding.status == "Confirmed Vulnerability"
    if (
        native.claim_id != case.claims[0].id
        or finding.claim_ids != (native.claim_id,)
        or confirmed != reviewed
        or finding.status
        != ("Confirmed Vulnerability" if reviewed else "Potential Finding")
        or len(case.assessments) != int(confirmed)
    ):
        return _result(rule, "dependency_error")
    return GuidedResult(
        rule=rule,
        status=status,
        diagnostic=code,
        guidance=_HINTS[code],
        finding_count=1,
        confirmed_count=int(confirmed),
        case=case,
        native=native,
    )


def _run(
    source,
    rule,
    positions,
    context_bytes,
    accepted_context,
    member_ordinals,
    assessment,
):
    spec = _rule(rule)
    if spec is None:
        return _result(None, "unsupported_rule")
    try:
        error = _gate(source)
        if error:
            return _result(rule, error)
        selected = _selection(source, spec, positions)
        if selected is None:
            return _result(rule, "shape_mismatch")
        if context_bytes is None:
            return _result(rule, "context_missing", "context_required")
        if type(context_bytes) is not bytes or not 0 < len(context_bytes) <= 16384:
            return _result(rule, "invalid_input")
        if type(accepted_context) is not AcceptedContext:
            return _result(rule, "context_unaccepted", "context_required")
        accepted = AcceptedContext(**dict(accepted_context))
        if (accepted.case, accepted.document_digest) != (
            source.case.case,
            hashlib.sha256(context_bytes).hexdigest(),
        ):
            return _result(rule, "context_unaccepted", "context_required")
        doc = spec.document.model_validate(
            json.loads(context_bytes.decode("utf-8"), object_pairs_hook=_unique)
        )
        if doc.policy != spec.policy or doc.schema_version != spec.schema:
            return _result(rule, "invalid_config")
        if not _matches_document(source, doc, spec, selected):
            return _result(rule, "scope_mismatch")
        if assessment is not None and type(assessment) is not spec.assessment:
            return _result(rule, "assessment_mismatch")
        kwargs = dict(context_bytes=context_bytes, accepted_context=accepted)
        if spec.coverage_slots:
            try:
                kwargs.update(_read_configuration(doc, spec, member_ordinals))
            except (ValueError, TypeError, KeyError, AttributeError):
                return _result(rule, "invalid_config")
        elif type(member_ordinals) is not tuple or member_ordinals:
            return _result(rule, "invalid_config")
        if assessment is None:
            native = spec.evaluate(source, **kwargs)
        else:
            native = spec.assess(source, assessment=assessment, **kwargs)
        return _project(rule, spec, native, assessment is not None, source)
    except (
        ValueError,
        TypeError,
        AttributeError,
        KeyError,
        IndexError,
        RecursionError,
        OverflowError,
    ):
        return _result(rule, "invalid_input")


def evaluate_guided(
    source,
    *,
    rule,
    positions,
    context_bytes=None,
    accepted_context=None,
    member_ordinals=(),
):
    """Evaluate or re-evaluate new local evidence without retaining old verdicts."""
    return _run(
        source, rule, positions, context_bytes, accepted_context, member_ordinals, None
    )


def assess_guided(
    source,
    *,
    rule,
    positions,
    context_bytes,
    accepted_context,
    assessment,
    member_ordinals=(),
):
    """Explicit assessment; always re-run the selected underlying rule."""
    if assessment is None:
        return _result(rule if _rule(rule) else None, "assessment_mismatch")
    return _run(
        source,
        rule,
        positions,
        context_bytes,
        accepted_context,
        member_ordinals,
        assessment,
    )
