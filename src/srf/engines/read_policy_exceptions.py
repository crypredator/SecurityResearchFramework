"""Conditional policy descriptions, never native evidence verdicts."""

import hashlib
import json
from typing import Annotated, Literal

from pydantic import Field, field_validator, model_validator

from srf.analyzers.hypothesis_feature_context import _OPTIONS
from srf.analyzers.response_identity_contrasts import _identifier
from srf.analyzers.semantic_response import _extract_signals, _json_body
from srf.core.models import Digest, DomainModel
from srf.integrations.http.models import ImportResult
from srf.knowledge.scope_import import AcceptedScope
from srf.knowledge.scope_models import ScopeManifest
from srf.knowledge.source_replay import SourceReplayReport

from ._decision_models import Label, _known_label
from .question_rule_binding import _fresh_bindings

Rule = Literal[
    "I01.owner-only-read.v1", "I02.privileged-read.v1", "I03.protected-field-read.v1"
]
_RULES = frozenset(
    ("I01.owner-only-read.v1", "I02.privileged-read.v1", "I03.protected-field-read.v1")
)
Ordinal = Annotated[int, Field(ge=0, le=511)]
Resource = Label | int
ScalarType = Literal["string", "integer", "boolean"]
Outcome = Literal["DECLARED_PERMIT", "DECLARED_DENY", "UNRESOLVED"]
Conclusion = Literal[
    "CONDITIONAL_PERMIT", "CONDITIONAL_DENY", "CONTEXT_DEPENDENT", "UNRESOLVED"
]
MAX_SCENARIOS = 8
MAX_DOCUMENT_BYTES = 16384
_DIAGNOSTICS = {
    "DECLARED_PERMIT": frozenset(
        (
            "base_policy_permits",
            "public_exception_permits",
            "delegated_exception_permits",
        )
    ),
    "DECLARED_DENY": frozenset(("base_policy_denies",)),
    "UNRESOLVED": frozenset(
        (
            "context_missing",
            "context_unaccepted",
            "invalid_context",
            "binding_mismatch",
            "representation_unavailable",
            "operand_mismatch",
            "policy_incomplete",
            "exception_unresolved",
        )
    ),
}
_EXTRA_PREMISES = (
    "accepted_policy_description_truth",
    "grant_authority_and_validity",
    "exception_set_completeness",
    "actual_read_delivery",
)


class AcceptedReadPolicy(DomainModel):
    scope: AcceptedScope
    document_digest: Digest
    authority: Literal["analyst_accepted_policy_description"]


class ReadPolicyScenario(DomainModel):
    document_bytes: (
        Annotated[bytes, Field(min_length=1, max_length=MAX_DOCUMENT_BYTES)] | None
    ) = Field(default=None, exclude=True, repr=False)
    accepted_policy: AcceptedReadPolicy | None = Field(
        default=None, exclude=True, repr=False
    )

    @model_validator(mode="after")
    def document_required(self):
        if self.document_bytes is None and self.accepted_policy is not None:
            raise ValueError("policy_document_required")
        return self


class _OwnerBase(DomainModel):
    kind: Literal["owner_only"]
    owner: Label


class _RoleBase(DomainModel):
    kind: Literal["role_only"]
    effective_role: Label
    allowed_role: Label
    denied_role: Label
    single_effective_role: bool


class _Grant(DomainModel):
    kind: Literal["public", "delegated"]
    method: Literal["GET"]
    resource_field: Label
    resource_id: Resource
    protected_field: Label
    tenant: Label
    policy_version: Label
    state: Literal["active", "inactive", "unknown"]
    valid_at_observation: bool | None
    grantee: Label | None
    grantor: Label | None


class _PolicyDocument(DomainModel):
    schema_version: Literal["read-policy-exceptions.h13g1.v1"]
    scope: AcceptedScope
    question_id: Digest
    rule_id: Rule
    revision: Annotated[int, Field(ge=1)]
    descriptor_digest: Digest
    occurrence_id: Digest
    request_id: Digest
    response_id: Digest
    method: Literal["GET"]
    url: Annotated[str, Field(min_length=1, max_length=8192)]
    member_ordinals: tuple[Ordinal, Ordinal]
    effective_subject: Label
    subject_tenant: Label
    resource_tenant: Label
    policy_version: Label
    authenticated: bool
    policy_complete: bool
    resource_field: Label
    resource_id: Resource
    resource_numeric_domain: Literal["unspecified", "sequence_number"]
    protected_field: Label
    protected_scalar_type: ScalarType
    base: Annotated[_OwnerBase | _RoleBase, Field(discriminator="kind")]
    exception_state: Literal["none", "granted", "unknown"]
    grant: _Grant | None


class ReadPolicyOutcome(DomainModel):
    submitted_document_digest: Digest | None
    status: Outcome
    diagnostic: str

    @model_validator(mode="after")
    def consistent(self):
        if self.diagnostic not in _DIAGNOSTICS[self.status] or (
            self.status != "UNRESOLVED" and self.submitted_document_digest is None
        ):
            raise ValueError("invalid_policy_outcome")
        return self


def _conclusion(rows):
    states = {row.status for row in rows}
    if states == {"DECLARED_PERMIT"}:
        return "CONDITIONAL_PERMIT"
    if states == {"DECLARED_DENY"}:
        return "CONDITIONAL_DENY"
    if {"DECLARED_PERMIT", "DECLARED_DENY"} <= states:
        return "CONTEXT_DEPENDENT"
    return "UNRESOLVED"


class ReadPolicyExceptionReport(DomainModel):
    schema_version: Literal["read-policy-exception-report.h13g1.v1"] = (
        "read-policy-exception-report.h13g1.v1"
    )
    replay: SourceReplayReport
    acceptance: AcceptedScope
    question_id: Digest
    rule_id: Rule
    revision: Annotated[int, Field(ge=1)]
    descriptor_digest: Digest
    target_occurrence_id: Digest
    request_id: Digest
    response_id: Digest
    original_members: Annotated[tuple[Digest, ...], Field(min_length=1, max_length=13)]
    member_ordinals: tuple[Ordinal, Ordinal]
    outcomes: Annotated[
        tuple[ReadPolicyOutcome, ...], Field(min_length=1, max_length=MAX_SCENARIOS)
    ]
    conclusion: Conclusion
    unverified_premises: Annotated[tuple[str, ...], Field(min_length=4, max_length=32)]
    unassessed_alternatives: Annotated[tuple[str, ...], Field(max_length=32)]
    conclusion_scope: Literal["DECLARED_TARGET_READ_POLICY_ONLY"] = (
        "DECLARED_TARGET_READ_POLICY_ONLY"
    )
    policy_truth_verified: Literal[False] = False
    authorization_verified: Literal[False] = False
    delivery_verified: Literal[False] = False
    native_proof_created: Literal[False] = False
    finding_created: Literal[False] = False
    dispatch_enabled: Literal[False] = False
    suppression_allowed: Literal[False] = False
    proof_sufficiency_verified: Literal[False] = False
    rule_applicability_verified: Literal[False] = False

    @field_validator(
        "policy_truth_verified",
        "authorization_verified",
        "delivery_verified",
        "native_proof_created",
        "finding_created",
        "dispatch_enabled",
        "suppression_allowed",
        "proof_sufficiency_verified",
        "rule_applicability_verified",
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
            (self.replay.case_digest, self.replay.receipt_id, self.replay.blob_id)
            != (
                self.acceptance.case_digest,
                self.acceptance.receipt_id,
                self.acceptance.blob_id,
            )
            or self.conclusion != _conclusion(self.outcomes)
            or self.target_occurrence_id not in self.original_members
            or len(set(self.original_members)) != len(self.original_members)
            or len(self.original_members) > self.replay.exchange_count
            or self.request_id == self.response_id
            or self.member_ordinals[0] == self.member_ordinals[1]
            or not set(_EXTRA_PREMISES) <= set(self.unverified_premises)
            or self.unverified_premises != tuple(sorted(set(self.unverified_premises)))
            or self.unassessed_alternatives
            != tuple(sorted(set(self.unassessed_alternatives)))
        ):
            raise ValueError("invalid_policy_exception_report")
        return self


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate_policy_key")
        result[key] = value
    return result


def _typed_equal(a, b):
    return type(a) is type(b) and a == b


def _known(*labels):
    return all(
        type(s) is str and s.isprintable() and s.strip() == s and _known_label(s)
        for s in labels
    )


def _policy_outcome(doc):
    base = doc.base
    if (
        not doc.policy_complete
        or not doc.authenticated
        or doc.subject_tenant != doc.resource_tenant
        or not _known(
            doc.effective_subject,
            doc.subject_tenant,
            doc.resource_tenant,
            doc.policy_version,
        )
    ):
        return "UNRESOLVED", "policy_incomplete"
    if doc.rule_id == "I01.owner-only-read.v1":
        if type(base) is not _OwnerBase or not _known(base.owner):
            return "UNRESOLVED", "policy_incomplete"
        permit = base.owner == doc.effective_subject
    else:
        if (
            type(base) is not _RoleBase
            or not base.single_effective_role
            or not _known(base.effective_role, base.allowed_role, base.denied_role)
            or base.allowed_role == base.denied_role
            or base.effective_role not in (base.allowed_role, base.denied_role)
        ):
            return "UNRESOLVED", "policy_incomplete"
        permit = base.effective_role == base.allowed_role
    grant = doc.grant
    if doc.exception_state == "none" and grant is None:
        return (
            ("DECLARED_PERMIT", "base_policy_permits")
            if permit
            else ("DECLARED_DENY", "base_policy_denies")
        )
    if (
        doc.exception_state != "granted"
        or grant is None
        or grant.state != "active"
        or grant.valid_at_observation is not True
        or not _typed_equal(grant.resource_id, doc.resource_id)
        or (
            grant.resource_field,
            grant.protected_field,
            grant.tenant,
            grant.policy_version,
            grant.method,
        )
        != (
            doc.resource_field,
            doc.protected_field,
            doc.resource_tenant,
            doc.policy_version,
            doc.method,
        )
    ):
        return "UNRESOLVED", "exception_unresolved"
    if grant.kind == "public" and grant.grantee is None and grant.grantor is None:
        return "DECLARED_PERMIT", "public_exception_permits"
    if (
        grant.kind == "delegated"
        and type(base) is _OwnerBase
        and grant.grantee == doc.effective_subject
        and grant.grantor == base.owner
        and grant.grantee != grant.grantor
    ):
        return "DECLARED_PERMIT", "delegated_exception_permits"
    return "UNRESOLVED", "exception_unresolved"


def _root_fields(response, occurrence_id):
    root, parsed, _ = _json_body(response, _OPTIONS, _OPTIONS.max_total_json_bytes)
    if parsed != "parsed" or type(root) is not dict:
        return None
    _, status, _, _, limited = _extract_signals(
        root,
        response,
        response.core.id,
        occurrence_id,
        response.selector,
        _OPTIONS,
        _OPTIONS.max_signals_per_response,
    )
    if limited or status in (
        "unknown",
        "conflicting_signals",
        "explicit_failure_signal",
    ):
        return None
    return tuple(root.items())


def _scenario_outcome(scenario, scope, binding, request, response, ordinals, fields):
    raw = scenario.document_bytes
    digest = (
        hashlib.sha256(raw).hexdigest()
        if type(raw) is bytes and 0 < len(raw) <= MAX_DOCUMENT_BYTES
        else None
    )

    def unresolved(code):
        return ReadPolicyOutcome(
            submitted_document_digest=digest, status="UNRESOLVED", diagnostic=code
        )

    if raw is None:
        return unresolved("context_missing")
    if digest is None:
        return unresolved("invalid_context")
    accepted = scenario.accepted_policy
    if type(accepted) is not AcceptedReadPolicy:
        return unresolved("context_unaccepted")
    try:
        if (
            accepted.__dict__.keys() != AcceptedReadPolicy.model_fields.keys()
            or accepted.__pydantic_extra__ is not None
            or type(accepted.scope) is not AcceptedScope
            or accepted.scope.__dict__.keys() != AcceptedScope.model_fields.keys()
            or accepted.scope.__pydantic_extra__ is not None
            or accepted.scope.analyst_accepted is not True
            or accepted.scope.authorization_verified is not False
        ):
            return unresolved("invalid_context")
        accepted = AcceptedReadPolicy.model_validate(accepted.model_dump())
        if accepted.scope != scope or accepted.document_digest != digest:
            return unresolved("context_unaccepted")
        parsed = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
        # Literal booleans in a nested AcceptedScope must not be coerced
        # from 0/1 by a model validator.
        submitted_scope = parsed.get("scope") if type(parsed) is dict else None
        if (
            type(submitted_scope) is not dict
            or submitted_scope.get("analyst_accepted") is not True
            or submitted_scope.get("authorization_verified") is not False
        ):
            return unresolved("invalid_context")
        doc = _PolicyDocument.model_validate_json(raw)
    except (ValueError, TypeError, AttributeError, RecursionError):
        return unresolved("invalid_context")
    if (
        doc.scope != scope
        or doc.question_id != binding.question_id
        or (doc.rule_id, doc.revision, doc.descriptor_digest)
        != (binding.rule_id, binding.revision, binding.descriptor_digest)
        or (doc.occurrence_id, doc.request_id, doc.response_id)
        != (binding.target_occurrence_id, request.core.id, response.core.id)
        or doc.method != request.method
        or doc.url != request.url
        or doc.member_ordinals != ordinals
    ):
        return unresolved("binding_mismatch")
    if fields is None or any(i >= len(fields) for i in ordinals):
        return unresolved("representation_unavailable")
    (resource_field, resource_value), (protected_field, protected_value) = (
        fields[i] for i in ordinals
    )
    identifier = _identifier(resource_value)
    if (
        identifier is None
        or not _typed_equal(doc.resource_id, resource_value)
        or doc.resource_field != resource_field
        or doc.protected_field != protected_field
        or doc.resource_field == doc.protected_field
        or not _known(resource_field, protected_field)
        or (type(resource_value) is int)
        != (doc.resource_numeric_domain == "sequence_number")
        or {str: "string", int: "integer", bool: "boolean"}.get(type(protected_value))
        != doc.protected_scalar_type
        or (binding.protected_ordinals and resource_field != "id")
    ):
        return unresolved("operand_mismatch")
    status, diagnostic = _policy_outcome(doc)
    return ReadPolicyOutcome(
        submitted_document_digest=digest, status=status, diagnostic=diagnostic
    )


def review_read_policy_exceptions(
    source: ImportResult,
    *,
    raw: bytes,
    manifest: ScopeManifest,
    acceptance: AcceptedScope,
    question_id: str,
    rule_id: Rule,
    member_ordinals: tuple[int, ...],
    scenarios: tuple[ReadPolicyScenario, ...] = (ReadPolicyScenario(),),
) -> ReadPolicyExceptionReport:
    """Compare local accepted descriptions for a selected related target only."""
    if (
        type(question_id) is not str
        or len(question_id) != 64
        or type(rule_id) is not str
        or rule_id not in _RULES
        or type(member_ordinals) is not tuple
        or len(member_ordinals) != 2
        or any(type(i) is not int or not 0 <= i <= 511 for i in member_ordinals)
        or len(set(member_ordinals)) != 2
    ):
        raise ValueError("invalid_policy_exception_selection")
    if (
        type(scenarios) is not tuple
        or not 1 <= len(scenarios) <= MAX_SCENARIOS
        or any(
            type(s) is not ReadPolicyScenario
            or s.__dict__.keys() != ReadPolicyScenario.model_fields.keys()
            or s.__pydantic_extra__ is not None
            for s in scenarios
        )
    ):
        raise ValueError("invalid_policy_scenarios")
    fresh, report = _fresh_bindings(source, raw, manifest, acceptance)
    binding = next((b for b in report.bindings if b.question_id == question_id), None)
    if (
        binding is None
        or binding.status != "RELATED_TARGET_ONLY"
        or binding.rule_id != rule_id
        or binding.required_member_locators != 2
        or (
            binding.protected_ordinals
            and member_ordinals[1] not in binding.protected_ordinals
        )
    ):
        raise ValueError("invalid_policy_exception_selection")
    q = next(q for q in report.obligations.rows if q.question_id == question_id)
    exchange = fresh.exchanges[binding.target_position]
    request, response = sorted(exchange.messages, key=lambda m: m.core.position)
    if (
        exchange.occurrence_id != binding.target_occurrence_id
        or (exchange.occurrence_id, request.core.id, response.core.id) not in q.messages
        or request.core.direction != "request"
        or response.core.direction != "response"
        or request.method != "GET"
        or response.status != 200
    ):
        raise ValueError("invalid_policy_exception_selection")
    fields = _root_fields(response, exchange.occurrence_id)
    scope = report.obligations.acceptance
    outcomes = tuple(
        _scenario_outcome(s, scope, binding, request, response, member_ordinals, fields)
        for s in scenarios
    )
    return ReadPolicyExceptionReport(
        replay=report.replay,
        acceptance=scope,
        question_id=question_id,
        rule_id=rule_id,
        revision=binding.revision,
        descriptor_digest=binding.descriptor_digest,
        target_occurrence_id=exchange.occurrence_id,
        request_id=request.core.id,
        response_id=response.core.id,
        original_members=binding.original_members,
        member_ordinals=member_ordinals,
        outcomes=outcomes,
        conclusion=_conclusion(outcomes),
        unverified_premises=tuple(
            sorted({o.token for o in q.obligations} | set(_EXTRA_PREMISES))
        ),
        unassessed_alternatives=tuple(sorted(set(q.alternatives))),
    )
