"""Conditional tenant-partition read policy; no native authorization verdict."""

import hashlib
import json
from typing import Annotated, Literal

from pydantic import Field, field_validator, model_validator

from srf.analyzers.question_obligations import project_question_obligations
from srf.analyzers.research_review import build_research_review
from srf.analyzers.response_identity_contrasts import _context
from srf.analyzers.workflow_correlation import _temporal_bounds
from srf.core.models import Digest, DomainModel
from srf.integrations.http.models import ImportResult
from srf.knowledge.scope_import import AcceptedScope, classify_import_scope
from srf.knowledge.scope_models import ScopeManifest
from srf.knowledge.source_replay import SourceReplayReport, _replay_verified

from ._decision_models import Label
from .read_policy_exceptions import (
    MAX_DOCUMENT_BYTES,
    MAX_SCENARIOS,
    AcceptedReadPolicy,
    Conclusion,
    Ordinal,
    Outcome,
    ReadPolicyScenario,
    ScalarType,
    _conclusion,
    _known,
    _root_fields,
    _unique,
)

_EXTRA = (
    "tenant_membership_truth",
    "tenant_namespace_truth",
    "sharing_grant_authority_and_validity",
    "accepted_policy_description_truth",
    "exception_set_completeness",
    "actual_read_delivery",
)
_DIAGNOSTICS = {
    "DECLARED_PERMIT": {"resource_membership_permits", "sharing_grant_permits"},
    "DECLARED_DENY": {"tenant_policy_denies"},
    "UNRESOLVED": {
        "context_missing",
        "context_unaccepted",
        "invalid_context",
        "binding_mismatch",
        "policy_incomplete",
        "membership_unresolved",
        "sharing_unresolved",
    },
}


class TenantPolicyMember(DomainModel):
    occurrence_id: Digest
    request_id: Digest
    response_id: Digest

    @model_validator(mode="after")
    def distinct(self):
        if self.request_id == self.response_id:
            raise ValueError("invalid_tenant_policy_member")
        return self


class _Membership(DomainModel):
    subject: Label
    tenant: Label
    state: Literal["active", "absent", "inactive", "unknown"]
    valid_at_observation: bool | None


class _SharingGrant(DomainModel):
    audience_tenant: Label
    grantor_tenant: Label
    resource_tenant: Label
    method: Literal["GET"]
    url: Annotated[str, Field(min_length=1, max_length=8192)]
    protected_field: Label
    tenant_namespace: Label
    policy_version: Label
    state: Literal["active", "inactive", "unknown"]
    valid_at_observation: bool | None
    grantor_authority_declared: bool


class _TenantDocument(DomainModel):
    schema_version: Literal["tenant-read-policy.h13g2.v1"]
    scope: AcceptedScope
    question_id: Digest
    anchor: TenantPolicyMember
    target: TenantPolicyMember
    method: Literal["GET"]
    url: Annotated[str, Field(min_length=1, max_length=8192)]
    protected_ordinal: Ordinal
    protected_field: Label
    protected_scalar_type: ScalarType
    effective_subject: Label
    context_tenant: Label
    resource_tenant: Label
    tenant_namespace: Label
    policy_version: Label
    authenticated: bool
    policy_complete: bool
    policy: Literal["tenant_partition_members_or_explicit_share"]
    source_membership: _Membership
    resource_membership: _Membership
    exception_state: Literal["none", "granted", "unknown"]
    grant: _SharingGrant | None


class TenantPolicyOutcome(DomainModel):
    submitted_document_digest: Digest | None
    status: Outcome
    diagnostic: str

    @model_validator(mode="after")
    def consistent(self):
        if self.diagnostic not in _DIAGNOSTICS[self.status] or (
            self.status != "UNRESOLVED" and self.submitted_document_digest is None
        ):
            raise ValueError("invalid_tenant_policy_outcome")
        return self


class TenantPolicyReport(DomainModel):
    schema_version: Literal["tenant-policy-report.h13g2.v1"] = (
        "tenant-policy-report.h13g2.v1"
    )
    replay: SourceReplayReport
    acceptance: AcceptedScope
    question_id: Digest
    members: tuple[TenantPolicyMember, TenantPolicyMember]
    protected_ordinal: Ordinal
    outcomes: Annotated[
        tuple[TenantPolicyOutcome, ...], Field(min_length=1, max_length=MAX_SCENARIOS)
    ]
    conclusion: Conclusion
    unverified_premises: Annotated[tuple[str, ...], Field(min_length=6, max_length=32)]
    unassessed_alternatives: Annotated[tuple[str, ...], Field(max_length=32)]
    conclusion_scope: Literal["DECLARED_TENANT_PARTITION_READ_ONLY"] = (
        "DECLARED_TENANT_PARTITION_READ_ONLY"
    )
    policy_truth_verified: Literal[False] = False
    membership_verified: Literal[False] = False
    authorization_verified: Literal[False] = False
    delivery_verified: Literal[False] = False
    native_proof_created: Literal[False] = False
    finding_created: Literal[False] = False
    dispatch_enabled: Literal[False] = False
    suppression_allowed: Literal[False] = False
    proof_sufficiency_verified: Literal[False] = False

    @field_validator(
        "policy_truth_verified",
        "membership_verified",
        "authorization_verified",
        "delivery_verified",
        "native_proof_created",
        "finding_created",
        "dispatch_enabled",
        "suppression_allowed",
        "proof_sufficiency_verified",
        mode="before",
    )
    @classmethod
    def exact_false(cls, value):
        if value is not False:
            raise ValueError("invalid_authority_flag")
        return value

    @model_validator(mode="after")
    def consistent(self):
        a, b = self.members
        if (
            (self.replay.case_digest, self.replay.receipt_id, self.replay.blob_id)
            != (
                self.acceptance.case_digest,
                self.acceptance.receipt_id,
                self.acceptance.blob_id,
            )
            or self.replay.exchange_count < 2
            or a.occurrence_id == b.occurrence_id
            or len({a.request_id, a.response_id, b.request_id, b.response_id}) != 4
            or self.conclusion != _conclusion(self.outcomes)
            or not set(_EXTRA) <= set(self.unverified_premises)
            or self.unverified_premises != tuple(sorted(set(self.unverified_premises)))
            or self.unassessed_alternatives
            != tuple(sorted(set(self.unassessed_alternatives)))
        ):
            raise ValueError("invalid_tenant_policy_report")
        return self


def _decision(doc):
    if (
        not doc.authenticated
        or not doc.policy_complete
        or not _known(
            doc.effective_subject,
            doc.context_tenant,
            doc.resource_tenant,
            doc.tenant_namespace,
            doc.policy_version,
        )
    ):
        return "UNRESOLVED", "policy_incomplete"
    for record, tenant, states in (
        (doc.source_membership, doc.context_tenant, ("active",)),
        (doc.resource_membership, doc.resource_tenant, ("active", "absent")),
    ):
        if (
            (record.subject, record.tenant) != (doc.effective_subject, tenant)
            or record.state not in states
            or record.valid_at_observation is not True
        ):
            return "UNRESOLVED", "membership_unresolved"
    grant = doc.grant
    if doc.exception_state == "none" and grant is None:
        if doc.resource_membership.state == "active":
            return "DECLARED_PERMIT", "resource_membership_permits"
        return "DECLARED_DENY", "tenant_policy_denies"
    if (
        doc.exception_state != "granted"
        or grant is None
        or grant.state != "active"
        or grant.valid_at_observation is not True
        or grant.grantor_authority_declared is not True
        or (
            grant.audience_tenant,
            grant.grantor_tenant,
            grant.resource_tenant,
            grant.method,
            grant.url,
            grant.protected_field,
            grant.tenant_namespace,
            grant.policy_version,
        )
        != (
            doc.context_tenant,
            doc.resource_tenant,
            doc.resource_tenant,
            doc.method,
            doc.url,
            doc.protected_field,
            doc.tenant_namespace,
            doc.policy_version,
        )
    ):
        return "UNRESOLVED", "sharing_unresolved"
    return "DECLARED_PERMIT", "sharing_grant_permits"


def _scenario(scenario, scope, question_id, members, request, ordinal, claims):
    raw = scenario.document_bytes
    digest = (
        hashlib.sha256(raw).hexdigest()
        if type(raw) is bytes and 0 < len(raw) <= MAX_DOCUMENT_BYTES
        else None
    )

    def stop(code):
        return TenantPolicyOutcome(
            submitted_document_digest=digest, status="UNRESOLVED", diagnostic=code
        )

    if raw is None:
        return stop("context_missing")
    if digest is None:
        return stop("invalid_context")
    accepted = scenario.accepted_policy
    if type(accepted) is not AcceptedReadPolicy:
        return stop("context_unaccepted")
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
            return stop("invalid_context")
        accepted = AcceptedReadPolicy.model_validate(accepted.model_dump())
        if accepted.scope != scope or accepted.document_digest != digest:
            return stop("context_unaccepted")
        parsed = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
        submitted_scope = parsed.get("scope") if type(parsed) is dict else None
        if (
            type(submitted_scope) is not dict
            or submitted_scope.get("analyst_accepted") is not True
            or submitted_scope.get("authorization_verified") is not False
        ):
            return stop("invalid_context")
        doc = _TenantDocument.model_validate_json(raw)
    except (ValueError, TypeError, AttributeError, RecursionError):
        return stop("invalid_context")
    if (
        doc.scope != scope
        or doc.question_id != question_id
        or (doc.anchor, doc.target) != members
        or doc.method != request.method
        or doc.url != request.url
        or doc.protected_ordinal != ordinal
        or (
            doc.effective_subject,
            doc.context_tenant,
            doc.resource_tenant,
            doc.protected_field,
            doc.protected_scalar_type,
        )
        != claims
    ):
        return stop("binding_mismatch")
    status, diagnostic = _decision(doc)
    return TenantPolicyOutcome(
        submitted_document_digest=digest, status=status, diagnostic=diagnostic
    )


def review_shared_tenant_policy(
    source: ImportResult,
    *,
    raw: bytes,
    manifest: ScopeManifest,
    acceptance: AcceptedScope,
    question_id: str,
    protected_ordinal: int,
    scenarios: tuple[ReadPolicyScenario, ...] = (ReadPolicyScenario(),),
) -> TenantPolicyReport:
    """Compare exact declared tenant-partition read policies, not native proof."""
    if (
        type(question_id) is not str
        or len(question_id) != 64
        or type(protected_ordinal) is not int
        or not 0 <= protected_ordinal <= 511
    ):
        raise ValueError("invalid_tenant_policy_selection")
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
        raise ValueError("invalid_tenant_policy_scenarios")
    fresh, replay = _replay_verified(source, raw=raw)
    scope = classify_import_scope(manifest, fresh, acceptance)
    if not scope.import_complete or not scope.all_observed_requests_match:
        raise ValueError("tenant_policy_scope_not_fully_matched")
    review = build_research_review(
        fresh, manifest=manifest, acceptance=scope.acceptance
    )
    obligations = project_question_obligations(review)
    contrast = next(
        (
            q
            for q in review.inventory.response_identity.questions
            if q.id == question_id and q.kind == "tenant_policy"
        ),
        None,
    )
    q = next((q for q in obligations.rows if q.question_id == question_id), None)
    if (
        contrast is None
        or q is None
        or contrast.anchor_object_path
        or contrast.target_object_path
        or q.family != "response_identity"
        or q.kind != "tenant_policy"
        or q.occurrence_ids
        != (contrast.anchor_occurrence_id, contrast.target_occurrence_id)
        or q.intervening_ids
    ):
        raise ValueError("invalid_tenant_policy_selection")
    by_ref = {e.occurrence_id: e for e in fresh.exchanges}
    selected = tuple(by_ref[ref] for ref in q.occurrence_ids)
    members = []
    requests = []
    roots = []
    for e, expected in zip(
        selected,
        (contrast.anchor_response_id, contrast.target_response_id),
        strict=True,
    ):
        request, response = sorted(e.messages, key=lambda m: m.core.position)
        if (
            request.core.direction != "request"
            or response.core.direction != "response"
            or request.method != "GET"
            or response.status != 200
            or response.core.id != expected
            or (e.occurrence_id, request.core.id, response.core.id) not in q.messages
        ):
            raise ValueError("invalid_tenant_policy_selection")
        fields = _root_fields(response, e.occurrence_id)
        if fields is None:
            raise ValueError("invalid_tenant_policy_selection")
        members.append(
            TenantPolicyMember(
                occurrence_id=e.occurrence_id,
                request_id=request.core.id,
                response_id=response.core.id,
            )
        )
        requests.append(request)
        roots.append(fields)
    a, b = selected
    bounds_a, bounds_b = map(_temporal_bounds, selected)
    context_a, context_b = map(_context, requests)
    if (
        a.position >= b.position
        or bounds_a is None
        or bounds_b is None
        or bounds_a[1] >= bounds_b[0]
        or context_a is None
        or context_a != context_b
    ):
        raise ValueError("invalid_tenant_policy_selection")
    anchor, target = map(dict, roots)
    subject, context_tenant, resource_tenant = (
        anchor.get("user_id"),
        anchor.get("tenant_id"),
        target.get("tenant_id"),
    )
    if (
        protected_ordinal >= len(roots[1])
        or not _known(subject, context_tenant, resource_tenant)
        or context_tenant == resource_tenant
        or any(len(v) > 128 for v in (subject, context_tenant, resource_tenant))
    ):
        raise ValueError("invalid_tenant_policy_selection")
    field, value = roots[1][protected_ordinal]
    scalar_type = {str: "string", int: "integer", bool: "boolean"}.get(type(value))
    if (
        field
        in (
            "tenant_id",
            "id",
            "owner_id",
            "user_id",
            "role",
            "ok",
            "success",
            "error",
            "errors",
        )
        or not _known(field)
        or scalar_type is None
    ):
        raise ValueError("invalid_tenant_policy_selection")
    members = tuple(members)
    claims = (subject, context_tenant, resource_tenant, field, scalar_type)
    outcomes = tuple(
        _scenario(
            s,
            scope.acceptance,
            question_id,
            members,
            requests[1],
            protected_ordinal,
            claims,
        )
        for s in scenarios
    )
    return TenantPolicyReport(
        replay=replay,
        acceptance=scope.acceptance,
        question_id=question_id,
        members=members,
        protected_ordinal=protected_ordinal,
        outcomes=outcomes,
        conclusion=_conclusion(outcomes),
        unverified_premises=tuple(
            sorted({o.token for o in q.obligations} | set(_EXTRA))
        ),
        unassessed_alternatives=tuple(sorted(set(q.alternatives))),
    )
