"""G3a scoped native equality candidates, with exact source and trust metadata."""

from typing import Annotated, Literal

from pydantic import Field, field_validator, model_validator

from srf.core.models import Digest, DomainModel
from srf.knowledge.scope_import import AcceptedScope

from .identity_authorization import IdentityAuthorizationAnalysis

MAX_CANDIDATES = 2000
MAX_MEMBERS = 256
MAX_TOTAL_MEMBERS = 16384
RelationKind = Literal[
    "subject_equals_user_reference",
    "subject_equals_resource_reference",
    "tenant_equals_tenant_reference",
    "resource_owner_hint_equals_resource_reference",
]
_ROLES = {
    "subject_equals_user_reference": {"subject", "user_reference"},
    "subject_equals_resource_reference": {"subject", "resource_reference"},
    "tenant_equals_tenant_reference": {"tenant", "tenant_reference"},
    "resource_owner_hint_equals_resource_reference": {
        "resource_owner_hint",
        "resource_reference",
    },
}
Role = Literal[
    "subject",
    "user_reference",
    "resource_reference",
    "tenant",
    "tenant_reference",
    "resource_owner_hint",
    "role",
    "session",
    "client",
    "scope_hint",
    "credential",
]
Source = Literal[
    "authorization.credential",
    "jwt.claim",
    "request.header",
    "url.query",
    "postData.params",
    "url.path_segment",
    "request.cookie",
]
Trust = Literal[
    "unverified_jwt_claim",
    "request_header_assertion",
    "request_parameter_assertion",
    "path_shape_heuristic",
    "session_cookie_credential",
    "cookie_credential",
    "authorization_credential",
]
_TRUST = {
    "authorization.credential": {"authorization_credential"},
    "jwt.claim": {"unverified_jwt_claim"},
    "request.header": {"request_header_assertion"},
    "url.query": {"request_parameter_assertion"},
    "postData.params": {"request_parameter_assertion"},
    "url.path_segment": {"path_shape_heuristic"},
    "request.cookie": {"session_cookie_credential", "cookie_credential"},
}


class IdentityProjectionError(ValueError):
    """Fixed local diagnostic."""


class IdentityRelationMember(DomainModel):
    native_signal_id: Digest
    occurrence_id: Digest
    request_message_id: Digest
    role: Role
    source_field: Source
    trust_label: Trust
    value_type: Literal["string", "integer"]

    @model_validator(mode="after")
    def consistent(self):
        if self.trust_label not in _TRUST[self.source_field]:
            raise ValueError("invalid_identity_trust")
        return self


class ScopedIdentityCandidate(DomainModel):
    native_relation_id: Digest
    native_group_id: Digest
    relation: RelationKind
    members: Annotated[
        tuple[IdentityRelationMember, ...], Field(min_length=2, max_length=MAX_MEMBERS)
    ]
    interpretation: Literal["value_equality_only_not_ownership"] = (
        "value_equality_only_not_ownership"
    )
    state: Literal["REVIEW_ONLY"] = "REVIEW_ONLY"
    open_questions: tuple[
        Literal["assertion_authenticity"],
        Literal["identifier_namespace_and_meaning"],
        Literal["resource_and_subject_identity"],
        Literal["authorization_policy"],
    ] = (
        "assertion_authenticity",
        "identifier_namespace_and_meaning",
        "resource_and_subject_identity",
        "authorization_policy",
    )

    @model_validator(mode="after")
    def consistent(self):
        ids = tuple(m.native_signal_id for m in self.members)
        if (
            ids != tuple(sorted(set(ids)))
            or not _ROLES[self.relation] <= {m.role for m in self.members}
            or len({m.value_type for m in self.members}) != 1
        ):
            raise ValueError("invalid_identity_members")
        return self


class ScopedIdentityRelations(DomainModel):
    acceptance: AcceptedScope
    stage_status: Literal["complete", "partial", "failed", "skipped"]
    import_complete: bool
    scoped_exchanges: Annotated[int, Field(ge=0, le=2048)]
    excluded_exchanges: Annotated[int, Field(ge=0, le=2048)]
    unknown_exchanges: Annotated[int, Field(ge=0, le=2048)]
    candidates: Annotated[
        tuple[ScopedIdentityCandidate, ...], Field(max_length=MAX_CANDIDATES)
    ]
    native_count: Annotated[int, Field(ge=0)]
    excluded_count: Annotated[int, Field(ge=0)]
    unresolved_count: Annotated[int, Field(ge=0)]
    omitted_count: Annotated[int, Field(ge=0)]
    incomplete: bool
    subject_identity_verified: Literal[False] = False
    ownership_verified: Literal[False] = False
    authorization_verified: Literal[False] = False
    evidence_provenance_verified: Literal[False] = False
    source_scope_isolated: Literal[False] = False
    finding_created: Literal[False] = False
    dispatch_enabled: Literal[False] = False

    @field_validator(
        "subject_identity_verified",
        "ownership_verified",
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
        ids = tuple(c.native_relation_id for c in self.candidates)
        if (
            ids != tuple(sorted(set(ids)))
            or sum(len(c.members) for c in self.candidates) > MAX_TOTAL_MEMBERS
            or self.native_count
            != len(ids)
            + self.excluded_count
            + self.unresolved_count
            + self.omitted_count
            or self.scoped_exchanges + self.excluded_exchanges + self.unknown_exchanges
            > 2048
            or self.incomplete
            != bool(
                not self.import_complete
                or self.stage_status != "complete"
                or self.excluded_exchanges
                or self.unknown_exchanges
                or self.excluded_count
                or self.unresolved_count
                or self.omitted_count
            )
            or (self.stage_status not in ("complete", "partial") and self.native_count)
        ):
            raise ValueError("invalid_identity_accounting")
        return self


def _project_identity_relations(scope, pipeline):
    """Private adapter of the same freshly computed native result as G2b."""
    stage = next(s for s in pipeline.stages if s.name == "identity")
    decisions = {r.occurrence_id: r for r in scope.exchanges}
    items = []
    excluded = unresolved = omitted = total = member_count = 0
    if stage.status in ("complete", "partial"):
        native = stage.native
        if (
            type(native) is not IdentityAuthorizationAnalysis
            or native.source_receipt_id != scope.acceptance.receipt_id
            or native.source_blob_id != scope.acceptance.blob_id
        ):
            raise IdentityProjectionError("invalid_identity_binding")
        signals = {s.id: s for s in native.signals}
        groups = {g.id: g for g in native.equality_groups}
        if len(signals) != len(native.signals) or len(groups) != len(
            native.equality_groups
        ):
            raise IdentityProjectionError("duplicate_native_identity")
        total = len(native.candidate_relations)
        seen = set()
        for candidate in sorted(native.candidate_relations, key=lambda c: c.id):
            group = groups.get(candidate.equality_group_id)
            ids = candidate.member_signal_ids
            if (
                candidate.id in seen
                or group is None
                or group.member_signal_ids != ids
                or len(ids) < 2
                or candidate.interpretation != "value_equality_only_not_ownership"
            ):
                unresolved += 1
                continue
            seen.add(candidate.id)
            if len(ids) > MAX_MEMBERS:
                omitted += 1
                continue
            if ids != tuple(sorted(set(ids))) or any(s not in signals for s in ids):
                unresolved += 1
                continue
            members = [signals[s] for s in ids]
            if any(
                s.occurrence_id not in decisions
                or decisions[s.occurrence_id].request_message_id != s.message_id
                for s in members
            ):
                unresolved += 1
                continue
            if any(
                decisions[s.occurrence_id].request.status != "IN_SCOPE" for s in members
            ):
                excluded += 1
                continue
            if (
                not _ROLES[candidate.relation] <= {s.semantic_role for s in members}
                or {s.value_type for s in members} != {group.value_type}
                or any(s.trust_label not in _TRUST[s.source_field] for s in members)
            ):
                unresolved += 1
                continue
            if (
                len(items) >= MAX_CANDIDATES
                or member_count + len(ids) > MAX_TOTAL_MEMBERS
            ):
                omitted += 1
                continue
            items.append(
                ScopedIdentityCandidate(
                    native_relation_id=candidate.id,
                    native_group_id=group.id,
                    relation=candidate.relation,
                    members=tuple(
                        IdentityRelationMember(
                            native_signal_id=s.id,
                            occurrence_id=s.occurrence_id,
                            request_message_id=s.message_id,
                            role=s.semantic_role,
                            source_field=s.source_field,
                            trust_label=s.trust_label,
                            value_type=s.value_type,
                        )
                        for s in members
                    ),
                )
            )
            member_count += len(ids)
    counts = [
        sum(r.request.status == status for r in scope.exchanges)
        for status in ("IN_SCOPE", "OUT_OF_SCOPE", "UNKNOWN")
    ]
    return ScopedIdentityRelations(
        acceptance=scope.acceptance,
        stage_status=stage.status,
        import_complete=scope.import_complete,
        scoped_exchanges=counts[0],
        excluded_exchanges=counts[1],
        unknown_exchanges=counts[2],
        candidates=tuple(items),
        native_count=total,
        excluded_count=excluded,
        unresolved_count=unresolved,
        omitted_count=omitted,
        incomplete=bool(
            not scope.import_complete
            or stage.status != "complete"
            or counts[1]
            or counts[2]
            or excluded
            or unresolved
            or omitted
        ),
    )
