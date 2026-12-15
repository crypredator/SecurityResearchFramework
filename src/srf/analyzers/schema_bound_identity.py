"""Opt-in comparison of explicitly mapped assertions, not identity proof."""

import hashlib
import json
from typing import Annotated, Literal

from pydantic import Field, StringConstraints, field_validator, model_validator

from srf.core.models import Digest, DomainModel
from srf.integrations.http.models import ImportResult
from srf.knowledge.scope_import import AcceptedScope, classify_import_scope
from srf.knowledge.scope_models import ScopeManifest
from srf.knowledge.source_replay import SourceReplayReport, _replay_verified

from .hypothesis_feature_context import _OPTIONS
from .research_review import build_research_review
from .response_identity_contrasts import _identifier, _prepare_response_frames
from .semantic_object_projection import ObjectPath, Ordinal
from .semantic_response import _extract_signals

Label = Annotated[str, StringConstraints(min_length=1, max_length=128)]
ScalarType = Literal["string", "integer"]
Status = Literal["CONTRAST_REVIEW_ONLY", "NO_CONTRAST", "UNRESOLVED"]
_PREMISES = (
    "schema_semantics",
    "identifier_namespace",
    "principal_like_response_identifies_caller",
    "same_authenticated_subject",
    "target_assertion_meaning",
    "applicable_policy",
)
_ALTERNATIVES = (
    "directory_or_other_subject_projection",
    "shared_or_delegated_access",
    "stale_or_cached_response",
    "unobserved_authentication_context",
    "incorrect_schema_mapping",
)


class AcceptedIdentitySchema(DomainModel):
    scope: AcceptedScope
    document_digest: Digest
    authority: Literal["analyst_accepted_schema_mapping"]


class SchemaLocator(DomainModel):
    occurrence_id: Digest
    request_id: Digest
    response_id: Digest
    object_path: ObjectPath
    member_ordinal: Ordinal
    scalar_type: ScalarType


class _MappedMember(SchemaLocator):
    field_name: Label
    namespace: Label

    @model_validator(mode="after")
    def valid_label(self):
        if any(
            not s.isprintable() or s.strip() != s
            for s in (self.field_name, self.namespace)
        ):
            raise ValueError("invalid_mapping_label")
        return self


class _SchemaDocument(DomainModel):
    schema_version: Literal["schema-bound-identity.h13f1.v1"]
    scope: AcceptedScope
    subject: _MappedMember
    owner: _MappedMember
    resource: _MappedMember


class SchemaIdentityReport(DomainModel):
    replay: SourceReplayReport
    acceptance: AcceptedScope
    schema_digest: Digest | None = None
    status: Status = "UNRESOLVED"
    diagnostic: Literal[
        "schema_missing",
        "schema_unaccepted",
        "invalid_schema",
        "schema_scope_mismatch",
        "incompatible_mapping",
        "response_unavailable",
        "context_or_order_unavailable",
        "locator_unavailable",
        "distinct_mapped_assertions",
        "equal_mapped_assertions",
    ]
    locators: Annotated[tuple[SchemaLocator, ...], Field(max_length=3)] = ()
    unverified_premises: tuple[str, ...] = _PREMISES
    unassessed_alternatives: tuple[str, ...] = _ALTERNATIVES
    schema_truth_verified: Literal[False] = False
    identity_verified: Literal[False] = False
    authorization_verified: Literal[False] = False
    finding_created: Literal[False] = False
    dispatch_enabled: Literal[False] = False
    suppression_allowed: Literal[False] = False

    @field_validator(
        "schema_truth_verified",
        "identity_verified",
        "authorization_verified",
        "finding_created",
        "dispatch_enabled",
        "suppression_allowed",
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
            self.replay.case_digest != self.acceptance.case_digest
            or self.replay.receipt_id != self.acceptance.receipt_id
            or self.replay.blob_id != self.acceptance.blob_id
            or self.unverified_premises != _PREMISES
            or self.unassessed_alternatives != _ALTERNATIVES
            or any(
                getattr(self, name) is not False
                for name in (
                    "schema_truth_verified",
                    "identity_verified",
                    "authorization_verified",
                    "finding_created",
                    "dispatch_enabled",
                    "suppression_allowed",
                )
            )
        ):
            raise ValueError("invalid_schema_report")
        expected = {
            "distinct_mapped_assertions": "CONTRAST_REVIEW_ONLY",
            "equal_mapped_assertions": "NO_CONTRAST",
        }.get(self.diagnostic, "UNRESOLVED")
        if (
            self.status != expected
            or (self.status == "UNRESOLVED" and self.locators)
            or (
                self.status != "UNRESOLVED"
                and (len(self.locators) != 3 or self.schema_digest is None)
            )
        ):
            raise ValueError("invalid_schema_report")
        if self.locators and not _compatible(*self.locators):
            raise ValueError("invalid_schema_report")
        return self


def _unique(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate_schema_key")
        out[key] = value
    return out


def _compatible(subject, owner, resource):
    def pair(m):
        return m.occurrence_id, m.request_id, m.response_id

    return (
        subject.occurrence_id != owner.occurrence_id
        and len(
            {
                subject.request_id,
                subject.response_id,
                owner.request_id,
                owner.response_id,
            }
        )
        == 4
        and pair(owner) == pair(resource)
        and owner.object_path == resource.object_path
        and owner.member_ordinal != resource.member_ordinal
        and subject.scalar_type == owner.scalar_type
    )


def _resolve(frame, message, mapping):
    obj = frame.root
    for ordinal in (*mapping.object_path, None):
        if type(obj) is not dict:
            return None
        _, status, _, _, limited = _extract_signals(
            obj,
            message,
            frame.message,
            frame.ref,
            message.selector,
            _OPTIONS,
            _OPTIONS.max_signals_per_response,
        )
        if limited or status in (
            "unknown",
            "conflicting_signals",
            "explicit_failure_signal",
        ):
            return None
        if ordinal is not None:
            if ordinal >= len(obj):
                return None
            obj = tuple(obj.values())[ordinal]
    if mapping.member_ordinal >= len(obj):
        return None
    name, value = tuple(obj.items())[mapping.member_ordinal]
    identifier = _identifier(value)
    if (
        name != mapping.field_name
        or identifier is None
        or identifier[0] != mapping.scalar_type
    ):
        return None
    return identifier


def review_schema_bound_identity(
    source: ImportResult,
    *,
    raw: bytes,
    manifest: ScopeManifest,
    acceptance: AcceptedScope,
    schema_bytes: bytes | None = None,
    accepted_schema: AcceptedIdentitySchema | None = None,
) -> SchemaIdentityReport:
    """Compare one declared schema mapping on verified, accepted capture evidence."""
    fresh, replay = _replay_verified(source, raw=raw)
    scope = classify_import_scope(manifest, fresh, acceptance)
    if not scope.import_complete or not scope.all_observed_requests_match:
        raise ValueError("schema_identity_scope_not_fully_matched")
    common = dict(replay=replay, acceptance=scope.acceptance)

    def stop(code):
        return SchemaIdentityReport(**common, diagnostic=code)

    if schema_bytes is None:
        return stop("schema_missing")
    if type(schema_bytes) is not bytes or not 0 < len(schema_bytes) <= 16384:
        return stop("invalid_schema")
    if type(accepted_schema) is not AcceptedIdentitySchema:
        return stop("schema_unaccepted")
    digest = hashlib.sha256(schema_bytes).hexdigest()
    try:
        if (
            accepted_schema.__dict__.keys()
            != AcceptedIdentitySchema.model_fields.keys()
        ):
            return stop("invalid_schema")
        # Validate nested acceptance and all submitted fields, not just
        # model instance type. Never trust a copied or constructed model.
        accepted = AcceptedIdentitySchema.model_validate(accepted_schema.model_dump())
        if accepted.scope != scope.acceptance or accepted.document_digest != digest:
            return stop("schema_unaccepted")
        json.loads(schema_bytes.decode("utf-8"), object_pairs_hook=_unique)
        document = _SchemaDocument.model_validate_json(schema_bytes)
    except (ValueError, TypeError, AttributeError, RecursionError):
        return stop("invalid_schema")
    common["schema_digest"] = digest
    if document.scope != scope.acceptance:
        return stop("schema_scope_mismatch")
    members = (document.subject, document.owner, document.resource)
    if (
        not _compatible(*members)
        or document.subject.namespace != document.owner.namespace
    ):
        return stop("incompatible_mapping")
    review = build_research_review(
        fresh, manifest=manifest, acceptance=scope.acceptance
    )
    frames = _prepare_response_frames(fresh, scope, review.policy.base)
    by_ref = {f.ref: f for f in frames.frames}
    exchanges = {e.occurrence_id: e for e in fresh.exchanges}
    selected = []
    for mapping in members:
        frame = by_ref.get(mapping.occurrence_id)
        exchange = exchanges.get(mapping.occurrence_id)
        if frame is None or exchange is None or len(exchange.messages) != 2:
            return stop("response_unavailable")
        request, response = sorted(exchange.messages, key=lambda m: m.core.position)
        if (
            request.core.direction != "request"
            or response.core.direction != "response"
            or (request.core.id, response.core.id, frame.message)
            != (mapping.request_id, mapping.response_id, mapping.response_id)
        ):
            return stop("response_unavailable")
        selected.append((frame, exchange, response))
    (anchor, first, _), (target, second, _), _ = selected
    if (
        anchor.key != target.key
        or first.position >= second.position
        or anchor.bounds[1] >= target.bounds[0]
    ):
        return stop("context_or_order_unavailable")
    values = tuple(
        _resolve(frame, response, mapping)
        for (frame, _, response), mapping in zip(selected, members, strict=True)
    )
    if any(v is None for v in values):
        return stop("locator_unavailable")
    distinct = values[0] != values[1]
    return SchemaIdentityReport(
        **common,
        status="CONTRAST_REVIEW_ONLY" if distinct else "NO_CONTRAST",
        diagnostic="distinct_mapped_assertions"
        if distinct
        else "equal_mapped_assertions",
        locators=tuple(
            SchemaLocator(**{k: getattr(m, k) for k in SchemaLocator.model_fields})
            for m in members
        ),
    )
