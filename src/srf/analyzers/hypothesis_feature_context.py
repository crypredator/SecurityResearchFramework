"""H1a: bounded scoped transport and direct observation memberships."""

from collections import defaultdict
from typing import Annotated, Literal

from pydantic import Field, field_validator, model_validator

from srf.core.models import Digest, DomainModel
from srf.integrations.http.models import ImportResult
from srf.knowledge.scope_import import AcceptedScope, classify_import_scope
from srf.knowledge.scope_models import ScopeManifest

from .application_reconstruction import Method
from .evidence_dependency_models import MAX_OBSERVATIONS, MAX_OCCURRENCES
from .identity_premise_review import (
    IdentityPremiseReview,
    build_identity_premise_review,
)
from .identity_relation_projection import MAX_CANDIDATES
from .resource_observations import MAX_OBSERVATIONS as MAX_REFERENCES
from .semantic_response import SemanticOptions, _json_body

_OPTIONS = SemanticOptions(
    max_json_bytes=64 << 10,
    max_total_json_bytes=8 << 20,
    max_json_depth=16,
    max_json_nodes=2048,
)
Representation = Literal["available", "unavailable", "not_applicable", "unknown"]
ResponseClass = Literal["1xx", "2xx", "3xx", "4xx", "5xx", "unknown"]


class HypothesisFeatureError(ValueError):
    """Fixed local diagnostic."""


class HypothesisFeatureRow(DomainModel):
    occurrence_id: Digest
    request_message_id: Digest
    response_message_id: Digest | None
    method: Method
    response_status: Annotated[int, Field(ge=100, le=599)] | None
    response_class: ResponseClass
    redirect_observed: bool
    representation: Representation
    graph_observation_ids: Annotated[
        tuple[Digest, ...], Field(max_length=MAX_OBSERVATIONS)
    ]
    reference_ids: Annotated[tuple[Digest, ...], Field(max_length=MAX_REFERENCES)]
    identity_candidate_ids: Annotated[
        tuple[Digest, ...], Field(max_length=MAX_CANDIDATES)
    ]

    @model_validator(mode="after")
    def consistent(self):
        for ids in (
            self.graph_observation_ids,
            self.reference_ids,
            self.identity_candidate_ids,
        ):
            if ids != tuple(sorted(set(ids))):
                raise ValueError("invalid_feature_membership")
        status = self.response_status
        if (
            self.response_class
            != ("unknown" if status is None else f"{status // 100}xx")
            or (self.response_message_id is None and status is not None)
            or self.request_message_id == self.response_message_id
        ):
            raise ValueError("invalid_feature_transport")
        if status is None:
            allowed = ("unknown",)
        elif self.method == "GET" and status == 200 and not self.redirect_observed:
            allowed = ("available", "unavailable")
        else:
            allowed = ("not_applicable",)
        if self.representation not in allowed:
            raise ValueError("invalid_feature_representation")
        return self


def _memberships(review):
    app = review.review.application
    graph, refs, identity = defaultdict(set), defaultdict(set), defaultdict(set)
    for observation in app.graph.context.observations:
        for occurrence in observation.occurrence_ids:
            graph[occurrence].add(observation.id)
    for reference in app.references.observations:
        refs[reference.occurrence_id].add(reference.id)
    native = {c.native_relation_id: c for c in review.review.identity.candidates}
    for candidate in review.candidates:
        relevant = set(candidate.left_signal_ids) | set(candidate.right_signal_ids)
        for member in native[candidate.candidate_id].members:
            if member.native_signal_id in relevant:
                identity[member.occurrence_id].add(candidate.candidate_id)
    return graph, refs, identity


def _ids(index, occurrence):
    return tuple(sorted(index.get(occurrence, ())))


class HypothesisFeatureContext(DomainModel):
    schema_version: Literal["hypothesis-feature-context.h1a.v1"] = (
        "hypothesis-feature-context.h1a.v1"
    )
    review: IdentityPremiseReview
    rows: Annotated[tuple[HypothesisFeatureRow, ...], Field(max_length=MAX_OCCURRENCES)]
    incomplete: bool
    semantic_applicability_verified: Literal[False] = False
    authorization_verified: Literal[False] = False
    evidence_provenance_verified: Literal[False] = False
    finding_created: Literal[False] = False
    dispatch_enabled: Literal[False] = False

    @field_validator(
        "semantic_applicability_verified",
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
        app = self.review.review.application
        if tuple(r.occurrence_id for r in self.rows) != tuple(
            r.occurrence_id for r in app.rows
        ):
            raise ValueError("invalid_feature_occurrences")
        indexes = _memberships(self.review)
        messages = set()
        for row, original in zip(self.rows, app.rows, strict=True):
            if (row.request_message_id, row.method) != (
                original.request_message_id,
                original.method,
            ):
                raise ValueError("invalid_feature_binding")
            if (
                row.graph_observation_ids,
                row.reference_ids,
                row.identity_candidate_ids,
            ) != tuple(_ids(index, row.occurrence_id) for index in indexes):
                raise ValueError("invalid_feature_membership")
            for message in (row.request_message_id, row.response_message_id):
                if message is not None:
                    if message in messages:
                        raise ValueError("duplicate_feature_message")
                    messages.add(message)
        if self.incomplete != bool(
            self.review.incomplete
            or any(r.representation in ("unknown", "unavailable") for r in self.rows)
        ):
            raise ValueError("invalid_feature_completeness")
        return self


def prepare_hypothesis_features(
    source: ImportResult, *, manifest: ScopeManifest, acceptance: AcceptedScope
) -> HypothesisFeatureContext:
    """One fresh native pass; local bounded JSON availability, not a detector."""
    scope = classify_import_scope(manifest, source, acceptance)
    review = build_identity_premise_review(
        source, manifest=manifest, acceptance=acceptance
    )
    return _project_hypothesis_features(source, scope, review)


def _project_hypothesis_features(source, scope, review):
    app = review.review.application
    if scope.acceptance != app.graph.context.acceptance:
        raise HypothesisFeatureError("invalid_feature_binding")
    decisions = {
        d.occurrence_id: d for d in scope.exchanges if d.request.status == "IN_SCOPE"
    }
    if set(decisions) != {r.occurrence_id for r in app.rows}:
        raise HypothesisFeatureError("invalid_feature_scope")
    exchanges = {e.occurrence_id: e for e in source.exchanges}
    indexes = _memberships(review)
    rows = []
    remaining = _OPTIONS.max_total_json_bytes
    # Canonical occurrence order makes the shared budget deterministic.
    for original in app.rows:
        ref = original.occurrence_id
        decision = decisions[ref]
        exchange = exchanges[ref]
        requests = tuple(m for m in exchange.messages if m.core.direction == "request")
        responses = tuple(
            m for m in exchange.messages if m.core.direction == "response"
        )
        if (
            len(requests) != 1
            or len(responses) > 1
            or requests[0].core.id != original.request_message_id
            or decision.request_message_id != original.request_message_id
        ):
            raise HypothesisFeatureError("invalid_feature_source")
        response = responses[0] if responses else None
        status = response.status if response is not None else None
        if type(status) is not int or not 100 <= status <= 599:
            status = None
        redirect = decision.redirect is not None
        if status is None:
            representation = "unknown"
        elif original.method != "GET" or status != 200 or redirect:
            representation = "not_applicable"
        else:
            root, parsed, used = _json_body(response, _OPTIONS, remaining)
            remaining = max(0, remaining - used)
            representation = (
                "available"
                if parsed == "parsed" and type(root) in (dict, list)
                else "unavailable"
            )
        rows.append(
            HypothesisFeatureRow(
                occurrence_id=ref,
                request_message_id=original.request_message_id,
                response_message_id=response.core.id if response is not None else None,
                method=original.method,
                response_status=status,
                response_class="unknown" if status is None else f"{status // 100}xx",
                redirect_observed=redirect,
                representation=representation,
                graph_observation_ids=_ids(indexes[0], ref),
                reference_ids=_ids(indexes[1], ref),
                identity_candidate_ids=_ids(indexes[2], ref),
            )
        )
    return HypothesisFeatureContext(
        review=review,
        rows=tuple(rows),
        incomplete=bool(
            review.incomplete
            or any(row.representation in ("unknown", "unavailable") for row in rows)
        ),
    )
