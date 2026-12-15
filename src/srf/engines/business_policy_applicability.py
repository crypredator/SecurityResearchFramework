"""Accepted business-policy applicability for exact H12 sequence windows.

This module evaluates declared policy descriptions only. It never establishes
subject/resource identity, backend effects, authorization, causality or findings.
"""

import hashlib
import json
from typing import Annotated, Literal

from pydantic import Field, field_validator, model_validator

from srf.analyzers.business_effect_context import _OPTIONS
from srf.analyzers.business_invariant_review import _state
from srf.analyzers.research_review import build_research_review
from srf.analyzers.semantic_response import _json_body
from srf.core.models import Digest, DomainModel
from srf.integrations.http.models import ImportResult
from srf.knowledge.scope_import import AcceptedScope, classify_import_scope
from srf.knowledge.scope_models import ScopeManifest
from srf.knowledge.source_replay import SourceReplayReport, _replay_verified

from ._decision_models import Label, _known_label

Relation = Literal[
    "transition_outside_advertised_set",
    "repeated_equal_request_observed_increment",
]
Outcome = Literal["DECLARED_ALLOWED", "DECLARED_NOT_ALLOWED", "UNRESOLVED"]
Conclusion = Literal[
    "CONDITIONAL_ALLOWED",
    "CONDITIONAL_NOT_ALLOWED",
    "CONTEXT_DEPENDENT",
    "UNRESOLVED",
]
MAX_INTERVENING = 8
MAX_WINDOW = 13
MAX_SCENARIOS = 8
MAX_DOCUMENT_BYTES = 16_384

_EXTRA_PREMISES = (
    "accepted_policy_description_truth",
    "policy_authority",
    "same_authenticated_subject",
    "resource_identity",
    "backend_effect_and_causality",
    "capture_completeness",
    "intervening_event_noninterference",
    "clock_domain_and_elapsed_time",
    "actual_repeat_effect_count",
)
_EXTRA_ALTERNATIVES = (
    "accepted_policy_may_be_incomplete_or_inaccurate",
    "same_authenticated_subject_not_established",
    "resource_identity_or_aliasing_not_established",
    "intervening_read_may_have_side_effects",
    "unobserved_concurrent_or_asynchronous_activity",
    "observed_state_delta_is_not_a_verified_backend_effect",
)
_DIAGNOSTICS = {
    "DECLARED_ALLOWED": frozenset(
        {"transition_declared_allowed", "repeat_entitlement_declared"}
    ),
    "DECLARED_NOT_ALLOWED": frozenset(
        {"transition_not_declared_allowed", "repeat_not_entitled"}
    ),
    "UNRESOLVED": frozenset(
        {
            "context_missing",
            "invalid_context",
            "context_unaccepted",
            "binding_mismatch",
            "policy_incomplete",
            "subject_identity_required",
            "resource_identity_required",
            "rule_mismatch",
        }
    ),
}


class BusinessPolicyWindowMember(DomainModel):
    """One exact H12 member in strict exporter-time order."""

    window_index: Annotated[int, Field(ge=0, le=MAX_WINDOW - 1)]
    occurrence_id: Digest
    request_id: Digest
    response_id: Digest
    role: Literal["main", "intervening"]

    @field_validator("window_index", mode="before")
    @classmethod
    def exact_index(cls, value):
        if type(value) is not int:
            raise ValueError("invalid_business_policy_window")
        return value

    @model_validator(mode="after")
    def distinct_messages(self):
        if self.request_id == self.response_id:
            raise ValueError("invalid_business_policy_window")
        return self


class _TransitionPair(DomainModel):
    from_state: Annotated[str, Field(min_length=1, max_length=64)]
    to_state: Annotated[str, Field(min_length=1, max_length=64)]

    @field_validator("from_state", "to_state", mode="before")
    @classmethod
    def exact_state(cls, value):
        if not _state(value):
            raise ValueError("invalid_business_policy_transition")
        return value

    @model_validator(mode="after")
    def changed(self):
        if self.from_state == self.to_state:
            raise ValueError("invalid_business_policy_transition")
        return self


class _TransitionRule(DomainModel):
    kind: Literal["transition"]
    allowed_transitions: Annotated[tuple[_TransitionPair, ...], Field(max_length=64)]

    @model_validator(mode="after")
    def unique_pairs(self):
        pairs = tuple(
            (item.from_state, item.to_state) for item in self.allowed_transitions
        )
        if len(pairs) != len(set(pairs)):
            raise ValueError("duplicate_business_policy_transition")
        return self


class _RepeatRule(DomainModel):
    kind: Literal["repeat"]
    max_identical_mutations_per_window: Annotated[int, Field(ge=1, le=2)]

    @field_validator("max_identical_mutations_per_window", mode="before")
    @classmethod
    def exact_limit(cls, value):
        if type(value) is not int or value not in (1, 2):
            raise ValueError("invalid_business_policy_repeat_limit")
        return value


def _window_shape(window, relation, target_occurrence_id):
    main_size = 5 if relation == "repeated_equal_request_observed_increment" else 3
    main = tuple(member for member in window if member.role == "main")
    intervening = tuple(member for member in window if member.role == "intervening")
    occurrence_ids = tuple(member.occurrence_id for member in window)
    message_ids = tuple(
        message_id
        for member in window
        for message_id in (member.request_id, member.response_id)
    )
    indexes = tuple(member.window_index for member in window)
    main_indexes = tuple(member.window_index for member in main)
    return bool(
        len(window) < main_size
        or len(window) > MAX_WINDOW
        or len(main) != main_size
        or len(intervening) > MAX_INTERVENING
        or indexes != tuple(range(len(window)))
        or main_indexes != tuple(sorted(main_indexes))
        or (
            intervening
            and not (
                main_indexes[0] < min(m.window_index for m in intervening)
                and max(m.window_index for m in intervening) < main_indexes[-1]
            )
        )
        or len(occurrence_ids) != len(set(occurrence_ids))
        or len(message_ids) != len(set(message_ids))
        or target_occurrence_id != main[-2].occurrence_id
    )


class _BusinessPolicyDocument(DomainModel):
    schema_version: Literal["business-policy-window.h13g3.v1"]
    scope: AcceptedScope
    question_id: Digest
    relation: Relation
    target_occurrence_id: Digest
    window: Annotated[
        tuple[BusinessPolicyWindowMember, ...],
        Field(min_length=3, max_length=MAX_WINDOW),
    ]
    method: Literal["POST", "PATCH", "PUT"]
    url: Annotated[str, Field(min_length=1, max_length=8192)]
    mutation_request_digest: Digest
    operation_key: Label
    policy_version: Label
    policy_complete: bool
    subject_scope: Literal["operation_wide", "per_authenticated_subject"]
    resource_scope: Literal["exact_route_operation", "exact_resource"]
    temporal_basis: Literal["ordered_h12_members_only"]
    policy: Annotated[_TransitionRule | _RepeatRule, Field(discriminator="kind")]

    @field_validator("policy_complete", mode="before")
    @classmethod
    def exact_complete(cls, value):
        if type(value) is not bool:
            raise ValueError("invalid_business_policy_completeness")
        return value

    @model_validator(mode="after")
    def consistent(self):
        if (
            _window_shape(self.window, self.relation, self.target_occurrence_id)
            or (
                self.relation == "transition_outside_advertised_set"
                and self.method not in ("PATCH", "PUT")
            )
            or (
                self.relation == "repeated_equal_request_observed_increment"
                and self.method != "POST"
            )
        ):
            raise ValueError("invalid_business_policy_document")
        if not _known_label(self.operation_key) or not _known_label(
            self.policy_version
        ):
            raise ValueError("invalid_business_policy_document")
        return self


class AcceptedBusinessPolicy(DomainModel):
    """Analyst acceptance of exact policy-description bytes for one scope."""

    scope: AcceptedScope
    document_digest: Digest
    authority: Literal["analyst_accepted_business_policy_description"]


class BusinessPolicyScenario(DomainModel):
    document_bytes: (
        Annotated[bytes, Field(min_length=1, max_length=MAX_DOCUMENT_BYTES)] | None
    ) = Field(default=None, exclude=True, repr=False)
    accepted_policy: AcceptedBusinessPolicy | None = Field(
        default=None, exclude=True, repr=False
    )

    @model_validator(mode="after")
    def document_required(self):
        if self.document_bytes is None and self.accepted_policy is not None:
            raise ValueError("business_policy_document_required")
        return self


class BusinessPolicyOutcome(DomainModel):
    submitted_document_digest: Digest | None
    status: Outcome
    diagnostic: str

    @model_validator(mode="after")
    def consistent(self):
        if self.diagnostic not in _DIAGNOSTICS[self.status] or (
            self.status != "UNRESOLVED" and self.submitted_document_digest is None
        ):
            raise ValueError("invalid_business_policy_outcome")
        return self


def _conclusion(rows):
    states = {row.status for row in rows}
    if states == {"DECLARED_ALLOWED"}:
        return "CONDITIONAL_ALLOWED"
    if states == {"DECLARED_NOT_ALLOWED"}:
        return "CONDITIONAL_NOT_ALLOWED"
    if {"DECLARED_ALLOWED", "DECLARED_NOT_ALLOWED"} <= states:
        return "CONTEXT_DEPENDENT"
    return "UNRESOLVED"


class BusinessPolicyReport(DomainModel):
    schema_version: Literal["business-policy-applicability-report.h13g3.v1"] = (
        "business-policy-applicability-report.h13g3.v1"
    )
    replay: SourceReplayReport
    acceptance: AcceptedScope
    question_id: Digest
    relation: Relation
    target_occurrence_id: Digest
    window: Annotated[
        tuple[BusinessPolicyWindowMember, ...],
        Field(min_length=3, max_length=MAX_WINDOW),
    ]
    target_method: Literal["POST", "PATCH", "PUT"]
    target_url_digest: Digest
    mutation_request_digest: Digest
    outcomes: Annotated[
        tuple[BusinessPolicyOutcome, ...],
        Field(min_length=1, max_length=MAX_SCENARIOS),
    ]
    conclusion: Conclusion
    unverified_premises: Annotated[tuple[str, ...], Field(min_length=9, max_length=40)]
    unassessed_alternatives: Annotated[tuple[str, ...], Field(max_length=40)]
    conclusion_scope: Literal["DECLARED_BUSINESS_POLICY_APPLICABILITY_ONLY"] = (
        "DECLARED_BUSINESS_POLICY_APPLICABILITY_ONLY"
    )
    policy_truth_verified: Literal[False] = False
    policy_authority_verified: Literal[False] = False
    subject_identity_verified: Literal[False] = False
    resource_identity_verified: Literal[False] = False
    authorization_verified: Literal[False] = False
    backend_effect_verified: Literal[False] = False
    causality_verified: Literal[False] = False
    intervening_event_influence_verified: Literal[False] = False
    proof_sufficiency_verified: Literal[False] = False
    native_proof_created: Literal[False] = False
    finding_created: Literal[False] = False
    suppression_allowed: Literal[False] = False
    dispatch_enabled: Literal[False] = False

    @field_validator(
        "policy_truth_verified",
        "policy_authority_verified",
        "subject_identity_verified",
        "resource_identity_verified",
        "authorization_verified",
        "backend_effect_verified",
        "causality_verified",
        "intervening_event_influence_verified",
        "proof_sufficiency_verified",
        "native_proof_created",
        "finding_created",
        "suppression_allowed",
        "dispatch_enabled",
        mode="before",
    )
    @classmethod
    def exact_false(cls, value):
        if value is not False:
            raise ValueError("invalid_business_policy_authority_flag")
        return value

    @model_validator(mode="after")
    def consistent(self):
        if (
            (
                self.replay.case_digest,
                self.replay.receipt_id,
                self.replay.blob_id,
            )
            != (
                self.acceptance.case_digest,
                self.acceptance.receipt_id,
                self.acceptance.blob_id,
            )
            or self.replay.exchange_count < len(self.window)
            or _window_shape(self.window, self.relation, self.target_occurrence_id)
            or (
                self.relation == "transition_outside_advertised_set"
                and self.target_method not in ("PATCH", "PUT")
            )
            or (
                self.relation == "repeated_equal_request_observed_increment"
                and self.target_method != "POST"
            )
            or self.conclusion != _conclusion(self.outcomes)
            or not set(_EXTRA_PREMISES) <= set(self.unverified_premises)
            or self.unverified_premises != tuple(sorted(set(self.unverified_premises)))
            or self.unassessed_alternatives
            != tuple(sorted(set(self.unassessed_alternatives)))
        ):
            raise ValueError("invalid_business_policy_report")
        return self


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate_json_key")
        result[key] = value
    return result


def _raw_body(message):
    raw = message.body.decoded
    if raw is None:
        text = message.body.text
        if type(text) is not str:
            return None
        raw = text.encode("utf-8")
    return raw if type(raw) is bytes else None


def _parse_object(message, remaining):
    value, status, used = _json_body(message, _OPTIONS, remaining)
    if status != "parsed" or type(value) is not dict:
        raise ValueError("invalid_business_policy_selection")
    return value, max(0, remaining - used)


def _observed_transition(main, exchanges):
    before = exchanges[main[0].occurrence_id]
    mutation = exchanges[main[1].occurrence_id]
    after = exchanges[main[2].occurrence_id]
    before_response = next(
        message for message in before.messages if message.core.direction == "response"
    )
    mutation_request = next(
        message for message in mutation.messages if message.core.direction == "request"
    )
    after_response = next(
        message for message in after.messages if message.core.direction == "response"
    )
    remaining = _OPTIONS.max_total_json_bytes
    before_body, remaining = _parse_object(before_response, remaining)
    request_body, remaining = _parse_object(mutation_request, remaining)
    after_body, remaining = _parse_object(after_response, remaining)
    old, asked, new = (
        before_body.get("state"),
        request_body.get("state"),
        after_body.get("state"),
    )
    if (
        not (_state(old) and _state(asked) and _state(new))
        or old == new
        or asked != new
    ):
        raise ValueError("invalid_business_policy_selection")
    return old, new


def _ordered_window(question, review, exchanges):
    main_ids = tuple(question.occurrence_ids)
    intervening_ids = tuple(question.intervening_ids)
    if (
        len(main_ids) not in (3, 5)
        or len(intervening_ids) > MAX_INTERVENING
        or len(set(main_ids + intervening_ids)) != len(main_ids) + len(intervening_ids)
        or question.target_occurrence_id != main_ids[-2]
    ):
        raise ValueError("invalid_business_policy_selection")
    rows = {row.occurrence_id: row for row in review.inventory.effects.context.rows}
    selected_ids = main_ids + intervening_ids
    selected_rows = []
    for ref in selected_ids:
        row = rows.get(ref)
        if row is None or row.exporter_bounds_us is None or ref not in exchanges:
            raise ValueError("invalid_business_policy_selection")
        selected_rows.append(row)
    ordered_rows = sorted(
        selected_rows, key=lambda row: (row.exporter_bounds_us, row.occurrence_id)
    )
    if any(
        first.exporter_bounds_us[1] >= second.exporter_bounds_us[0]
        for first, second in zip(ordered_rows, ordered_rows[1:])
    ):
        raise ValueError("invalid_business_policy_selection")
    main_position = 0
    window = []
    for index, row in enumerate(ordered_rows):
        ref = row.occurrence_id
        exchange = exchanges[ref]
        requests = tuple(
            message
            for message in exchange.messages
            if message.core.direction == "request"
        )
        responses = tuple(
            message
            for message in exchange.messages
            if message.core.direction == "response"
        )
        if len(requests) != 1 or len(responses) != 1:
            raise ValueError("invalid_business_policy_selection")
        if ref in main_ids:
            expected_request = question.request_ids[main_position]
            expected_response = question.response_ids[main_position]
            role = "main"
            main_position += 1
        else:
            offset = intervening_ids.index(ref)
            expected_request = question.intervening_request_ids[offset]
            expected_response = question.intervening_response_ids[offset]
            role = "intervening"
        if (
            requests[0].core.id != expected_request
            or responses[0].core.id != expected_response
            or row.request_message_id != expected_request
            or row.response_message_id != expected_response
        ):
            raise ValueError("invalid_business_policy_selection")
        window.append(
            BusinessPolicyWindowMember(
                window_index=index,
                occurrence_id=ref,
                request_id=expected_request,
                response_id=expected_response,
                role=role,
            )
        )
    if main_position != len(main_ids) or _window_shape(
        tuple(window), question.relation, question.target_occurrence_id
    ):
        raise ValueError("invalid_business_policy_selection")
    return tuple(window)


def _observed_binding(question, window, exchanges):
    main = tuple(member for member in window if member.role == "main")
    mutation_refs = (
        (main[1].occurrence_id, main[3].occurrence_id)
        if question.relation == "repeated_equal_request_observed_increment"
        else (main[1].occurrence_id,)
    )
    requests = []
    bodies = []
    for ref in mutation_refs:
        exchange = exchanges[ref]
        request = next(
            message
            for message in exchange.messages
            if message.core.direction == "request"
        )
        body = _raw_body(request)
        if body is None:
            raise ValueError("invalid_business_policy_selection")
        requests.append(request)
        bodies.append(body)
    target_request = requests[-1]
    if (
        len({request.method for request in requests}) != 1
        or len({request.url for request in requests}) != 1
        or len(set(bodies)) != 1
    ):
        raise ValueError("invalid_business_policy_selection")
    expected_method = (
        "POST"
        if question.relation == "repeated_equal_request_observed_increment"
        else target_request.method
    )
    if target_request.method != expected_method or target_request.method not in (
        "POST",
        "PATCH",
        "PUT",
    ):
        raise ValueError("invalid_business_policy_selection")
    return (
        target_request,
        hashlib.sha256(bodies[-1]).hexdigest(),
        _observed_transition(main, exchanges)
        if question.relation == "transition_outside_advertised_set"
        else None,
    )


def _decision(doc, observed_transition):
    if not doc.policy_complete:
        return "UNRESOLVED", "policy_incomplete"
    if doc.subject_scope != "operation_wide":
        return "UNRESOLVED", "subject_identity_required"
    if doc.resource_scope != "exact_route_operation":
        return "UNRESOLVED", "resource_identity_required"
    if doc.relation == "transition_outside_advertised_set":
        if doc.policy.kind != "transition" or observed_transition is None:
            return "UNRESOLVED", "rule_mismatch"
        allowed = {
            (item.from_state, item.to_state) for item in doc.policy.allowed_transitions
        }
        if observed_transition in allowed:
            return "DECLARED_ALLOWED", "transition_declared_allowed"
        return "DECLARED_NOT_ALLOWED", "transition_not_declared_allowed"
    if doc.relation == "repeated_equal_request_observed_increment":
        if doc.policy.kind != "repeat":
            return "UNRESOLVED", "rule_mismatch"
        if doc.policy.max_identical_mutations_per_window >= 2:
            return "DECLARED_ALLOWED", "repeat_entitlement_declared"
        return "DECLARED_NOT_ALLOWED", "repeat_not_entitled"
    return "UNRESOLVED", "rule_mismatch"


def _scenario(
    scenario,
    scope,
    question,
    window,
    target_request,
    mutation_digest,
    observed_transition,
):
    raw = scenario.document_bytes
    digest = (
        hashlib.sha256(raw).hexdigest()
        if type(raw) is bytes and 0 < len(raw) <= MAX_DOCUMENT_BYTES
        else None
    )

    def stop(code):
        return BusinessPolicyOutcome(
            submitted_document_digest=digest,
            status="UNRESOLVED",
            diagnostic=code,
        )

    if raw is None:
        return stop("context_missing")
    if digest is None:
        return stop("invalid_context")
    accepted = scenario.accepted_policy
    if type(accepted) is not AcceptedBusinessPolicy:
        return stop("context_unaccepted")
    try:
        if (
            accepted.__dict__.keys() != AcceptedBusinessPolicy.model_fields.keys()
            or accepted.__pydantic_extra__ is not None
            or type(accepted.scope) is not AcceptedScope
            or accepted.scope.__dict__.keys() != AcceptedScope.model_fields.keys()
            or accepted.scope.__pydantic_extra__ is not None
            or accepted.scope.analyst_accepted is not True
            or accepted.scope.authorization_verified is not False
        ):
            return stop("invalid_context")
        accepted = AcceptedBusinessPolicy.model_validate(accepted.model_dump())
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
        doc = _BusinessPolicyDocument.model_validate_json(raw)
    except (ValueError, TypeError, AttributeError, RecursionError):
        return stop("invalid_context")
    if (
        doc.scope != scope
        or doc.question_id != question.id
        or doc.relation != question.relation
        or doc.target_occurrence_id != question.target_occurrence_id
        or doc.window != window
        or doc.method != target_request.method
        or doc.url != target_request.url
        or doc.mutation_request_digest != mutation_digest
    ):
        return stop("binding_mismatch")
    status, diagnostic = _decision(doc, observed_transition)
    return BusinessPolicyOutcome(
        submitted_document_digest=digest,
        status=status,
        diagnostic=diagnostic,
    )


def review_business_policy_applicability(
    source: ImportResult,
    *,
    raw: bytes,
    manifest: ScopeManifest,
    acceptance: AcceptedScope,
    question_id: str,
    scenarios: tuple[BusinessPolicyScenario, ...] = (BusinessPolicyScenario(),),
) -> BusinessPolicyReport:
    """Compare explicit policy descriptions for one exact H12 window."""
    if type(question_id) is not str or len(question_id) != 64:
        raise ValueError("invalid_business_policy_selection")
    if (
        type(scenarios) is not tuple
        or not 1 <= len(scenarios) <= MAX_SCENARIOS
        or any(
            type(item) is not BusinessPolicyScenario
            or item.__dict__.keys() != BusinessPolicyScenario.model_fields.keys()
            or item.__pydantic_extra__ is not None
            for item in scenarios
        )
    ):
        raise ValueError("invalid_business_policy_scenarios")
    fresh, replay = _replay_verified(source, raw=raw)
    scope = classify_import_scope(manifest, fresh, acceptance)
    if not scope.import_complete or not scope.all_observed_requests_match:
        raise ValueError("business_policy_scope_not_fully_matched")
    review = build_research_review(
        fresh, manifest=manifest, acceptance=scope.acceptance
    )
    question = next(
        (
            item
            for item in review.inventory.invariants.questions
            if item.id == question_id
        ),
        None,
    )
    if (
        question is None
        or question.kind != "business_policy"
        or question.state != "REVIEW_ONLY"
        or question.rule_applicability != "UNKNOWN"
        or question.interference_verified is not False
        or question.relation
        not in (
            "transition_outside_advertised_set",
            "repeated_equal_request_observed_increment",
        )
    ):
        raise ValueError("invalid_business_policy_selection")
    exchanges = {exchange.occurrence_id: exchange for exchange in fresh.exchanges}
    if len(exchanges) != len(fresh.exchanges):
        raise ValueError("invalid_business_policy_source")
    window = _ordered_window(question, review, exchanges)
    target_request, mutation_digest, observed_transition = _observed_binding(
        question, window, exchanges
    )
    outcomes = tuple(
        _scenario(
            item,
            scope.acceptance,
            question,
            window,
            target_request,
            mutation_digest,
            observed_transition,
        )
        for item in scenarios
    )
    return BusinessPolicyReport(
        replay=replay,
        acceptance=scope.acceptance,
        question_id=question.id,
        relation=question.relation,
        target_occurrence_id=question.target_occurrence_id,
        window=window,
        target_method=target_request.method,
        target_url_digest=hashlib.sha256(
            target_request.url.encode("utf-8")
        ).hexdigest(),
        mutation_request_digest=mutation_digest,
        outcomes=outcomes,
        conclusion=_conclusion(outcomes),
        unverified_premises=tuple(
            sorted(set(question.unverified_premises) | set(_EXTRA_PREMISES))
        ),
        unassessed_alternatives=tuple(
            sorted(set(question.unassessed_alternatives) | set(_EXTRA_ALTERNATIVES))
        ),
    )
