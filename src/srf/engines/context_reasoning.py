"""Conditional comparison of explicitly supplied policy contexts.

The native engines own semantics. This module never decides which premise
is true, combines evidence across contexts, or establishes a contradiction
in independently authenticated facts.
"""

import hashlib
from typing import Annotated, Literal

from pydantic import Field, field_validator, model_validator

from srf.core.models import Digest, DomainModel, Evidence
from srf.core.validation import ResearchCase
from srf.integrations.http.models import ImportResult
from srf.knowledge.rule_registry import Alternative, Requirement, RuleRegistry
from srf.knowledge.scope_import import AcceptedScope
from srf.knowledge.scope_models import ScopeManifest
from srf.knowledge.source_replay import SourceReplayReport, _replay_verified

from ._decision_models import AcceptedContext
from .guided_verification import _INCONCLUSIVE, _NEGATIVE, _POSITIVE, GuidedResult
from .scoped_reasoning import (
    ReasoningError,
    ReasoningSelection,
    ScopedEvaluation,
    evaluate_scoped,
)

MAX_SCENARIOS = 8
MAX_CONTEXT_BYTES = 16384
MAX_EVIDENCE_IDS = 64

Outcome = Literal[
    "blocked", "context_required", "inconclusive", "evidence_satisfied", "refuted"
]
Conclusion = Literal[
    "BLOCKED",
    "UNRESOLVED",
    "CONDITIONAL_SUPPORT",
    "CONDITIONAL_REFUTATION",
    "CONTEXT_DEPENDENT",
]


_BLOCKED = frozenset(
    ("INCOMPLETE_IMPORT", "SCOPE_NOT_FULLY_MATCHED", "SELECTION_MISMATCH")
)
_DIAGNOSTICS = {
    "blocked": _BLOCKED,
    "context_required": frozenset(("context_missing", "context_unaccepted")),
    "inconclusive": _INCONCLUSIVE | {"shape_mismatch", "dependency_error"},
    "evidence_satisfied": frozenset(_POSITIVE.values()),
    "refuted": frozenset(_NEGATIVE.values()),
}


class ReasoningScenario(DomainModel):
    context_bytes: (
        Annotated[bytes, Field(min_length=1, max_length=MAX_CONTEXT_BYTES)] | None
    ) = Field(default=None, exclude=True, repr=False)
    accepted_context: AcceptedContext | None = Field(
        default=None, exclude=True, repr=False
    )

    @model_validator(mode="after")
    def document_required(self):
        if self.context_bytes is None and self.accepted_context is not None:
            raise ValueError("context_document_required")
        return self


class ContextOutcome(DomainModel):
    submitted_context_digest: Digest | None
    status: Outcome
    diagnostic: Annotated[str, Field(min_length=1, max_length=64)]
    native_claim_id: Digest | None = None
    context_receipt_id: Digest | None = None
    har_evidence_ids: Annotated[
        tuple[Digest, ...], Field(max_length=MAX_EVIDENCE_IDS)
    ] = ()
    context_evidence_ids: Annotated[
        tuple[Digest, ...], Field(max_length=MAX_EVIDENCE_IDS)
    ] = ()
    native_evidence_ids: Annotated[
        tuple[Digest, ...], Field(max_length=MAX_EVIDENCE_IDS)
    ] = ()

    local_evidence: Annotated[
        tuple[Evidence, ...], Field(max_length=MAX_EVIDENCE_IDS)
    ] = Field(default=(), exclude=True, repr=False)

    @model_validator(mode="after")
    def consistent(self):
        if self.diagnostic not in _DIAGNOSTICS[self.status]:
            raise ValueError("invalid_outcome_diagnostic")
        if (
            self.status in ("evidence_satisfied", "refuted")
            and self.submitted_context_digest is None
        ):
            raise ValueError("missing_context_digest")
        for ids in (
            self.native_evidence_ids,
            self.har_evidence_ids,
            self.context_evidence_ids,
        ):
            if ids != tuple(sorted(set(ids))):
                raise ValueError("noncanonical_evidence")
        if set(self.har_evidence_ids) & set(self.context_evidence_ids) or set(
            self.native_evidence_ids
        ) != set(self.har_evidence_ids) | set(self.context_evidence_ids):
            raise ValueError("invalid_evidence_partition")
        if self.local_evidence and (
            tuple(e.id for e in self.local_evidence) != self.native_evidence_ids
            or any(
                len(e.selector) > 4096
                or len(e.transformations) > 16
                or any(len(t) > 4096 for t in e.transformations)
                for e in self.local_evidence
            )
        ):
            raise ValueError("invalid_local_evidence")
        if self.status == "evidence_satisfied":
            if (
                self.native_claim_id is None
                or self.context_receipt_id is None
                or not self.har_evidence_ids
                or not self.context_evidence_ids
            ):
                raise ValueError("missing_native_claim")
        elif (
            self.native_claim_id is not None
            or self.native_evidence_ids
            or self.context_receipt_id is not None
        ):
            raise ValueError("unexpected_native_claim")
        return self


def _conclusion(rows):
    states = {row.status for row in rows}
    if states == {"blocked"}:
        return "BLOCKED"
    if {"evidence_satisfied", "refuted"} <= states:
        return "CONTEXT_DEPENDENT"
    if states == {"evidence_satisfied"}:
        return "CONDITIONAL_SUPPORT"
    if states == {"refuted"}:
        return "CONDITIONAL_REFUTATION"
    return "UNRESOLVED"


class ContextReasoningReport(DomainModel):
    schema_version: Literal["context-reasoning.v1"] = "context-reasoning.v1"
    replay: SourceReplayReport
    acceptance: AcceptedScope
    selection: ReasoningSelection
    occurrence_ids: Annotated[tuple[Digest, ...], Field(max_length=2)]
    outcomes: Annotated[
        tuple[ContextOutcome, ...], Field(min_length=1, max_length=MAX_SCENARIOS)
    ]
    conclusion: Conclusion
    independently_unverified_requirements: Annotated[
        tuple[Requirement, ...], Field(max_length=32)
    ]
    independently_unassessed_alternatives: Annotated[
        tuple[Alternative, ...], Field(max_length=16)
    ]
    post_readiness_gates: Annotated[tuple[Requirement, ...], Field(max_length=32)]
    policy_truth_verified: Literal[False] = False
    semantic_contradiction_verified: Literal[False] = False
    authorization_verified: Literal[False] = False
    confirmed_finding_created: Literal[False] = False
    active_requests_enabled: Literal[False] = False

    @field_validator(
        "policy_truth_verified",
        "semantic_contradiction_verified",
        "authorization_verified",
        "confirmed_finding_created",
        "active_requests_enabled",
        mode="before",
    )
    @classmethod
    def exact_false(cls, value):
        if value is not False:
            raise ValueError("invalid_authority_flag")
        return value

    @model_validator(mode="after")
    def consistent(self):
        if (self.replay.case_digest, self.replay.receipt_id, self.replay.blob_id) != (
            self.acceptance.case_digest,
            self.acceptance.receipt_id,
            self.acceptance.blob_id,
        ):
            raise ValueError("replay_binding_mismatch")
        keys = tuple(row.submitted_context_digest or "" for row in self.outcomes)
        if keys != tuple(sorted(set(keys))) or self.conclusion != _conclusion(
            self.outcomes
        ):
            raise ValueError("invalid_reasoning_summary")
        record = RuleRegistry().lookup(self.selection.rule_id, self.selection.revision)
        if (
            record is None
            or record.digest != self.selection.descriptor_digest
            or self.independently_unverified_requirements
            != record.descriptor.requirements
            or self.independently_unassessed_alternatives
            != record.descriptor.alternatives
            or self.post_readiness_gates != record.descriptor.post_readiness_gates
        ):
            raise ValueError("invalid_descriptor_projection")
        for row in self.outcomes:
            if row.local_evidence and any(
                (e.occurrence_id in self.occurrence_ids)
                != (e.id in row.har_evidence_ids)
                for e in row.local_evidence
            ):
                raise ValueError("invalid_local_evidence_partition")
            if (
                (row.status == "blocked") != (self.conclusion == "BLOCKED")
                or (
                    row.status == "evidence_satisfied"
                    and row.diagnostic != _POSITIVE[self.selection.rule_id]
                )
                or (
                    row.status == "refuted"
                    and row.diagnostic != _NEGATIVE[self.selection.rule_id]
                )
            ):
                raise ValueError("invalid_outcome_binding")
        if self.conclusion == "BLOCKED":
            if self.occurrence_ids:
                raise ValueError("unexpected_occurrences")
        elif len(set(self.occurrence_ids)) != len(self.selection.positions) or len(
            self.occurrence_ids
        ) != len(self.selection.positions):
            raise ValueError("invalid_occurrences")
        return self


def _scenarios(values):
    invalid = False
    rows = {}
    try:
        if type(values) is not tuple or not 1 <= len(values) <= MAX_SCENARIOS:
            raise ValueError("scenario_limit")
        for value in values:
            if (
                type(value) is not ReasoningScenario
                or value.__dict__.keys() != ReasoningScenario.model_fields.keys()
                or value.__pydantic_extra__ is not None
            ):
                raise ValueError("invalid_scenario")
            raw, accepted = value.context_bytes, value.accepted_context
            if raw is not None and (
                type(raw) is not bytes or not 1 <= len(raw) <= MAX_CONTEXT_BYTES
            ):
                raise ValueError("invalid_document")
            if accepted is not None:
                if (
                    type(accepted) is not AcceptedContext
                    or accepted.__dict__.keys() != AcceptedContext.model_fields.keys()
                    or accepted.__pydantic_extra__ is not None
                    or type(accepted.case) is not str
                    or len(accepted.case) > 8192
                    or type(accepted.document_digest) is not str
                    or len(accepted.document_digest) != 64
                    or type(accepted.authority) is not str
                    or len(accepted.authority) > 64
                ):
                    raise ValueError("invalid_context")
                normalized = AcceptedContext(**dict(accepted))
                if normalized != accepted:
                    raise ValueError("invalid_context")
                accepted = normalized
            checked = ReasoningScenario(context_bytes=raw, accepted_context=accepted)
            key = hashlib.sha256(raw).hexdigest() if raw is not None else ""
            if key in rows:
                raise ValueError("duplicate_context")
            rows[key] = checked
    except (ValueError, TypeError, AttributeError):
        invalid = True
    if invalid:
        raise ReasoningError("invalid_scenarios")
    return tuple(sorted(rows.items()))


# Exact registration/profile contracts of the seven existing native engines.
_CONTEXT_PROFILES = {
    "I01.owner-only-read.v1": (
        "synthetic owner context",
        "owner-context.v1",
        "owner-document.v1",
    ),
    "I02.privileged-read.v1": (
        "synthetic role context",
        "role-context.v1",
        "role-document.v1",
    ),
    "I03.protected-field-read.v1": (
        "synthetic role context",
        "role-context.v1",
        "role-document.v1",
    ),
    "D01.restricted-credential-read.v1": (
        "synthetic credential context",
        "credential-context.v1",
        "credential-document.v1",
    ),
    "business.required-relationship.v1": (
        "synthetic relationship context",
        "relationship-context.v1",
        "relationship-context.v1",
    ),
    "business.idempotency-records.v1": (
        "synthetic independent record context",
        "idempotency-context.v1",
        "idempotency-context.v1",
    ),
    "business.exclusive-projection.v1": (
        "synthetic independent projection context",
        "conflict-context.v1",
        "conflict-context.v1",
    ),
}


def _context_graph(source, result, raw, digest):
    label, key, profile = _CONTEXT_PROFILES[result.selection.rule_id]
    expected, receipt = source.case.register(raw, label, key + "/" + digest)
    expected, occurrence = expected.record_occurrence(receipt.id, profile, 0)
    actual = result.native_result.case
    if any(
        getattr(actual, name) != getattr(expected, name)
        for name in (
            "blobs",
            "receipts",
            "occurrences",
            "receipt_occurrence_links",
            "messages",
        )
    ):
        raise ReasoningError("invalid_native_result")
    return receipt.id, occurrence.id


def _outcome(result, digest, source, raw):
    if result.gate != "NATIVE_EVALUATION":
        if result.gate not in _BLOCKED or result.native_result is not None:
            raise ReasoningError("invalid_native_result")
        return ContextOutcome(
            submitted_context_digest=digest, status="blocked", diagnostic=result.gate
        )
    native = result.native_result
    if (
        type(native) is not GuidedResult
        or type(native.diagnostic) is not str
        or len(native.diagnostic) > 64
        or type(native.status) is not str
        or native.status not in _DIAGNOSTICS
        or native.status == "blocked"
        or native.diagnostic not in _DIAGNOSTICS[native.status]
        or native.rule != result.selection.rule_id
        or result.submitted_context_digest != digest
        or type(native.confirmed_count) is not int
        or native.confirmed_count != 0
        or type(native.finding_count) is not int
    ):
        raise ReasoningError("invalid_native_result")
    common = dict(
        submitted_context_digest=digest,
        status=native.status,
        diagnostic=native.diagnostic,
    )
    if native.status == "evidence_satisfied":
        case = native.case
        if (
            digest is None
            or native.diagnostic != _POSITIVE[result.selection.rule_id]
            or native.finding_count != 1
            or type(case) is not ResearchCase
            or len(case.claims) != 1
            or len(case.findings) != 1
            or case.assessments
            or case.findings[0].status != "Potential Finding"
            or case.case != source.case.case
        ):
            raise ReasoningError("invalid_native_result")
        receipt_id, context_occurrence = _context_graph(source, result, raw, digest)
        claim = case.claims[0]
        if len(case.evidence) > MAX_EVIDENCE_IDS:
            raise ReasoningError("invalid_native_result")
        evidence = {ev.id: ev for ev in case.evidence}
        if (
            case.findings[0].claim_ids != (claim.id,)
            or claim.opposing_evidence_ids
            or not 1 <= len(claim.evidence_ids) <= MAX_EVIDENCE_IDS
            or len(set(claim.evidence_ids)) != len(claim.evidence_ids)
            or len(evidence) != len(case.evidence)
            or not set(claim.evidence_ids) <= evidence.keys()
            or any(
                evidence[key].occurrence_id
                not in (*result.occurrence_ids, context_occurrence)
                for key in claim.evidence_ids
            )
        ):
            raise ReasoningError("invalid_native_result")
        return ContextOutcome(
            **common,
            native_claim_id=claim.id,
            native_evidence_ids=tuple(sorted(claim.evidence_ids)),
            context_receipt_id=receipt_id,
            local_evidence=tuple(evidence[key] for key in sorted(claim.evidence_ids)),
            har_evidence_ids=tuple(
                sorted(
                    key
                    for key in claim.evidence_ids
                    if evidence[key].occurrence_id in result.occurrence_ids
                )
            ),
            context_evidence_ids=tuple(
                sorted(
                    key
                    for key in claim.evidence_ids
                    if evidence[key].occurrence_id == context_occurrence
                )
            ),
        )
    if (
        native.status not in ("context_required", "inconclusive", "refuted")
        or native.finding_count != 0
        or native.case is not None
        or (
            native.status == "refuted"
            and (
                digest is None
                or native.diagnostic != _NEGATIVE[result.selection.rule_id]
            )
        )
    ):
        raise ReasoningError("invalid_native_result")
    return ContextOutcome(**common)


def reason_over_contexts(
    source: ImportResult,
    *,
    raw: bytes,
    manifest: ScopeManifest,
    acceptance: AcceptedScope,
    selection: ReasoningSelection,
    scenarios: tuple[ReasoningScenario, ...] = (ReasoningScenario(),),
) -> ContextReasoningReport:
    """Compare native conditional outcomes for one fixed rule/exchange selection.

    Context byte digests identify submissions, not independent sources.
    All contexts remain independently unverified. Mixed outcomes establish
    context dependence only, not a contradiction in the same proposition.
    """
    checked = _scenarios(scenarios)
    fresh, replay = _replay_verified(source, raw=raw)
    outcomes = []
    first = None
    for key, scenario in checked:
        result = evaluate_scoped(
            fresh,
            manifest=manifest,
            acceptance=acceptance,
            selection=selection,
            context_bytes=scenario.context_bytes,
            accepted_context=scenario.accepted_context,
        )
        if type(result) is not ScopedEvaluation:
            raise ReasoningError("invalid_native_result")
        if first is None:
            first = result
        elif (
            result.acceptance,
            result.selection,
            result.occurrence_ids,
            result.gate,
        ) != (first.acceptance, first.selection, first.occurrence_ids, first.gate):
            raise ReasoningError("inconsistent_reasoning_binding")
        outcomes.append(_outcome(result, key or None, fresh, scenario.context_bytes))
    descriptor = (
        RuleRegistry()
        .lookup(first.selection.rule_id, first.selection.revision)
        .descriptor
    )
    rows = tuple(outcomes)
    return ContextReasoningReport(
        replay=replay,
        acceptance=first.acceptance,
        selection=first.selection,
        occurrence_ids=first.occurrence_ids,
        outcomes=rows,
        conclusion=_conclusion(rows),
        independently_unverified_requirements=descriptor.requirements,
        independently_unassessed_alternatives=descriptor.alternatives,
        post_readiness_gates=descriptor.post_readiness_gates,
    )
