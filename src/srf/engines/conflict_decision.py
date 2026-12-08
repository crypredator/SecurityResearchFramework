"""Offline decisions about mutually exclusive synthetic response projections."""

import hashlib
import json
from typing import Annotated, Literal
from urllib.parse import urlsplit

from pydantic import AwareDatetime, Field, model_validator

from srf.analyzers import (
    CoverageRequest,
    LifecycleProfile,
    PrivacyPolicyV1,
    SourceLocator,
    SourceMapping,
    TenantScopeMapping,
    WorkflowCorrelationProfile,
)
from srf.analyzers._coverage_sources import SourceError, SourceResolver
from srf.analyzers.analysis_foundation import FoundationOptions
from srf.analyzers.concurrency import (
    ConcurrencyAnalysis,
    ConflictProfile,
    _prepare,
    analyze_concurrency,
)
from srf.analyzers.pipeline import PipelineOptions, _preflight
from srf.analyzers.source_coverage import (
    CoverageBatchV1,
    _Budget,
    inspect_source_coverage,
)
from srf.core.models import (
    AnalystAssessment,
    Availability,
    Claim,
    Datum,
    Digest,
    DomainModel,
    Evidence,
    Finding,
    Knowledge,
    Observation,
    identity,
)
from srf.core.validation import ResearchCase

from ._decision_models import AcceptedContext, Label, _known_label
from .evidence_decision import _extend, _require, _Stop, _unique

_RULE = "business.exclusive-projection.v1"
_FIELDS = ("id", "tenant_id", "epoch", "version", "status", "projection")
_ROLES = ("resource", "tenant", "epoch", "base_version", "outcome", "authoritative")
_OPERANDS = ("string", "string", "integer", "integer", "string", "boolean")
_SEMANTICS = ("opaque_ref", "opaque_ref", "integer", "integer", "enum", "boolean")
_EXCLUSIVE = ("approved", "completed")
Counter = Annotated[int, Field(ge=0, le=99_999_999)]


class AttestedProjection(DomainModel):
    occurrence_id: Digest
    request_id: Digest
    response_id: Digest
    outcome: Literal["approved", "completed"]


class ConflictDocument(DomainModel):
    """Accepted independent semantics for two immutable fixture projections."""

    schema_version: Literal["exclusive-projection-context.v1"]
    case: Label
    blob_id: Digest
    receipt_id: Digest
    origin: Label
    path: Label
    tenant: Label
    resource_id: Label
    policy_version: Label
    profile_semantic_id: Digest
    policy: Literal["exclusive_outcomes_per_resource_epoch_base"]
    projection_basis: Literal["independent_fixture_outcome_registry"]
    exception_basis: Literal["no_permitted_dual_outcome"]
    epoch: Counter
    base_version: Counter
    first: AttestedProjection
    second: AttestedProjection

    @model_validator(mode="after")
    def check_context(self):
        if (
            not all(
                _known_label(x)
                for x in (self.tenant, self.resource_id, self.policy_version)
            )
            or self.first.occurrence_id == self.second.occurrence_id
            or self.first.response_id == self.second.response_id
        ):
            raise ValueError("unestablished_context")
        return self


class ConflictAssessment(DomainModel):
    claim_id: Digest
    evidence_ids: Annotated[tuple[Digest, ...], Field(min_length=19, max_length=19)]
    analyst: Label
    at: AwareDatetime
    policy_version: Label
    rationale: Label
    verified_impact: Literal["violation_of_attested_exclusive_projection_policy"]
    alternatives_reviewed: Literal["reviewed_and_excluded"]
    decision: Literal["confirmed"]


class ConflictDecision(DomainModel):
    rule: Literal["business.exclusive-projection.v1"] = _RULE
    temporal_relation: Literal["unknown"] = "unknown"
    status: Literal["evidence_satisfied", "refuted", "inconclusive"]
    diagnostic: Literal[
        "attested_projection_conflict",
        "attested_projection_consistent",
        "invalid_input",
        "invalid_config",
        "incomplete_capture",
        "context_unaccepted",
        "scope_mismatch",
        "coverage_missing",
        "delivery_unproven",
        "limit_reached",
        "assessment_mismatch",
        "analyst_confirmed",
        "provenance_conflict",
        "native_proof_unavailable",
        "projection_context_mismatch",
    ]
    case: ResearchCase | None = Field(default=None, exclude=True, repr=False)
    claim_id: Digest | None = Field(default=None, exclude=True, repr=False)


def _unknown(code):
    return ConflictDecision(status="inconclusive", diagnostic=code)


def _configuration():
    policy = PrivacyPolicyV1(
        mappings=tuple(
            SourceMapping(
                name=name,
                kind="response_json_member",
                operand=operand,
                usage="resource_identity_comparison" if i < 2 else "state_comparison",
                namespace_ref=int(i == 1),
                numeric_domain="quantity" if operand == "integer" else "unspecified",
            )
            for i, (name, operand) in enumerate(zip(_FIELDS, _OPERANDS, strict=True))
        )
    )
    workflow = WorkflowCorrelationProfile(
        lifecycle_profile=LifecycleProfile(state_fields=_FIELDS[2:]),
        tenant_policy="require_known_match",
        tenant_mappings=(
            TenantScopeMapping(
                mapping_id="tenant-map",
                source="json",
                direction="response",
                name="tenant_id",
            ),
        ),
    )
    rule = ConflictProfile(
        resource_ref=0,
        tenant_ref=1,
        epoch_ref=2,
        base_version_ref=3,
        outcome_ref=4,
        authoritative_ref=5,
        exclusive=_EXCLUSIVE,
    )
    options = FoundationOptions()
    rule, workflow, policy, _, semantic = _prepare(rule, workflow, policy, options)
    return rule, workflow, policy, options, semantic


def conflict_fixture_profile_id():
    """Versioned native semantic identity of the closed declaration."""
    return _configuration()[-1]


def _context(raw, accepted, source):
    _require(type(raw) is bytes and 0 < len(raw) <= 16384, "invalid_input")
    _require(type(accepted) is AcceptedContext, "context_unaccepted")
    accepted = AcceptedContext(**dict(accepted))
    digest = hashlib.sha256(raw).hexdigest()
    _require(
        (accepted.case, accepted.document_digest) == (source.case.case, digest),
        "context_unaccepted",
    )
    doc = ConflictDocument.model_validate(
        json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    )
    _require(
        (doc.case, doc.blob_id, doc.receipt_id)
        == (source.case.case, source.receipt.blob_id, source.receipt.id),
        "scope_mismatch",
    )
    return doc, digest


def _requests(source, doc):
    origin = urlsplit(doc.origin)
    _require(
        origin.scheme in ("https", "http")
        and origin.hostname
        and origin.username is None
        and origin.password is None
        and (origin.port is None or 1 <= origin.port <= 65535)
        and doc.origin == f"{origin.scheme}://{origin.netloc}"
        and doc.path == f"/tenants/{doc.tenant}/orders/{doc.resource_id}"
        and not any(ch in doc.path for ch in ("#", "?", chr(92)))
        and not any(ord(ch) < 33 for ch in doc.origin + doc.path),
        "scope_mismatch",
    )
    requests = []
    for row, attested in zip(source.exchanges, (doc.first, doc.second), strict=True):
        _require(
            row.occurrence_id == attested.occurrence_id and len(row.messages) == 2,
            "scope_mismatch",
        )
        req, resp = sorted(row.messages, key=lambda m: m.core.position)
        for slot, direction, msg, expected in (
            (0, "request", req, attested.request_id),
            (1, "response", resp, attested.response_id),
        ):
            _require(
                msg.core.id == expected
                and msg.core.position == slot
                and msg.core.direction == direction
                and msg.core.occurrence_ids == (row.occurrence_id,)
                and msg.core in source.case.messages,
                "provenance_conflict",
            )
        _require(
            req.method == "PATCH" and req.url == doc.origin + doc.path, "scope_mismatch"
        )
        _require(resp.status == 200, "delivery_unproven")
        for i in range(6):
            requests.append(
                CoverageRequest(
                    mapping_ref=i,
                    usage="resource_identity_comparison"
                    if i < 2
                    else "state_comparison",
                    locator=SourceLocator(
                        occurrence_id=row.occurrence_id,
                        message_id=resp.core.id,
                        direction="response",
                        slot=1,
                        kind="response_json_member",
                        ordinal=i,
                    ),
                )
            )
    return tuple(requests)


def _coverage(source, doc, requests, policy, limits):
    # Stage D does not expose a coverage bundle or proof-bearing consistency.
    # A fresh, independently bounded SourceCoverage run is mandatory for
    # either decision; never grant permission from a native result alone.
    c = inspect_source_coverage(source, requests, policy=policy, limits=limits)
    _require(type(c) is CoverageBatchV1, "coverage_missing")
    s = c.summary
    _require(
        c.status == "complete"
        and not c.diagnostics
        and not s.exhausted
        and s.requested
        == s.examined
        == s.completed
        == s.allowed
        == len(c.records)
        == 12
        and not any(
            (
                s.blocked,
                s.unknown,
                s.unserved,
                s.suppressed_records,
                s.suppressed_diagnostics,
            )
        ),
        "coverage_missing",
    )
    records = {r.request_slot: r for r in c.records}
    _require(set(records) == set(range(12)), "coverage_missing")
    for k, req in enumerate(requests):
        rec = records[k]
        b = rec.binding
        _require(
            rec.decision == "allow"
            and rec.complete
            and rec.proof is not None
            and rec.usage == req.usage
            and b is not None
            and b.case_ref == 0
            and b.representation == "har-normalized.v1"
            and (b.receipt_id, b.blob_id, b.locator, b.mapping_ref)
            == (doc.receipt_id, doc.blob_id, req.locator, req.mapping_ref),
            "coverage_missing",
        )
        _require(
            all(
                getattr(rec.proof, field) is True
                for field in (
                    "binding_valid",
                    "representation_complete",
                    "locator_unique",
                    "name_done",
                    "value_plan_done",
                    "required_checks_done",
                    "local_interruptions_resolved",
                    "global_dependencies_resolved",
                )
            ),
            "coverage_missing",
        )
    # Match the independent fixture outcome registry to all twelve values.
    # No value or digest of a private operand is returned by this function.
    resolver = SourceResolver(source, limits, _Budget(limits).charge)
    for j, member in enumerate((doc.first, doc.second)):
        values = (
            doc.resource_id,
            doc.tenant,
            doc.epoch,
            doc.base_version,
            member.outcome,
            True,
        )
        for i, value in enumerate(values):
            _, observed = resolver.resolve(requests[j * 6 + i].locator, _FIELDS[i])
            _require(
                type(observed) is type(value) and observed == value,
                "projection_context_mismatch",
            )
    return records


def _native(source, doc, requests, records, result, semantic):
    _require(
        type(result) is ConcurrencyAnalysis
        and result.status == "complete"
        and result.temporal_relation == "unknown"
        and not result.exhausted
        and not result.indeterminate
        and result.diagnostic is None,
        "native_proof_unavailable",
    )
    conflict = doc.first.outcome != doc.second.outcome
    if not conflict:
        _require(
            result.consistent == 1 and not result.candidates, "native_proof_unavailable"
        )
        return None
    _require(
        len(result.candidates) == 1 and result.consistent == 0,
        "native_proof_unavailable",
    )
    candidate = result.candidates[0]
    _require(
        candidate.kind == "conflicting_transition"
        and candidate.confidence == "limited"
        and candidate.temporal_relation == "unknown"
        and len(candidate.supporting) == 12,
        "native_proof_unavailable",
    )
    # Native support is sorted by opaque occurrence identity, not time.
    rows = sorted(enumerate(source.exchanges), key=lambda x: x[1].occurrence_id)
    components = []
    for pos, (j, row) in enumerate(rows):
        attested = (doc.first, doc.second)[j]
        for i, role in enumerate(_ROLES):
            ev = candidate.supporting[pos * 6 + i]
            o, k = ev.proof, j * 6 + i
            req, rec = requests[k], records[k]
            loc = req.locator
            _require(
                ev.role == role
                and ev.request_message_id == attested.request_id
                and o.binding == rec.binding
                and o.binding.locator == loc
                and loc.occurrence_id == row.occurrence_id
                and o.request_slot == o.coverage_request_slot == k
                and o.event_ref == j
                and o.namespace_ref == int(i == 1)
                and o.operand_type == _OPERANDS[i]
                and o.semantic_type == _SEMANTICS[i]
                and (i != 0 or o.resource_ref is not None)
                and (i != 1 or o.tenant_observation_ref is not None)
                and (
                    i < 2
                    or (
                        o.observation_ref is not None
                        and o.observation_kind == "observed_state"
                    )
                ),
                "native_proof_unavailable",
            )
            components.append(
                identity(
                    role,
                    loc.message_id,
                    loc.occurrence_id,
                    loc.ordinal,
                    req.mapping_ref,
                )
            )
    _require(
        len(set(components)) == 12
        and candidate.id
        == identity("conflicting-transition-v1", semantic, *components),
        "native_proof_unavailable",
    )
    return candidate


def _materialize(source, doc, raw, digest, candidate):
    case, receipt = source.case.register(
        raw, "synthetic independent projection context", "conflict-context.v1/" + digest
    )
    case, occurrence = case.record_occurrence(receipt.id, "conflict-context.v1", 0)
    anchor = identity(_RULE, doc.receipt_id, occurrence.id, candidate.id)
    entries = []
    for row, member in zip(source.exchanges, (doc.first, doc.second), strict=True):
        base = f"/log/entries/{row.position}"
        entries.extend(
            (
                (
                    row.occurrence_id,
                    base + "/request/method",
                    member.request_id,
                    "captured request method",
                ),
                (
                    row.occurrence_id,
                    base + "/request/url",
                    member.request_id,
                    "captured request route",
                ),
                (
                    row.occurrence_id,
                    base + "/response/status",
                    member.response_id,
                    "captured response status",
                ),
            )
        )
        entries.extend(
            (
                row.occurrence_id,
                base + f"/response/content/text@member/{i}",
                member.response_id,
                "captured " + role,
            )
            for i, role in enumerate(_ROLES)
        )
    entries.append(
        (
            occurrence.id,
            "conflict-context.v1",
            None,
            "accepted independent projection document present",
        )
    )
    evidence, observations = [], []
    for pos, (occ, selector, message, aspect) in enumerate(entries):
        item = Evidence(
            id=identity(_RULE + ".evidence", anchor, pos),
            occurrence_id=occ,
            selector=selector,
            representation="normalized" if message else "raw",
            transformations=("HAR normalized representation",) if message else (),
        )
        evidence.append(item)
        observations.append(
            Observation(
                id=identity(_RULE + ".observation", anchor, pos),
                subject="selected captured projections"
                if message
                else "accepted context",
                aspect=aspect,
                datum=Datum(
                    knowledge=Knowledge.OBSERVED,
                    availability=Availability.PRESENT,
                    value=True,
                ),
                message_ids=(message,) if message else (),
                additional_occurrence_ids=() if message else (occ,),
                evidence_ids=(item.id,),
            )
        )
    claim = Claim(
        id=identity(_RULE + ".claim", anchor),
        subject="selected recorded outcomes",
        statement=(
            "Captured authoritative projections violate the exclusive-outcome "
            "policy conditional on the accepted independent fixture registry"
        ),
        result=Datum(
            knowledge=Knowledge.INFERRED, availability=Availability.PRESENT, value=True
        ),
        observation_ids=tuple(o.id for o in observations),
        evidence_ids=tuple(e.id for e in evidence),
    )
    finding = Finding(
        id=identity(_RULE + ".finding", anchor),
        claim_ids=(claim.id,),
        status="Potential Finding",
    )
    return ConflictDecision(
        status="evidence_satisfied",
        diagnostic="attested_projection_conflict",
        claim_id=claim.id,
        case=_extend(
            case,
            evidence=evidence,
            observations=observations,
            claims=(claim,),
            findings=(finding,),
        ),
    )


def evaluate_conflicting_projections(import_result, *, context_bytes, accepted_context):
    """Evaluate two captured fixture projections without temporal inference."""
    try:
        error = _preflight(import_result, PipelineOptions())
        if error in ("input_limit", "exchange_limit"):
            return _unknown("limit_reached")
        _require(error is None, "invalid_input")
        _require(import_result.status == "complete", "incomplete_capture")
        _require(len(import_result.exchanges) == 2, "invalid_config")
        case = import_result.case
        _require(
            len(case.receipts) == len(case.blobs) == 1
            and all(
                type(getattr(case, name)) is tuple and not getattr(case, name)
                for name in (
                    "evidence",
                    "contexts",
                    "observations",
                    "claims",
                    "assessments",
                    "findings",
                )
            ),
            "provenance_conflict",
        )
        case.validate_links()
        doc, digest = _context(context_bytes, accepted_context, import_result)
        rule, workflow, policy, options, semantic = _configuration()
        _require(doc.profile_semantic_id == semantic, "invalid_config")
        requests = _requests(import_result, doc)
        records = _coverage(import_result, doc, requests, policy, options.coverage)
        result = analyze_concurrency(
            import_result,
            requests,
            rule=rule,
            profile=workflow,
            policy=policy,
            options=options,
        )
        candidate = _native(import_result, doc, requests, records, result, semantic)
        if candidate is None:
            return ConflictDecision(
                status="refuted", diagnostic="attested_projection_consistent"
            )
        return _materialize(import_result, doc, context_bytes, digest, candidate)
    except _Stop as exc:
        return _unknown(exc.args[0])
    except SourceError:
        return _unknown("coverage_missing")
    except (
        ValueError,
        TypeError,
        KeyError,
        IndexError,
        AttributeError,
        RecursionError,
        OverflowError,
    ):
        return _unknown("invalid_input")


def assess_conflicting_projections(
    import_result, *, assessment, context_bytes, accepted_context
):
    """Re-evaluate and require a claim- and evidence-bound analyst action."""
    result = evaluate_conflicting_projections(
        import_result, context_bytes=context_bytes, accepted_context=accepted_context
    )
    if result.status != "evidence_satisfied":
        return result
    try:
        _require(type(assessment) is ConflictAssessment, "assessment_mismatch")
        action = ConflictAssessment(**dict(assessment))
        case = result.case
        claim = case.claims[0]
        doc, _ = _context(context_bytes, accepted_context, import_result)
        _require(
            action.claim_id == claim.id
            and action.evidence_ids == claim.evidence_ids
            and action.policy_version == doc.policy_version,
            "assessment_mismatch",
        )
        review = AnalystAssessment(
            id=identity(_RULE + ".review", claim.id, action.at.isoformat()),
            analyst=action.analyst,
            at=action.at,
            claim_ids=(claim.id,),
            rationale=action.rationale,
            policy=doc.policy_version,
            impact=action.verified_impact,
            decision=action.decision,
        )
        finding = Finding(
            id=case.findings[0].id,
            claim_ids=(claim.id,),
            assessment_id=review.id,
            status="Confirmed Vulnerability",
        )
        fields = dict(_extend(case, assessments=(review,)))
        fields["findings"] = (finding,)
        return ConflictDecision(
            status="evidence_satisfied",
            diagnostic="analyst_confirmed",
            claim_id=claim.id,
            case=ResearchCase(**fields),
        )
    except (ValueError, TypeError, KeyError, AttributeError, IndexError, OverflowError):
        return _unknown("assessment_mismatch")
