"""Bounded offline materialization of a declared synthetic projection rule."""

import hashlib
import json
from typing import Annotated, Literal
from urllib.parse import urlsplit

from pydantic import AwareDatetime, Field, model_validator

from srf.analyzers import (
    CoverageRequest,
    InvariantProfile,
    LifecycleProfile,
    PrivacyPolicyV1,
    RequiredRelationship,
    SourceLocator,
    SourceMapping,
    TenantScopeMapping,
    WorkflowCorrelationProfile,
    analyze_business_invariants,
)
from srf.analyzers._coverage_sources import SourceError, SourceResolver
from srf.analyzers._invariant_profiles import semantic_id
from srf.analyzers.business_invariants import StatefulSecurityAnalysis
from srf.analyzers.pipeline import PipelineOptions, _preflight
from srf.analyzers.source_coverage import _Budget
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

_RULE = "business.required-relationship.v1"
_ROLES = ("resource", "tenant", "left", "right", "projection")
_FIELDS = ("id", "tenant_id", "phase", "status", "projection")
Ordinal = Annotated[int, Field(ge=0, le=511)]


class RelationshipDocument(DomainModel):
    """Accepted independent policy for one synthetic orders projection."""

    schema_version: Literal["required-relationship-context.v1"]
    case: Label
    blob_id: Digest
    receipt_id: Digest
    occurrence_id: Digest
    request_id: Digest
    response_id: Digest
    origin: Label
    path: Label
    tenant: Label
    resource_id: Label
    policy_version: Label
    policy: Literal["required_equal_projection"]
    projection_semantics: Literal["security_relevant_authoritative_response"]
    resource_ordinal: Ordinal
    tenant_ordinal: Ordinal
    left_ordinal: Ordinal
    right_ordinal: Ordinal
    projection_ordinal: Ordinal

    @model_validator(mode="after")
    def check_context(self):
        if (
            not all(
                _known_label(x)
                for x in (self.tenant, self.resource_id, self.policy_version)
            )
            or len(set(self.ordinals)) != 5
        ):
            raise ValueError("unestablished_context")
        return self

    @property
    def ordinals(self):
        return (
            self.resource_ordinal,
            self.tenant_ordinal,
            self.left_ordinal,
            self.right_ordinal,
            self.projection_ordinal,
        )


class RelationshipAssessment(DomainModel):
    claim_id: Digest
    evidence_ids: Annotated[tuple[Digest, ...], Field(min_length=7, max_length=7)]
    analyst: Label
    at: AwareDatetime
    policy_version: Label
    rationale: Label
    verified_impact: Literal["violation_of_attested_security_projection"]
    alternatives_reviewed: Literal["reviewed_and_excluded"]
    decision: Literal["confirmed"]


class RelationshipDecision(DomainModel):
    rule: Literal["business.required-relationship.v1"] = _RULE
    status: Literal["evidence_satisfied", "refuted", "inconclusive"]
    diagnostic: Literal[
        "projection_violation",
        "projection_consistent",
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
    ]
    case: ResearchCase | None = Field(default=None, exclude=True, repr=False)
    claim_id: Digest | None = Field(default=None, exclude=True, repr=False)


def _unknown(code):
    return RelationshipDecision(status="inconclusive", diagnostic=code)


def _context(raw, accepted, source):
    _require(type(raw) is bytes and 0 < len(raw) <= 16384, "invalid_input")
    _require(type(accepted) is AcceptedContext, "context_unaccepted")
    accepted = AcceptedContext(**dict(accepted))
    digest = hashlib.sha256(raw).hexdigest()
    _require(
        (accepted.case, accepted.document_digest) == (source.case.case, digest),
        "context_unaccepted",
    )
    doc = RelationshipDocument.model_validate(
        json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    )
    _require(
        (doc.case, doc.blob_id, doc.receipt_id)
        == (source.case.case, source.receipt.blob_id, source.receipt.id),
        "scope_mismatch",
    )
    return doc, digest


def _validate_source(source, doc):
    row = source.exchanges[0]
    _require(
        row.occurrence_id == doc.occurrence_id and len(row.messages) == 2,
        "scope_mismatch",
    )
    req, resp = sorted(row.messages, key=lambda m: m.core.position)
    for slot, direction, msg, expected in (
        (0, "request", req, doc.request_id),
        (1, "response", resp, doc.response_id),
    ):
        _require(
            msg.core.id == expected
            and msg.core.position == slot
            and msg.core.direction == direction
            and msg.core.occurrence_ids == (doc.occurrence_id,)
            and msg.core in source.case.messages,
            "provenance_conflict",
        )
    origin = urlsplit(doc.origin)
    _require(
        origin.scheme in ("https", "http")
        and origin.hostname
        and origin.username is None
        and origin.password is None
        and (origin.port is None or 1 <= origin.port <= 65535)
        and doc.origin == f"{origin.scheme}://{origin.netloc}"
        and doc.path.startswith("/")
        and not doc.path.startswith("//")
        and not any(ch in doc.path for ch in ("#", "?", chr(92)))
        and not any(ord(ch) < 33 for ch in doc.origin + doc.path)
        and req.url == doc.origin + doc.path
        and req.method == "PATCH",
        "scope_mismatch",
    )
    _require(resp.status == 200, "delivery_unproven")
    return row


def _configuration(doc):
    # The policy schema binds this closed role-to-field mapping and equality
    # relation. No caller-supplied profile, candidate or proof is trusted.
    policy = PrivacyPolicyV1(
        mappings=tuple(
            SourceMapping(
                name=name,
                kind="response_json_member",
                operand="boolean" if i == 4 else "string",
                usage="resource_identity_comparison" if i < 2 else "state_comparison",
                namespace_ref=int(i == 1),
            )
            for i, name in enumerate(_FIELDS)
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
    profile = InvariantProfile(
        rules=(
            RequiredRelationship(
                rule_id=1,
                collection="orders",
                operation="update_candidate",
                tenant_independent=False,
                resource_ref=0,
                tenant_ref=1,
                left_ref=2,
                right_ref=3,
                projection_ref=4,
                value_type="enum",
                record_basis="same_response_projection",
                relation="equal",
            ),
        )
    )
    requests = tuple(
        CoverageRequest(
            mapping_ref=i,
            usage=policy.mappings[i].usage,
            locator=SourceLocator(
                occurrence_id=doc.occurrence_id,
                message_id=doc.response_id,
                direction="response",
                slot=1,
                kind="response_json_member",
                ordinal=ordinal,
            ),
        )
        for i, ordinal in enumerate(doc.ordinals)
    )
    return profile, workflow, policy, requests


def _native(source, doc, row):
    profile, workflow, policy, requests = _configuration(doc)
    result = analyze_business_invariants(
        source,
        requests,
        profiles=(profile,),
        profile=workflow,
        policy=policy,
    )
    _require(type(result) is StatefulSecurityAnalysis, "native_proof_unavailable")
    m, c, s = result.manifest, result.coverage, result.summary
    _require(
        result.status == "complete"
        and result.ruleset == "business-invariants.v1"
        and m is not None
        and c is not None
        and c.status == "complete"
        and result.source_receipt_id == doc.receipt_id
        and (m.source_receipt_id, m.source_blob_id) == (doc.receipt_id, doc.blob_id)
        and m.tenant_policy == "require_known_match"
        and all(
            getattr(m, k) == "complete"
            for k in (
                "import_status",
                "business_status",
                "sensitive_status",
                "workflow_status",
                "coverage_status",
            )
        )
        and not result.diagnostics
        and not c.diagnostics
        and not s.exhausted
        and not s.evaluation_truncated
        and not any(
            (
                s.suppressed_candidates,
                s.suppressed_evaluations,
                s.suppressed_diagnostics,
                s.skipped_rules,
            )
        )
        and s.evaluations == len(result.evaluations) == 1
        and s.candidates == len(result.candidates)
        and len(result.profiles) == 1,
        "native_proof_unavailable",
    )
    ref = result.profiles[0]
    _require(
        (ref.profile_id, ref.version, ref.semantic_id)
        == (
            profile.profile_id,
            profile.version,
            semantic_id(profile, workflow, policy),
        ),
        "native_proof_unavailable",
    )
    ev = result.evaluations[0]
    _require(
        (ev.profile_ref, ev.rule_id, ev.rule_version, ev.rule_tag)
        == (0, 1, 1, "required_relationship")
        and ev.occurrence_id == doc.occurrence_id
        and ev.other_occurrence_id is None
        and ev.operation_request_message_id == doc.request_id
        and ev.operation_intent_id is not None
        and ev.resource_id is not None,
        "native_proof_unavailable",
    )
    if ev.outcome == "candidate":
        _require(
            len(result.candidates) == 1
            and not ev.supporting
            and ev.reason == "observed_deviation",
            "native_proof_unavailable",
        )
        candidate = result.candidates[0]
        _require(
            candidate.id == ev.candidate_id
            and candidate.semantic_profile_id == ref.semantic_id
            and (
                candidate.profile_id,
                candidate.profile_version,
                candidate.rule_id,
                candidate.rule_version,
            )
            == (ref.profile_id, ref.version, 1, 1)
            and candidate.rule_tag == "required_relationship"
            and candidate.basis == "same_response_record"
            and not candidate.tenant_independent
            and not candidate.contradicting
            and candidate.kind == "invariant"
            and candidate.temporal_uncertainty == "backend_unknown",
            "native_proof_unavailable",
        )
        proofs = candidate.supporting
    elif ev.outcome == "consistent_with_observations":
        _require(
            not result.candidates
            and ev.candidate_id is None
            and ev.reason == "observed_consistency",
            "native_proof_unavailable",
        )
        proofs = ev.supporting
    else:
        raise _Stop("native_proof_unavailable")
    _require(
        len(proofs) == len(c.records) == 5
        and tuple(e.role for e in proofs) == _ROLES
        and len({e.id for e in proofs}) == 5,
        "coverage_missing",
    )
    coverage = {record.request_slot: record for record in c.records}
    _require(set(coverage) == set(range(5)), "coverage_missing")
    for i, (e, req) in enumerate(zip(proofs, requests, strict=True)):
        o, rec = e.operand, coverage[i]
        _require(
            rec.decision == "allow"
            and rec.complete
            and rec.proof is not None
            and rec.usage == req.usage
            and rec.binding == o.binding
            and o.binding.receipt_id == doc.receipt_id
            and o.binding.blob_id == doc.blob_id
            and o.binding.locator == req.locator
            and o.binding.mapping_ref == i
            and o.request_slot == o.coverage_request_slot == i
            and o.event_ref == 0
            and o.namespace_ref == int(i == 1)
            and o.operand_type == policy.mappings[i].operand
            and o.semantic_type
            == ("opaque_ref" if i < 2 else "boolean" if i == 4 else "enum")
            and (i < 2 or o.observation_kind == "observed_state")
            and e.operation_request_message_id == doc.request_id
            and e.operation_intent_id == ev.operation_intent_id
            and e.upstream_resource_id == ev.resource_id
            and e.origin_scope_id == proofs[0].origin_scope_id
            and e.tenant_scope_id == proofs[0].tenant_scope_id is not None
            and e.resource_group_id == proofs[0].resource_group_id is not None
            and e.selector
            == (
                f"/log/entries/{row.position}/response/content/text"
                f"@member/{req.locator.ordinal}"
            ),
            "coverage_missing",
        )
    # Only resource and tenant values are needed here. Native proof establishes
    # the typed relation/guard, not the independent document's scope values.
    limits = m.coverage_limits
    budget = _Budget(limits)
    resolver = SourceResolver(source, limits, budget.charge)
    for i, value in enumerate((doc.resource_id, doc.tenant)):
        _, observed = resolver.resolve(requests[i].locator, _FIELDS[i])
        _require(type(observed) is str and observed == value, "scope_mismatch")
    return ev.outcome, proofs


def _materialize(source, doc, raw, digest, proofs):
    case, receipt = source.case.register(
        raw, "synthetic relationship context", "relationship-context.v1/" + digest
    )
    case, occurrence = case.record_occurrence(receipt.id, "relationship-context.v1", 0)
    anchor = identity(
        _RULE, doc.receipt_id, doc.occurrence_id, occurrence.id, *(e.id for e in proofs)
    )
    entries = [
        (
            doc.occurrence_id,
            "request[0].method+url",
            (doc.request_id,),
            "captured PATCH operation",
        ),
        *(
            (doc.occurrence_id, e.selector, (doc.response_id,), "captured " + e.role)
            for e in proofs
        ),
        (
            occurrence.id,
            "relationship-context.v1",
            (),
            "accepted policy document present",
        ),
    ]
    evidence, observations = [], []
    for pos, (occ, selector, messages, aspect) in enumerate(entries):
        item = Evidence(
            id=identity(_RULE + ".evidence", anchor, pos),
            occurrence_id=occ,
            selector=selector,
            representation="normalized" if messages else "raw",
            transformations=("HAR normalized representation",) if messages else (),
        )
        evidence.append(item)
        observations.append(
            Observation(
                id=identity(_RULE + ".observation", anchor, pos),
                subject="selected projection"
                if messages
                else "accepted policy document",
                aspect=aspect,
                datum=Datum(
                    knowledge=Knowledge.OBSERVED,
                    availability=Availability.PRESENT,
                    value=True,
                ),
                message_ids=messages,
                additional_occurrence_ids=() if messages else (occ,),
                evidence_ids=(item.id,),
            )
        )
    claim = Claim(
        id=identity(_RULE + ".claim", anchor),
        subject="selected projection",
        statement=(
            "Captured projection violates the relationship "
            "required by the accepted policy"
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
    return RelationshipDecision(
        status="evidence_satisfied",
        diagnostic="projection_violation",
        claim_id=claim.id,
        case=_extend(
            case,
            evidence=evidence,
            observations=observations,
            claims=(claim,),
            findings=(finding,),
        ),
    )


def evaluate_required_relationship(import_result, *, context_bytes, accepted_context):
    """Evaluate one already captured synthetic projection; no backend claim."""
    try:
        error = _preflight(import_result, PipelineOptions())
        if error in ("input_limit", "exchange_limit"):
            return _unknown("limit_reached")
        _require(error is None, "invalid_input")
        _require(import_result.status == "complete", "incomplete_capture")
        _require(len(import_result.exchanges) == 1, "invalid_config")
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
        doc, digest = _context(context_bytes, accepted_context, import_result)
        row = _validate_source(import_result, doc)
        outcome, proofs = _native(import_result, doc, row)
        case.validate_links()
        if outcome == "consistent_with_observations":
            return RelationshipDecision(
                status="refuted", diagnostic="projection_consistent"
            )
        return _materialize(import_result, doc, context_bytes, digest, proofs)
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


def assess_required_relationship(
    import_result, *, assessment, context_bytes, accepted_context
):
    """Require a fresh evaluation and explicitly evidence-bound assessment."""
    result = evaluate_required_relationship(
        import_result, context_bytes=context_bytes, accepted_context=accepted_context
    )
    if result.status != "evidence_satisfied":
        return result
    try:
        _require(type(assessment) is RelationshipAssessment, "assessment_mismatch")
        action = RelationshipAssessment(**dict(assessment))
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
        return RelationshipDecision(
            status="evidence_satisfied",
            diagnostic="analyst_confirmed",
            claim_id=claim.id,
            case=ResearchCase(**fields),
        )
    except (ValueError, TypeError, KeyError, AttributeError, IndexError, OverflowError):
        return _unknown("assessment_mismatch")
