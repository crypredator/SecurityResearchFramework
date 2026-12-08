"""Offline two-record fixture decision; no inference of backend execution."""

import hashlib
import json
from typing import Annotated, Literal
from urllib.parse import urlsplit

from pydantic import AwareDatetime, Field, model_validator

from srf.analyzers import (
    CoverageRequest,
    IdempotencyProfile,
    LifecycleProfile,
    PrivacyPolicyV1,
    SourceLocator,
    SourceMapping,
    TenantScopeMapping,
    WorkflowCorrelationProfile,
    analyze_idempotency,
)
from srf.analyzers._coverage_sources import SourceError, SourceResolver
from srf.analyzers._idempotency_profiles import prepare_profile
from srf.analyzers.idempotency import IdempotencyAnalysis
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

_RULE = "business.idempotency-records.v1"
# Closed synthetic schema: role, field, representation, operand, use,
# namespace, exact ordinal, native semantic type.
_R = "response_json_member"
_Q = "request_json_member"
_I = "resource_identity_comparison"
_S = "state_comparison"
_SPECS = (
    ("resource", "id", _R, "string", _I, 0, 0, "opaque_ref"),
    ("tenant", "tenant_id", _R, "string", _I, 1, 1, "opaque_ref"),
    (
        "key",
        "Idempotency-Key",
        "request_header",
        "string",
        "idempotency_comparison",
        2,
        0,
        "opaque_ref",
    ),
    (
        "effect",
        "effect_id",
        _R,
        "string",
        "effect_identity_comparison",
        3,
        2,
        "opaque_ref",
    ),
    ("retry_field", "quantity", _Q, "integer", _S, 0, 0, "integer"),
    ("attempt", "attempt_id", _Q, "string", _S, 4, 1, "opaque_string"),
    ("attempt_echo", "effect_attempt_id", _R, "string", _S, 4, 3, "opaque_string"),
    ("window", "window_id", _R, "string", _S, 5, 4, "opaque_string"),
    ("window_start", "window_start", _R, "integer", _S, 5, 5, "integer"),
    ("admission", "admission_tick", _R, "integer", _S, 5, 6, "integer"),
    ("clock", "clock_id", _R, "string", _S, 5, 7, "opaque_string"),
    ("terminal_status", "final_status", _R, "string", _S, 3, 8, "enum"),
    ("authority", "authoritative", _R, "boolean", _S, 3, 9, "boolean"),
    ("canonical", "canonical", _R, "boolean", _S, 3, 10, "boolean"),
    ("reversal", "reversed", _R, "boolean", _S, 3, 11, "boolean"),
    ("effect_count", "effect_count", _R, "integer", _S, 3, 12, "integer"),
    ("window_complete", "window_complete", _R, "boolean", _S, 3, 13, "boolean"),
)
_ORDER = (0, 1, 2, 4, 5, 6, 7, 8, 9, 10, 12, 3, 11, 13, 14, 15, 16)
Tick = Annotated[int, Field(ge=0, le=99_999_999)]


class AttestedRecord(DomainModel):
    """One independently described fixture record linked to one capture row."""

    occurrence_id: Digest
    request_id: Digest
    response_id: Digest
    attempt_id: Label
    effect_id: Label
    admission_tick: Tick


class IdempotencyDocument(DomainModel):
    """Explicit fixture authority, policy and independently attested records."""

    schema_version: Literal["idempotency-record-context.v1"]
    case: Label
    blob_id: Digest
    receipt_id: Digest
    origin: Label
    path: Label
    tenant: Label
    resource_id: Label
    policy_version: Label
    profile_semantic_id: Digest
    policy: Literal["one_effect_per_key_window"]
    record_basis: Literal["independent_fixture_final_record_registry"]
    window_id: Label
    clock_id: Label
    window_start: Tick
    quantity: Tick
    effect_count: Annotated[int, Field(ge=1, le=2)]
    first: AttestedRecord
    second: AttestedRecord

    @model_validator(mode="after")
    def check_context(self):
        labels = (
            self.tenant,
            self.resource_id,
            self.policy_version,
            self.window_id,
            self.clock_id,
            self.first.attempt_id,
            self.second.attempt_id,
            self.first.effect_id,
            self.second.effect_id,
        )
        if (
            not all(_known_label(x) for x in labels)
            or self.first.occurrence_id == self.second.occurrence_id
            or self.first.attempt_id == self.second.attempt_id
            or self.effect_count != len({self.first.effect_id, self.second.effect_id})
        ):
            raise ValueError("unestablished_context")
        return self


class IdempotencyAssessment(DomainModel):
    claim_id: Digest
    evidence_ids: Annotated[tuple[Digest, ...], Field(min_length=41, max_length=41)]
    analyst: Label
    at: AwareDatetime
    policy_version: Label
    rationale: Label
    verified_impact: Literal["violation_of_attested_one_effect_policy"]
    alternatives_reviewed: Literal["reviewed_and_excluded"]
    decision: Literal["confirmed"]


class IdempotencyDecision(DomainModel):
    rule: Literal["business.idempotency-records.v1"] = _RULE
    status: Literal["evidence_satisfied", "refuted", "inconclusive"]
    diagnostic: Literal[
        "attested_effect_violation",
        "attested_effect_consistent",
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
        "record_context_mismatch",
    ]
    case: ResearchCase | None = Field(default=None, exclude=True, repr=False)
    claim_id: Digest | None = Field(default=None, exclude=True, repr=False)


def _unknown(code):
    return IdempotencyDecision(status="inconclusive", diagnostic=code)


def _configuration():
    policy = PrivacyPolicyV1(
        mappings=tuple(
            SourceMapping(
                name=name,
                kind=kind,
                operand=operand,
                usage=usage,
                namespace_ref=ns,
                numeric_domain=(
                    "sequence_number"
                    if name in ("window_start", "admission_tick")
                    else "quantity"
                    if operand == "integer"
                    else "unspecified"
                ),
            )
            for _, name, kind, operand, usage, ns, _, _ in _SPECS
        )
    )
    workflow = WorkflowCorrelationProfile(
        lifecycle_profile=LifecycleProfile(
            state_fields=tuple(m.name for m in policy.mappings if m.usage == _S)
        ),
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
    profile = IdempotencyProfile(
        profile_id=1,
        version=1,
        rule_id=1,
        rule_version=1,
        method="PATCH",
        collection="orders",
        route_shape="tenant_item",
        operation_basis="declared_item_route",
        policy_basis="one_effect_per_key_window",
        resource_ref=0,
        tenant_ref=1,
        key_ref=2,
        effect_ref=3,
        request_refs=(4,),
        request_basis="declared_complete_retry_fields",
        attempt_ref=5,
        effect_attempt_ref=6,
        linkage_basis="authoritative_attempt_echo",
        window_ref=7,
        start_ref=8,
        admission_ref=9,
        clock_ref=10,
        clock_basis="authoritative_relative_server_ms",
        ttl_ms=1000,
        start_uncertainty_ms=0,
        admission_uncertainty_ms=0,
        final_status_ref=11,
        terminal_status="completed",
        authority_ref=12,
        canonical_ref=13,
        reversal_ref=14,
        effect_basis="canonical_final_business_record",
        alias_basis="canonical_identity_guard",
        reversal_basis="explicit_reversal_guard",
        count_ref=15,
        completeness_ref=16,
        count_basis="authoritative_window_count",
    )
    return prepare_profile(profile, workflow, policy)


def idempotency_fixture_profile_id():
    """Identity of the closed policy declaration; no capture content."""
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
    doc = IdempotencyDocument.model_validate(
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
        for i, (_, _, kind, _, usage, _, ordinal, _) in enumerate(_SPECS):
            slot = int(kind == _R)
            requests.append(
                CoverageRequest(
                    mapping_ref=i,
                    usage=usage,
                    locator=SourceLocator(
                        occurrence_id=row.occurrence_id,
                        message_id=resp.core.id if slot else req.core.id,
                        direction="response" if slot else "request",
                        slot=slot,
                        kind=kind,
                        ordinal=ordinal,
                    ),
                )
            )
    return tuple(requests)


def _verify_native(source, doc, requests, result, semantic):
    _require(type(result) is IdempotencyAnalysis, "native_proof_unavailable")
    m, c, f, s = (
        result.manifest,
        result.coverage,
        result.foundation_summary,
        result.summary,
    )
    _require(
        m is not None
        and c is not None
        and f is not None
        and result.ruleset == "idempotency.v1"
        and (m.source_receipt_id, m.source_blob_id) == (doc.receipt_id, doc.blob_id)
        and m.tenant_policy == "require_known_match"
        and m.import_status
        == m.sensitive_status
        == m.coverage_status
        == c.status
        == "complete"
        and not c.diagnostics,
        "native_proof_unavailable",
    )
    # Fresh Stage C applies its membership gate before publishing a proof:
    # only legacy unknown_interval / dependent workflow partial is allowed.
    # This never grants a general temporal capability or accepts arbitrary
    # partial results. The actual dependency diagnostic is internal to Stage C.
    complete = (
        result.status == m.business_status == m.workflow_status == "complete"
        and not result.diagnostics
    )
    isolated = (
        result.status == m.business_status == m.workflow_status == "partial"
        and len(result.diagnostics) == 1
        and result.diagnostics[0].code == "upstream_partial"
        and result.diagnostics[0].profile_ref is None
    )
    _require(
        (complete or isolated)
        and not f.exhausted
        and not s.exhausted
        and not s.evaluation_truncated
        and f.requested == f.resolved == len(requests) == 34
        and f.upstream_calls == 3
        and f.coverage_calls == 1
        and not any(
            (
                f.blocked,
                f.unknown,
                f.unserved,
                f.suppressed_diagnostics,
                f.suppressed_evidence,
                s.skipped_profiles,
                s.suppressed_candidates,
                s.suppressed_evaluations,
                s.suppressed_diagnostics,
                s.indeterminate,
                s.not_applicable,
            )
        )
        and s.evaluations == len(result.evaluations) == 1
        and s.groups == len(result.window_proofs) == len(result.profiles) == 1
        and s.candidates == len(result.candidates)
        and s.candidates + s.consistent == 1
        and s.evidence_references == 108,
        "native_proof_unavailable",
    )
    ref = result.profiles[0]
    ev = result.evaluations[0]
    window = result.window_proofs[0]
    _require(
        (ref.profile_id, ref.version, ref.semantic_id) == (1, 1, semantic)
        and ev.profile_ref == window.profile_ref == 0
        and ev.window_proof_id == window.id
        and (ev.occurrence_id, ev.other_occurrence_id)
        == (doc.first.occurrence_id, doc.second.occurrence_id)
        and window.basis == "declared_authoritative_relative_window"
        and (
            window.ttl_ms,
            window.start_uncertainty_ms,
            window.admission_uncertainty_ms,
        )
        == (1000, 0, 0)
        and len(window.members) == 2
        and len(c.records) == 34
        and not ev.local_evidence,
        "native_proof_unavailable",
    )
    coverage = {r.request_slot: r for r in c.records}
    _require(set(coverage) == set(range(34)), "coverage_missing")
    first = window.members[0].evidence[0]
    all_ids = []
    for j, (row, attested, member) in enumerate(
        zip(
            source.exchanges,
            (doc.first, doc.second),
            window.members,
            strict=True,
        )
    ):
        base = f"/log/entries/{row.position}"
        _require(
            (
                member.occurrence_id,
                member.request_message_id,
                member.response_message_id,
            )
            == (attested.occurrence_id, attested.request_id, attested.response_id)
            and (member.method_selector, member.route_selector, member.status_selector)
            == (
                base + "/request/method",
                base + "/request/url",
                base + "/response/status",
            )
            and len(member.evidence) == 17,
            "native_proof_unavailable",
        )
        for i, e in zip(_ORDER, member.evidence, strict=True):
            role, _, kind, operand, usage, ns, ordinal, stype = _SPECS[i]
            k = j * 17 + i
            req, rec, o = requests[k], coverage[k], e.operand
            b, loc = o.binding, req.locator
            selector = (
                base
                + "/"
                + loc.direction
                + {
                    _R: f"/content/text@member/{ordinal}",
                    _Q: f"/postData/text@member/{ordinal}",
                    "request_header": f"/headers/{ordinal}",
                }[kind]
            )
            expected_id = identity(
                "idempotency-evidence-v1",
                role,
                doc.blob_id,
                loc.occurrence_id,
                loc.message_id,
                loc.direction,
                loc.slot,
                loc.kind,
                loc.ordinal,
                i,
            )
            _require(
                e.role == role
                and e.id == expected_id
                and rec.decision == "allow"
                and rec.complete
                and rec.proof is not None
                and rec.usage == usage
                and rec.binding == b
                and b.case_ref == 0
                and b.representation == "har-normalized.v1"
                and (b.receipt_id, b.blob_id, b.locator, b.mapping_ref)
                == (doc.receipt_id, doc.blob_id, loc, i)
                and o.request_slot == o.coverage_request_slot == k
                and o.event_ref == j
                and o.namespace_ref == ns
                and o.operand_type == operand
                and o.semantic_type == stype
                and e.operation_request_message_id == attested.request_id
                and e.operation_intent_id == member.evidence[0].operation_intent_id
                and e.upstream_resource_id == member.evidence[0].upstream_resource_id
                and e.resource_group_id == first.resource_group_id
                and e.origin_scope_id == first.origin_scope_id
                and e.tenant_scope_id == first.tenant_scope_id
                and e.selector == selector,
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
            all_ids.append(e.id)
    ids = tuple(all_ids)
    _require(
        len(set(ids)) == 34
        and window.id == identity("idempotency-window-proof-v1", semantic, *ids),
        "native_proof_unavailable",
    )
    if ev.outcome == "candidate":
        _require(
            s.candidates == 1
            and not ev.supporting
            and ev.reason == "different_final_effects",
            "native_proof_unavailable",
        )
        candidate = result.candidates[0]
        _require(
            candidate.id
            == ev.candidate_id
            == identity(
                "stateful-security-candidate-v1", semantic, 1, 1, "idempotency", *ids
            )
            and candidate.semantic_profile_id == semantic
            and (
                candidate.profile_id,
                candidate.profile_version,
                candidate.rule_id,
                candidate.rule_version,
            )
            == (1, 1, 1, 1)
            and candidate.kind == "idempotency"
            and candidate.basis == "distinct_canonical_final_effects"
            and candidate.window_proof_id == window.id
            and candidate.supporting == ids
            and not candidate.contradicting,
            "native_proof_unavailable",
        )
    else:
        _require(
            ev.outcome == "consistent_with_observations"
            and ev.reason == "same_canonical_effect"
            and ev.supporting == ids
            and ev.candidate_id is None
            and s.consistent == 1
            and not result.candidates,
            "native_proof_unavailable",
        )
    return ev.outcome, window


def _match_records(source, doc, requests, limits):
    # The independent fixture registry must agree with the captured records.
    # The key is compared only inside the existing native analyzer. No raw
    # operands or private value digests leave this bounded evaluation.
    budget = _Budget(limits)
    resolver = SourceResolver(source, limits, budget.charge)
    for j, record in enumerate((doc.first, doc.second)):
        expected = {
            0: doc.resource_id,
            1: doc.tenant,
            3: record.effect_id,
            4: doc.quantity,
            5: record.attempt_id,
            6: record.attempt_id,
            7: doc.window_id,
            8: doc.window_start,
            9: record.admission_tick,
            10: doc.clock_id,
            11: "completed",
            12: True,
            13: True,
            14: False,
            15: doc.effect_count,
            16: True,
        }
        for i, value in expected.items():
            _, observed = resolver.resolve(requests[j * 17 + i].locator, _SPECS[i][1])
            _require(
                type(observed) is type(value) and observed == value,
                "record_context_mismatch",
            )


def _materialize(source, doc, raw, digest, window):
    case, receipt = source.case.register(
        raw, "synthetic independent record context", "idempotency-context.v1/" + digest
    )
    case, occurrence = case.record_occurrence(receipt.id, "idempotency-context.v1", 0)
    anchor = identity(_RULE, doc.receipt_id, occurrence.id, window.id)
    entries = []
    for member in window.members:
        entries.extend(
            (
                (
                    member.occurrence_id,
                    member.method_selector,
                    (member.request_message_id,),
                    "captured request method",
                ),
                (
                    member.occurrence_id,
                    member.route_selector,
                    (member.request_message_id,),
                    "captured request route",
                ),
                (
                    member.occurrence_id,
                    member.status_selector,
                    (member.response_message_id,),
                    "captured response status",
                ),
            )
        )
        entries.extend(
            (
                member.occurrence_id,
                e.selector,
                (e.operand.binding.locator.message_id,),
                "captured " + e.role,
            )
            for e in member.evidence
        )
    entries.append(
        (
            occurrence.id,
            "idempotency-context.v1",
            (),
            "accepted independent record document present",
        )
    )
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
                subject="selected captured records"
                if messages
                else "accepted record document",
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
        subject="selected recorded effects",
        statement=(
            "Captured records violate the one-effect policy conditional "
            "on the accepted independent fixture registry"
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
    return IdempotencyDecision(
        status="evidence_satisfied",
        diagnostic="attested_effect_violation",
        claim_id=claim.id,
        case=_extend(
            case,
            evidence=evidence,
            observations=observations,
            claims=(claim,),
            findings=(finding,),
        ),
    )


def evaluate_idempotency_records(import_result, *, context_bytes, accepted_context):
    """Evaluate two captured fixture records against accepted independent context."""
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
        profile, workflow, policy, semantic = _configuration()
        _require(doc.profile_semantic_id == semantic, "invalid_config")
        requests = _requests(import_result, doc)
        result = analyze_idempotency(
            import_result,
            requests,
            profiles=(profile,),
            profile=workflow,
            policy=policy,
        )
        outcome, window = _verify_native(import_result, doc, requests, result, semantic)
        _match_records(import_result, doc, requests, result.manifest.coverage_limits)
        if outcome == "consistent_with_observations":
            _require(doc.effect_count == 1, "record_context_mismatch")
            return IdempotencyDecision(
                status="refuted", diagnostic="attested_effect_consistent"
            )
        _require(doc.effect_count == 2, "record_context_mismatch")
        return _materialize(import_result, doc, context_bytes, digest, window)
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


def assess_idempotency_records(
    import_result, *, assessment, context_bytes, accepted_context
):
    """Re-evaluate and require a claim- and evidence-bound analyst action."""
    result = evaluate_idempotency_records(
        import_result, context_bytes=context_bytes, accepted_context=accepted_context
    )
    if result.status != "evidence_satisfied":
        return result
    try:
        _require(type(assessment) is IdempotencyAssessment, "assessment_mismatch")
        action = IdempotencyAssessment(**dict(assessment))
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
        return IdempotencyDecision(
            status="evidence_satisfied",
            diagnostic="analyst_confirmed",
            claim_id=claim.id,
            case=ResearchCase(**fields),
        )
    except (ValueError, TypeError, KeyError, IndexError, AttributeError, OverflowError):
        return _unknown("assessment_mismatch")
