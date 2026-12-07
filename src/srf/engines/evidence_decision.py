"""Offline decision for one explicitly attested synthetic owner-only GET."""

import hashlib
import json
from urllib.parse import urlsplit

from srf.analyzers._coverage_sources import SourceError, SourceResolver
from srf.analyzers.pipeline import PipelineOptions, _preflight
from srf.analyzers.source_coverage import (
    CoverageContext,
    CoverageLimits,
    _Budget,
    _validated_policy,
    _validated_request,
)
from srf.core.models import (
    AnalystAssessment,
    Availability,
    Claim,
    Datum,
    Evidence,
    Finding,
    Knowledge,
    Observation,
    identity,
)
from srf.core.validation import ResearchCase

from ._decision_models import (
    AcceptedContext,
    AssessmentInput,
    DecisionResult,
    OwnerDocument,
)


class _Stop(ValueError):
    pass


def _require(condition, code):
    if not condition:
        raise _Stop(code)


def _unique(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError
        obj[key] = value
    return obj


def _document(raw, acceptance, case):
    _require(type(raw) is bytes and 0 < len(raw) <= 16384, "invalid_input")
    digest = hashlib.sha256(raw).hexdigest()
    _require(type(acceptance) is AcceptedContext, "context_unaccepted")
    accepted = AcceptedContext(**dict(acceptance))
    _require(
        (accepted.case, accepted.document_digest) == (case, digest),
        "context_unaccepted",
    )
    doc = OwnerDocument.model_validate(
        json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    )
    _require(doc.case == case, "scope_mismatch")
    return doc, digest


def _pair(source, doc):
    _require(
        (source.receipt.blob_id, source.receipt.id) == (doc.blob_id, doc.receipt_id)
        and doc.tenant == doc.subject_tenant == doc.resource_tenant
        and doc.delegation == "absent",
        "scope_mismatch",
    )
    rows = [r for r in source.exchanges if r.occurrence_id == doc.occurrence_id]
    _require(len(rows) == 1 and len(rows[0].messages) == 2, "delivery_unproven")
    request, response = sorted(rows[0].messages, key=lambda m: m.core.position)
    for slot, msg, expected, direction in (
        (0, request, doc.request_id, "request"),
        (1, response, doc.response_id, "response"),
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
        and doc.origin == f"{origin.scheme}://{origin.netloc}"
        and doc.path.startswith("/")
        and not doc.path.startswith("//")
        and not any(ch in doc.path for ch in ("#", "?", "\\"))
        and not any(ord(ch) < 33 for ch in doc.origin + doc.path)
        and request.url == doc.origin + doc.path
        and request.method == "GET",
        "scope_mismatch",
    )
    _require(response.status == 200, "delivery_unproven")


def _operands(source, doc, requests, policy):
    _require(type(requests) in (tuple, list) and len(requests) == 2, "invalid_config")
    try:
        policy = _validated_policy(policy)
        requests = tuple(_validated_request(r) for r in requests)
    except (ValueError, TypeError, AttributeError):
        raise _Stop("invalid_config") from None
    limits = CoverageLimits(max_requests=2, max_records=2, max_exchanges=1000)
    expected = (
        ("resource_identity_comparison", doc.resource_field, doc.resource_id),
        ("state_comparison", doc.protected_field, doc.protected_value),
    )
    _require(doc.resource_field != doc.protected_field, "invalid_config")
    context = CoverageContext(source, requests, policy=policy, limits=limits)
    try:
        batch = context.batch
        _require(
            batch.status == "complete" and len(batch.records) == 2, "coverage_missing"
        )
        budget = _Budget(limits)
        resolver = SourceResolver(source, limits, budget.charge)
        ordinals = []
        for usage, field, expected_value in expected:
            matches = [r for r in requests if r.usage == usage]
            _require(len(matches) == 1, "invalid_config")
            req = matches[0]
            loc = req.locator
            _require(
                context.permits(source, req, policy=policy, limits=limits),
                "coverage_missing",
            )
            mapping = policy.mappings[req.mapping_ref]
            _require(
                mapping.name == field
                and loc.kind == "response_json_member"
                and loc.slot == 1
                and loc.direction == "response"
                and loc.occurrence_id == doc.occurrence_id
                and loc.message_id == doc.response_id,
                "scope_mismatch",
            )
            _, value = resolver.resolve(loc, field)
            _require(
                type(value) is type(expected_value) and value == expected_value,
                "delivery_unproven",
            )
            ordinals.append(loc.ordinal)
        return ordinals
    finally:
        context.close()


def _extend(case, **collections):
    data = dict(case)
    for name, additions in collections.items():
        existing = {item.id: item for item in data[name]}
        for item in additions:
            previous = existing.setdefault(item.id, item)
            _require(previous == item, "provenance_conflict")
        data[name] = tuple(existing.values())
    return ResearchCase(**data)


def _materialize(source, doc, raw, digest, ordinals):
    case, receipt = source.case.register(
        raw, "synthetic owner context", "owner-context.v1/" + digest
    )
    case, occurrence = case.record_occurrence(receipt.id, "owner-document.v1", 0)
    anchor = identity(
        "owner-read.v1", doc.receipt_id, doc.occurrence_id, occurrence.id, *ordinals
    )
    evidence = []
    for position, (row, selector) in enumerate(
        (
            (doc.occurrence_id, "request[0].method+url"),
            (doc.occurrence_id, f"response[1].json.member[{ordinals[0]}]"),
            (doc.occurrence_id, f"response[1].json.member[{ordinals[1]}]"),
            (occurrence.id, "owner-document.v1"),
        )
    ):
        evidence.append(
            Evidence(
                id=identity("owner-read.evidence.v1", anchor, position),
                occurrence_id=row,
                selector=selector,
                representation="raw" if position == 3 else "normalized",
                transformations=()
                if position == 3
                else ("HAR normalized representation",),
            )
        )
    ids = tuple(e.id for e in evidence)
    # Record presence in the captured representation and document separately.
    # The policy violation and equality to context are derived claims, not
    # directly observed facts about the backend or the document's authority.
    observations = tuple(
        Observation(
            id=identity("owner-read.observation.v1", anchor, pos),
            subject="selected exchange" if pos < 3 else "accepted owner document",
            aspect=aspect,
            datum=Datum(
                knowledge=Knowledge.OBSERVED,
                availability=Availability.PRESENT,
                value=True,
            ),
            message_ids=(doc.request_id,)
            if pos == 0
            else (doc.response_id,)
            if pos < 3
            else (),
            additional_occurrence_ids=(occurrence.id,) if pos == 3 else (),
            evidence_ids=(ids[pos],),
        )
        for pos, aspect in enumerate(
            (
                "captured GET operation",
                "captured resource identity member",
                "captured protected state member",
                "owner context document present",
            )
        )
    )
    claim = Claim(
        id=identity("owner-read.claim.v1", anchor),
        subject="selected exchange",
        statement=(
            "Captured protected state delivery violates the owner-only policy "
            "conditional on the accepted owner context"
        ),
        result=Datum(
            knowledge=Knowledge.INFERRED, availability=Availability.PRESENT, value=True
        ),
        observation_ids=tuple(obs.id for obs in observations),
        evidence_ids=ids,
    )
    finding = Finding(
        id=identity("owner-read.potential.v1", anchor),
        claim_ids=(claim.id,),
        status="Potential Finding",
    )
    return DecisionResult(
        status="evidence_satisfied",
        diagnostic="protected_state_disclosed",
        claim_id=claim.id,
        case=_extend(
            case,
            evidence=evidence,
            observations=observations,
            claims=(claim,),
            findings=(finding,),
        ),
    )


def _unknown(code):
    return DecisionResult(status="inconclusive", diagnostic=code)


def evaluate_owner_only_read(
    import_result, *, context_bytes, accepted_context, requests, policy, options=None
):
    """Evaluate two exact response members under a bound owner attestation."""
    try:
        _require(options is None, "invalid_config")
        error = _preflight(import_result, PipelineOptions())
        if error in ("input_limit", "exchange_limit"):
            return _unknown("limit_reached")
        _require(error is None, "invalid_input")
        _require(import_result.status == "complete", "incomplete_capture")
        # This first slice owns a fresh, single-capture case. The baseline
        # preflight does not meter pre-existing derived semantic collections.
        # Do not silently ignore competing assessments or prior context.
        case = import_result.case
        _require(
            all(
                type(getattr(case, name)) is tuple and not getattr(case, name)
                for name in (
                    "evidence",
                    "contexts",
                    "observations",
                    "claims",
                    "assessments",
                    "findings",
                )
            )
            and len(case.receipts) == len(case.blobs) == 1,
            "provenance_conflict",
        )
        s = import_result.summary
        _require(
            s.discovered_records == s.processed_records == len(import_result.exchanges)
            and s.extracted_messages
            == sum(len(r.messages) for r in import_result.exchanges)
            and not any(
                (
                    s.partial_records,
                    s.failed_records,
                    s.unsupported_records,
                    s.skipped_records,
                )
            ),
            "incomplete_capture",
        )
        doc, digest = _document(
            context_bytes, accepted_context, import_result.case.case
        )
        _pair(import_result, doc)
        ordinals = _operands(import_result, doc, requests, policy)
        import_result.case.validate_links()
        if doc.effective_subject == doc.owner:
            return DecisionResult(status="refuted", diagnostic="owner_authorized")
        return _materialize(import_result, doc, context_bytes, digest, ordinals)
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


def assess_owner_only_read(
    import_result,
    *,
    assessment,
    context_bytes,
    accepted_context,
    requests,
    policy,
    options=None,
):
    """Re-evaluate before accepting an evidence-bound analyst action."""
    decision = evaluate_owner_only_read(
        import_result,
        context_bytes=context_bytes,
        accepted_context=accepted_context,
        requests=requests,
        policy=policy,
        options=options,
    )
    if decision.status != "evidence_satisfied":
        return decision
    try:
        _require(type(assessment) is AssessmentInput, "assessment_mismatch")
        action = AssessmentInput(**dict(assessment))
        case = decision.case
        claim = next(c for c in case.claims if c.id == decision.claim_id)
        doc, _ = _document(context_bytes, accepted_context, case.case)
        _require(
            action.claim_id == claim.id
            and action.evidence_ids == claim.evidence_ids
            and action.policy_version == doc.policy_version,
            "assessment_mismatch",
        )
        review = AnalystAssessment(
            id=identity("owner-read.review.v1", claim.id, action.at.isoformat()),
            analyst=action.analyst,
            at=action.at,
            claim_ids=(claim.id,),
            rationale=action.rationale,
            policy=doc.policy_version,
            impact=action.verified_impact,
            decision=action.decision,
        )
        potential = case.findings[0]
        finding = Finding(
            id=potential.id,
            claim_ids=(claim.id,),
            assessment_id=review.id,
            status="Confirmed Vulnerability",
        )
        # Preserve the original immutable potential decision; the new case
        # contains one finding for the same allegation, not two counted bugs.
        fields = dict(_extend(case, assessments=(review,)))
        fields["findings"] = (finding,)
        return DecisionResult(
            status="evidence_satisfied",
            diagnostic="analyst_confirmed",
            claim_id=claim.id,
            case=ResearchCase(**fields),
        )
    except (ValueError, TypeError, OverflowError, AttributeError):
        return _unknown("assessment_mismatch")
