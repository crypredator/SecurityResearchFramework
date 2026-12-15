"""Offline decisions for explicitly attested synthetic protected reads."""

import hashlib
import json
from urllib.parse import urlsplit

from srf.analyzers._coverage_sources import SourceError, SourceResolver
from srf.analyzers.pipeline import PipelineOptions, _preflight
from srf.analyzers.sensitive_data import (
    SensitiveDataAnalysis,
    SensitiveDataEvidence,
    SensitiveOptions,
    analyze_sensitive_data,
)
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
    RoleReadDocument,
    SecretReadDocument,
)

_OWNER = "I01.owner-only-read.v1"
_OPERATION = "I02.privileged-read.v1"
_FIELD = "I03.protected-field-read.v1"
_SECRET = "D01.restricted-credential-read.v1"
_ROLE_POLICIES = {
    _OPERATION: "role_only_operation_read",
    _FIELD: "role_only_field_read",
}
_NAMESPACES = {
    _OWNER: "owner-read",
    _OPERATION: "privileged-read",
    _FIELD: "protected-field-read",
    _SECRET: "restricted-credential-read",
}
_CLAIMS = {
    _OWNER: (
        "Captured protected state delivery violates the owner-only policy "
        "conditional on the accepted owner context"
    ),
    _OPERATION: (
        "Captured protected read violates the operation role policy "
        "conditional on the accepted role context"
    ),
    _FIELD: (
        "Captured protected field delivery violates the field role policy "
        "conditional on the accepted role context"
    ),
    _SECRET: (
        "Captured credential-pattern delivery violates the declared audience policy; "
        "actual restricted credential classification is conditional "
        "on the accepted context"
    ),
}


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


def _document(raw, acceptance, case, rule):
    _require(type(raw) is bytes and 0 < len(raw) <= 16384, "invalid_input")
    digest = hashlib.sha256(raw).hexdigest()
    _require(type(acceptance) is AcceptedContext, "context_unaccepted")
    accepted = AcceptedContext(**dict(acceptance))
    _require(
        (accepted.case, accepted.document_digest) == (case, digest),
        "context_unaccepted",
    )
    model = {
        _OWNER: OwnerDocument,
        _OPERATION: RoleReadDocument,
        _FIELD: RoleReadDocument,
        _SECRET: SecretReadDocument,
    }[rule]
    doc = model.model_validate(
        json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    )
    if rule in _ROLE_POLICIES:
        _require(doc.policy == _ROLE_POLICIES[rule], "invalid_config")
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
        and origin.password is None
        and (origin.port is None or 1 <= origin.port <= 65535)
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


def _operands(source, doc, requests, policy, rule):
    count = 1 if rule == _SECRET else 2
    _require(
        type(requests) in (tuple, list) and len(requests) == count, "invalid_config"
    )
    try:
        policy = _validated_policy(policy)
        requests = tuple(_validated_request(r) for r in requests)
    except (ValueError, TypeError, AttributeError):
        raise _Stop("invalid_config") from None
    limits = CoverageLimits(max_requests=count, max_records=count, max_exchanges=1000)
    expected = (("resource_identity_comparison", doc.resource_field, doc.resource_id),)
    if rule != _SECRET:
        expected += (("state_comparison", doc.protected_field, doc.protected_value),)
    _require(doc.resource_field != doc.protected_field, "invalid_config")
    # Reject independently of the guided adapter, before inspecting any
    # operands. Caller-supplied coverage mappings cannot attest semantics.
    resource = tuple(r for r in requests if r.usage == "resource_identity_comparison")
    _require(len(resource) == 1, "invalid_config")
    ref = resource[0].mapping_ref
    _require(0 <= ref < len(policy.mappings), "coverage_missing")
    mapping = policy.mappings[ref]
    if (
        type(doc.resource_id) is int
        or mapping.operand == "integer"
        or mapping.numeric_domain == "sequence_number"
    ):
        _require(
            type(doc.resource_id) is int
            and doc.resource_numeric_domain == "sequence_number"
            and mapping.operand == "integer"
            and mapping.numeric_domain == doc.resource_numeric_domain,
            "coverage_missing",
        )
    context = CoverageContext(source, requests, policy=policy, limits=limits)
    try:
        batch = context.batch
        _require(
            batch.status == "complete" and len(batch.records) == count,
            "coverage_missing",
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


def _secret_proof(source, doc):
    # The only secret-facing operation is the already accepted redacting
    # detector. Do not request a secret operand or extract/compare its value.
    native = analyze_sensitive_data(
        source,
        options=SensitiveOptions(
            max_exchanges=1000, max_total_evidence=2048, max_diagnostics=64
        ),
    )
    _require(
        type(native) is SensitiveDataAnalysis
        and native.status == native.import_status == "complete"
        and native.analyzer == "sensitive-data-analysis"
        and native.analyzer_version == doc.detector_version
        and native.ruleset_version == doc.ruleset_version
        and native.case == source.case.case
        and native.source_blob_id == source.receipt.blob_id
        and native.source_receipt_id == source.receipt.id
        and not native.diagnostics
        and type(native.evidence) is tuple
        and native.summary.discovered_exchanges
        == native.summary.processed_exchanges
        == len(source.exchanges)
        and native.summary.skipped_exchanges == 0
        and len(native.evidence) == native.summary.evidence_count <= 2048,
        "sensitive_evidence_unproven",
    )
    row = next(r for r in source.exchanges if r.occurrence_id == doc.occurrence_id)
    matches = [
        e
        for e in native.evidence
        if type(e) is SensitiveDataEvidence
        and e.occurrence_id == doc.occurrence_id
        and e.message_id == doc.response_id
        and e.direction == "response"
        and e.source_field == "body"
        and e.field_name == doc.protected_field
        and e.json_pointer == "/" + doc.protected_field
        and e.detector_code == "bearer_credential"
    ]
    _require(len(matches) == 1, "sensitive_evidence_unproven")
    proof = matches[0]
    _require(
        proof.id == doc.sensitive_evidence_id
        and proof.id
        == identity(
            "sensitive-data-evidence",
            native.analyzer_version,
            proof.occurrence_id,
            proof.message_id,
            "body",
            doc.protected_field,
            proof.ordinal,
            "/" + doc.protected_field,
            "bearer_credential",
            version=1,
        )
        and proof.ordinal == doc.sensitive_ordinal
        and proof.selector == f"/log/entries/{row.position}/response"
        and proof.data_class == "credential"
        and proof.sensitive_kind == "bearer_token"
        and proof.confidence == "high"
        and proof.redaction == "[REDACTED]"
        and proof.start_offset is None
        and proof.end_offset is None,
        "sensitive_evidence_unproven",
    )
    return proof


def _extend(case, **collections):
    data = dict(case)
    for name, additions in collections.items():
        existing = {item.id: item for item in data[name]}
        for item in additions:
            previous = existing.setdefault(item.id, item)
            _require(previous == item, "provenance_conflict")
        data[name] = tuple(existing.values())
    return ResearchCase(**data)


def _materialize(source, doc, raw, digest, ordinals, rule, secret_proof=None):
    namespace = _NAMESPACES[rule]
    context_type = (
        "owner" if rule == _OWNER else "credential" if rule == _SECRET else "role"
    )
    document_profile = context_type + "-document.v1"
    case, receipt = source.case.register(
        raw, f"synthetic {context_type} context", context_type + "-context.v1/" + digest
    )
    case, occurrence = case.record_occurrence(receipt.id, document_profile, 0)
    parts = (*ordinals, secret_proof.id) if secret_proof is not None else ordinals
    anchor = identity(
        namespace + ".v1", doc.receipt_id, doc.occurrence_id, occurrence.id, *parts
    )
    protected_selector = (
        f"response[1].json.pointer[/authorization].sensitive[{secret_proof.ordinal}]"
        if secret_proof is not None
        else f"response[1].json.member[{ordinals[1]}]"
    )
    evidence = []
    for position, (row, selector) in enumerate(
        (
            (doc.occurrence_id, "request[0].method+url"),
            (doc.occurrence_id, f"response[1].json.member[{ordinals[0]}]"),
            (doc.occurrence_id, protected_selector),
            (occurrence.id, document_profile),
        )
    ):
        evidence.append(
            Evidence(
                id=identity(namespace + ".evidence.v1", anchor, position),
                occurrence_id=row,
                selector=selector,
                representation=(
                    "raw"
                    if position == 3
                    else "redacted"
                    if position == 2 and secret_proof is not None
                    else "normalized"
                ),
                transformations=(
                    ()
                    if position == 3
                    else (
                        "HAR normalized representation",
                        "SensitiveData.v1 redacted bearer credential match",
                        "detector evidence " + secret_proof.id,
                    )
                    if position == 2 and secret_proof is not None
                    else ("HAR normalized representation",)
                ),
            )
        )
    ids = tuple(e.id for e in evidence)
    # Record presence in the captured representation and document separately.
    # The policy violation and equality to context are derived claims, not
    # directly observed facts about the backend or the document's authority.
    observations = tuple(
        Observation(
            id=identity(namespace + ".observation.v1", anchor, pos),
            subject="selected exchange"
            if pos < 3
            else f"accepted {context_type} document",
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
                "captured redacted credential-pattern match"
                if rule == _SECRET
                else "captured protected state member",
                f"{context_type} context document present",
            )
        )
    )
    claim = Claim(
        id=identity(namespace + ".claim.v1", anchor),
        subject="selected exchange",
        statement=_CLAIMS[rule],
        result=Datum(
            knowledge=Knowledge.INFERRED, availability=Availability.PRESENT, value=True
        ),
        observation_ids=tuple(obs.id for obs in observations),
        evidence_ids=ids,
    )
    finding = Finding(
        id=identity(namespace + ".potential.v1", anchor),
        claim_ids=(claim.id,),
        status="Potential Finding",
    )
    return DecisionResult(
        rule=rule,
        status="evidence_satisfied",
        diagnostic=(
            "restricted_credential_disclosed"
            if rule == _SECRET
            else "protected_state_disclosed"
        ),
        claim_id=claim.id,
        case=_extend(
            case,
            evidence=evidence,
            observations=observations,
            claims=(claim,),
            findings=(finding,),
        ),
    )


def _unknown(code, rule):
    return DecisionResult(rule=rule, status="inconclusive", diagnostic=code)


def _evaluate_read(
    import_result,
    *,
    rule,
    context_bytes,
    accepted_context,
    requests,
    policy,
    options=None,
):
    """Evaluate exact source evidence under an explicitly accepted policy context."""
    try:
        _require(options is None, "invalid_config")
        error = _preflight(import_result, PipelineOptions())
        if error in ("input_limit", "exchange_limit"):
            return _unknown("limit_reached", rule)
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
            context_bytes, accepted_context, import_result.case.case, rule
        )
        _pair(import_result, doc)
        ordinals = _operands(import_result, doc, requests, policy, rule)
        proof = _secret_proof(import_result, doc) if rule == _SECRET else None
        import_result.case.validate_links()
        authorized = (
            doc.effective_subject == doc.owner
            if rule in (_OWNER, _SECRET)
            else doc.effective_role == doc.allowed_role
        )
        if authorized:
            return DecisionResult(
                rule=rule,
                status="refuted",
                diagnostic="owner_authorized"
                if rule in (_OWNER, _SECRET)
                else "role_authorized",
            )
        return _materialize(
            import_result, doc, context_bytes, digest, ordinals, rule, proof
        )
    except _Stop as exc:
        return _unknown(exc.args[0], rule)
    except SourceError:
        return _unknown("coverage_missing", rule)
    except (
        ValueError,
        TypeError,
        KeyError,
        IndexError,
        AttributeError,
        RecursionError,
        OverflowError,
    ):
        return _unknown("invalid_input", rule)


def _assess_read(
    import_result,
    *,
    rule,
    assessment,
    context_bytes,
    accepted_context,
    requests,
    policy,
    options=None,
):
    """Re-evaluate before accepting an evidence-bound analyst action."""
    decision = _evaluate_read(
        import_result,
        rule=rule,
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
        doc, _ = _document(context_bytes, accepted_context, case.case, rule)
        _require(
            action.claim_id == claim.id
            and action.evidence_ids == claim.evidence_ids
            and action.policy_version == doc.policy_version
            and action.verified_impact
            == (
                "disclosure_of_attested_restricted_credential"
                if rule == _SECRET
                else "disclosure_of_bound_protected_state"
            ),
            "assessment_mismatch",
        )
        review = AnalystAssessment(
            id=identity(
                _NAMESPACES[rule] + ".review.v1", claim.id, action.at.isoformat()
            ),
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
            rule=rule,
            status="evidence_satisfied",
            diagnostic="analyst_confirmed",
            claim_id=claim.id,
            case=ResearchCase(**fields),
        )
    except (ValueError, TypeError, OverflowError, AttributeError):
        return _unknown("assessment_mismatch", rule)


def evaluate_owner_only_read(
    import_result, *, context_bytes, accepted_context, requests, policy, options=None
):
    """Evaluate the selected captured read against accepted fixture context."""
    return _evaluate_read(
        import_result,
        rule=_OWNER,
        context_bytes=context_bytes,
        accepted_context=accepted_context,
        requests=requests,
        policy=policy,
        options=options,
    )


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
    """Require an explicit assessment bound to a freshly evaluated finding."""
    return _assess_read(
        import_result,
        rule=_OWNER,
        assessment=assessment,
        context_bytes=context_bytes,
        accepted_context=accepted_context,
        requests=requests,
        policy=policy,
        options=options,
    )


def evaluate_privileged_read(
    import_result, *, context_bytes, accepted_context, requests, policy, options=None
):
    """Evaluate the selected captured read against accepted fixture context."""
    return _evaluate_read(
        import_result,
        rule=_OPERATION,
        context_bytes=context_bytes,
        accepted_context=accepted_context,
        requests=requests,
        policy=policy,
        options=options,
    )


def assess_privileged_read(
    import_result,
    *,
    assessment,
    context_bytes,
    accepted_context,
    requests,
    policy,
    options=None,
):
    """Require an explicit assessment bound to a freshly evaluated finding."""
    return _assess_read(
        import_result,
        rule=_OPERATION,
        assessment=assessment,
        context_bytes=context_bytes,
        accepted_context=accepted_context,
        requests=requests,
        policy=policy,
        options=options,
    )


def evaluate_protected_field_read(
    import_result, *, context_bytes, accepted_context, requests, policy, options=None
):
    """Evaluate the selected captured read against accepted fixture context."""
    return _evaluate_read(
        import_result,
        rule=_FIELD,
        context_bytes=context_bytes,
        accepted_context=accepted_context,
        requests=requests,
        policy=policy,
        options=options,
    )


def assess_protected_field_read(
    import_result,
    *,
    assessment,
    context_bytes,
    accepted_context,
    requests,
    policy,
    options=None,
):
    """Require an explicit assessment bound to a freshly evaluated finding."""
    return _assess_read(
        import_result,
        rule=_FIELD,
        assessment=assessment,
        context_bytes=context_bytes,
        accepted_context=accepted_context,
        requests=requests,
        policy=policy,
        options=options,
    )


def evaluate_restricted_credential_read(
    import_result, *, context_bytes, accepted_context, requests, policy, options=None
):
    """Evaluate one owner-attested redacted response match; no secret operand."""
    return _evaluate_read(
        import_result,
        rule=_SECRET,
        context_bytes=context_bytes,
        accepted_context=accepted_context,
        requests=requests,
        policy=policy,
        options=options,
    )


def assess_restricted_credential_read(
    import_result,
    *,
    assessment,
    context_bytes,
    accepted_context,
    requests,
    policy,
    options=None,
):
    """Re-evaluate and require the credential-specific analyst assessment."""
    return _assess_read(
        import_result,
        rule=_SECRET,
        assessment=assessment,
        context_bytes=context_bytes,
        accepted_context=accepted_context,
        requests=requests,
        policy=policy,
        options=options,
    )
