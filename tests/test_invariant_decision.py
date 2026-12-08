"""Controlled synthetic tests for required-relationship decisions."""

import hashlib
import json
import socket
from datetime import datetime, timezone

import pytest
from test_business_invariants import fixture

from srf.core.models import Knowledge
from srf.core.validation import ResearchCase
from srf.engines import (
    AcceptedContext,
    RelationshipAssessment,
    assess_required_relationship,
    evaluate_required_relationship,
)
from srf.engines import invariant_decision as engine


def scenario(body=None, **changes):
    source, *_ = fixture(
        [
            {
                "id": "7",
                "tenant_id": "1",
                "phase": "pending",
                "status": "completed",
                "projection": True,
            }
            if body is None
            else body
        ]
    )
    row = source.exchanges[0]
    doc = dict(
        schema_version="required-relationship-context.v1",
        case=source.case.case,
        blob_id=source.receipt.blob_id,
        receipt_id=source.receipt.id,
        occurrence_id=row.occurrence_id,
        request_id=row.messages[0].core.id,
        response_id=row.messages[1].core.id,
        origin="https://api.invalid",
        path="/tenants/1/orders/7",
        tenant="1",
        resource_id="7",
        policy_version="fixture-v1",
        policy="required_equal_projection",
        projection_semantics="security_relevant_authoritative_response",
        resource_ordinal=0,
        tenant_ordinal=1,
        left_ordinal=2,
        right_ordinal=3,
        projection_ordinal=4,
    )
    doc.update(changes)
    return source, arguments(source, doc)


def arguments(source, doc):
    raw = json.dumps(doc).encode()
    return dict(
        context_bytes=raw,
        accepted_context=AcceptedContext(
            case=source.case.case,
            document_digest=hashlib.sha256(raw).hexdigest(),
            authority="accepted_fixture_owner",
        ),
    )


def action(out, **changes):
    values = dict(
        claim_id=out.claim_id,
        evidence_ids=out.case.claims[0].evidence_ids,
        analyst="fixture-reviewer",
        at=datetime(2026, 1, 1, tzinfo=timezone.utc),
        policy_version="fixture-v1",
        rationale="Reviewed the synthetic projection policy and observed deviation.",
        verified_impact="violation_of_attested_security_projection",
        alternatives_reviewed="reviewed_and_excluded",
        decision="confirmed",
    )
    values.update(changes)
    return RelationshipAssessment(**values)


def test_native_to_confirmed_offline(monkeypatch):
    def offline(*args, **kwargs):
        pytest.fail("unexpected network operation")

    monkeypatch.setattr(socket, "socket", offline)
    monkeypatch.setattr(socket, "getaddrinfo", offline)
    source, kwargs = scenario()
    before = source.case
    out = evaluate_required_relationship(source, **kwargs)
    assert out.status == "evidence_satisfied"
    assert out.diagnostic == "projection_violation"
    c = out.case
    assert source.case is before and not before.findings
    assert len(c.receipts) == len(c.blobs) == 2
    assert len(c.evidence) == len(c.observations) == 7
    assert len(c.claims) == len(c.findings) == 1
    assert not c.assessments
    assert all(o.datum.knowledge == Knowledge.OBSERVED for o in c.observations)
    assert c.claims[0].result.knowledge == Knowledge.INFERRED
    assert c.findings[0].status == "Potential Finding"
    assert c.evidence[-1].occurrence_id != source.exchanges[0].occurrence_id
    assert c.blobs[-1].id == kwargs["accepted_context"].document_digest
    assert ResearchCase(**dict(c)) == c
    repeated = evaluate_required_relationship(source, **kwargs)
    assert repeated.case == c
    approved = assess_required_relationship(source, assessment=action(out), **kwargs)
    assert approved.diagnostic == "analyst_confirmed"
    assert len(approved.case.findings) == len(approved.case.assessments) == 1
    assert approved.case.findings[0].status == "Confirmed Vulnerability"
    assert approved.case.findings[0].id == c.findings[0].id
    assert c.findings[0].status == "Potential Finding"
    assert ResearchCase(**dict(approved.case)) == approved.case
    safe = approved.model_dump_json() + repr(approved)
    for value in ("api.invalid", "fixture-reviewer", "fixture-v1", source.receipt.id):
        assert value not in safe


@pytest.mark.parametrize(
    "changes",
    [
        {"tenant": "2"},
        {"resource_id": "8"},
        {"origin": "https://other.invalid"},
        {"path": "/orders/8"},
        {"policy_version": "unknown"},
        {"policy": "unknown"},
        {"projection_semantics": "unknown"},
        {"resource_ordinal": 1},
        {"left_ordinal": 3, "right_ordinal": 2},
        {"projection_ordinal": 5},
        {"projection_ordinal": 512},
        {"receipt_id": "0" * 64},
        {"blob_id": "0" * 64},
        {"occurrence_id": "0" * 64},
        {"response_id": "0" * 64},
        {"request_id": "0" * 64},
        {"case": "different"},
    ],
)
def test_context_mismatch_abstains(changes):
    source, kwargs = scenario(**changes)
    out = evaluate_required_relationship(source, **kwargs)
    assert out.status == "inconclusive" and out.case is None


@pytest.mark.parametrize(
    "changes,expected",
    [
        ({"phase": "completed"}, "refuted"),
        ({"projection": False}, "inconclusive"),
        ({"projection": None}, "inconclusive"),
        ({"projection": 1}, "inconclusive"),
        ({"phase": None}, "inconclusive"),
        ({"phase": "unknown"}, "inconclusive"),
        ({"status": "private-synthetic-value"}, "inconclusive"),
        ({"tenant_id": "2"}, "inconclusive"),
        ({"id": "8"}, "inconclusive"),
    ],
)
def test_observed_projection_controls(changes, expected):
    body = dict(
        id="7", tenant_id="1", phase="pending", status="completed", projection=True
    )
    body.update(changes)
    source, kwargs = scenario(body)
    out = evaluate_required_relationship(source, **kwargs)
    assert out.status == expected and out.case is None


@pytest.mark.parametrize(
    "mode",
    [
        "digest",
        "duplicate_document",
        "oversize",
        "partial",
        "prior_context",
        "multi_capture",
        "limit",
    ],
)
def test_input_gate(mode, monkeypatch):
    source, kwargs = scenario()
    if mode == "digest":
        kwargs["accepted_context"] = kwargs["accepted_context"].model_copy(
            update={"document_digest": "0" * 64}
        )
    elif mode == "duplicate_document":
        raw = kwargs["context_bytes"][:-1] + b', "tenant":"2"}'
        kwargs["context_bytes"] = raw
        kwargs["accepted_context"] = kwargs["accepted_context"].model_copy(
            update={"document_digest": hashlib.sha256(raw).hexdigest()}
        )
    elif mode == "oversize":
        kwargs["context_bytes"] = b"x" * 16385
    elif mode == "partial":
        source = source.model_copy(
            update={
                "status": "partial",
                "run": source.run.model_copy(update={"status": "partial"}),
            }
        )
    elif mode == "prior_context":
        from srf.core.models import IdentityContext

        source = source.model_copy(
            update={
                "case": source.case.model_copy(
                    update={"contexts": (IdentityContext(),)}
                )
            }
        )
    elif mode == "multi_capture":
        source, *_ = fixture(
            [
                dict(
                    id="7",
                    tenant_id="1",
                    phase="pending",
                    status="completed",
                    projection=True,
                )
            ]
            * 2
        )
    elif mode == "limit":
        source = source.model_copy(update={"exchanges": source.exchanges * 1001})

    def forbidden(*args, **kwargs):
        pytest.fail("invalid input reached native analysis")

    monkeypatch.setattr(engine, "analyze_business_invariants", forbidden)
    out = evaluate_required_relationship(source, **kwargs)
    assert out.status == "inconclusive" and out.case is None


@pytest.mark.parametrize(
    "mode",
    [
        "partial",
        "receipt",
        "profile",
        "role",
        "locator",
        "opposite",
        "suppressed",
        "coverage",
    ],
)
def test_native_proof_revalidation(mode, monkeypatch):
    source, kwargs = scenario()
    original = engine.analyze_business_invariants

    def modified(*args, **kw):
        r = original(*args, **kw)
        assert r.status == "complete" and len(r.candidates) == 1
        candidate = r.candidates[0]
        if mode == "partial":
            return r.model_copy(update={"status": "partial"})
        if mode == "receipt":
            return r.model_copy(update={"source_receipt_id": "0" * 64})
        if mode == "profile":
            return r.model_copy(
                update={
                    "profiles": (
                        r.profiles[0].model_copy(update={"semantic_id": "0" * 64}),
                    )
                }
            )
        if mode == "suppressed":
            return r.model_copy(
                update={
                    "summary": r.summary.model_copy(update={"suppressed_candidates": 1})
                }
            )
        if mode == "coverage":
            c = r.coverage
            return r.model_copy(
                update={
                    "coverage": c.model_copy(
                        update={
                            "records": (
                                c.records[0].model_copy(update={"complete": False}),
                                *c.records[1:],
                            )
                        }
                    )
                }
            )
        if mode == "opposite":
            candidate = candidate.model_copy(
                update={"contradicting": (candidate.supporting[0],)}
            )
        else:
            e = candidate.supporting[0]
            if mode == "role":
                e = e.model_copy(update={"role": "tenant"})
            else:
                o = e.operand
                b = o.binding
                e = e.model_copy(
                    update={
                        "operand": o.model_copy(
                            update={
                                "binding": b.model_copy(
                                    update={
                                        "locator": b.locator.model_copy(
                                            update={"ordinal": 99}
                                        )
                                    }
                                )
                            }
                        )
                    }
                )
            candidate = candidate.model_copy(
                update={"supporting": (e, *candidate.supporting[1:])}
            )
        return r.model_copy(update={"candidates": (candidate,)})

    monkeypatch.setattr(engine, "analyze_business_invariants", modified)
    out = evaluate_required_relationship(source, **kwargs)
    assert out.status == "inconclusive" and out.case is None


@pytest.mark.parametrize("mode", ["claim", "evidence", "policy", "impact", "decision"])
def test_assessment_gate(mode):
    source, kwargs = scenario()
    out = evaluate_required_relationship(source, **kwargs)
    review = action(out)
    changes = {
        "claim": {"claim_id": "0" * 64},
        "evidence": {"evidence_ids": ("0" * 64,) * 7},
        "policy": {"policy_version": "other"},
        "impact": {"verified_impact": "other"},
        "decision": {"decision": "potential"},
    }
    result = assess_required_relationship(
        source, assessment=review.model_copy(update=changes[mode]), **kwargs
    )
    assert result.status == "inconclusive"
    assert result.diagnostic == "assessment_mismatch"


def test_reimport_stability():
    a, first = scenario()
    b, second = scenario()
    assert a is not b and a.receipt == b.receipt
    assert first["context_bytes"] == second["context_bytes"]
    out = evaluate_required_relationship(a, **first)
    again = evaluate_required_relationship(b, **second)
    assert out.status == again.status == "evidence_satisfied"
    assert out.case == again.case


@pytest.mark.parametrize(
    "body, status, include_body, method",
    [
        (
            '{"id":"7","tenant_id":"1","phase":"pending","status":"completed","projection":true,"projection":true}',
            200,
            True,
            "PATCH",
        ),
        ('{"id":"7","tenant_id":"1","phase":', 200, True, "PATCH"),
        (
            '{"id":"7","tenant_id":"1","phase":"pending","status":"completed"}',
            200,
            True,
            "PATCH",
        ),
        (
            '{"id":"7","tenant_id":"1","phase":"pending","status":"completed","projection":true}',
            200,
            False,
            "PATCH",
        ),
        (
            '{"id":"7","tenant_id":"1","phase":"pending","status":"completed","projection":true}',
            403,
            True,
            "PATCH",
        ),
        (
            '{"id":"7","tenant_id":"1","phase":"pending","status":"completed","projection":true}',
            206,
            True,
            "PATCH",
        ),
        (
            '{"id":"7","tenant_id":"1","phase":"pending","status":"completed","projection":true}',
            200,
            True,
            "GET",
        ),
    ],
)
def test_actual_har_controls(body, status, include_body, method):
    from test_sensitive_data import entry, imported

    _, kwargs = scenario()
    obj = entry(
        url="https://api.invalid/tenants/1/orders/7",
        response_body=body,
        response_status=status,
        response_include_body=include_body,
    )
    obj["request"]["method"] = method
    source = imported([obj])
    row = source.exchanges[0]
    doc = json.loads(kwargs["context_bytes"])
    doc.update(
        case=source.case.case,
        blob_id=source.receipt.blob_id,
        receipt_id=source.receipt.id,
        occurrence_id=row.occurrence_id,
        request_id=row.messages[0].core.id,
        response_id=row.messages[1].core.id,
    )
    out = evaluate_required_relationship(source, **arguments(source, doc))
    assert out.status == "inconclusive" and out.case is None


def test_reordered_members_with_exact_locators():
    source, kwargs = scenario(
        dict(
            projection=True, status="completed", phase="pending", tenant_id="1", id="7"
        ),
        resource_ordinal=4,
        tenant_ordinal=3,
        left_ordinal=2,
        right_ordinal=1,
        projection_ordinal=0,
    )
    out = evaluate_required_relationship(source, **kwargs)
    assert out.status == "evidence_satisfied"


def test_rejected_authority():
    source, kwargs = scenario()
    kwargs["accepted_context"] = kwargs["accepted_context"].model_copy(
        update={"authority": "unverified"}
    )
    out = evaluate_required_relationship(source, **kwargs)
    assert out.status == "inconclusive" and out.case is None
