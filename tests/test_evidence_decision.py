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
    AssessmentInput,
    assess_owner_only_read,
    evaluate_owner_only_read,
)


def scenario(body=None, **changes):
    source, requests, policy, _, _ = fixture(
        [{"id": "7", "status": "approved"} if body is None else body],
        method="GET",
    )
    row = source.exchanges[0]
    doc = dict(
        schema_version="owner-only-read.v1",
        case=source.case.case,
        blob_id=source.receipt.blob_id,
        receipt_id=source.receipt.id,
        occurrence_id=row.occurrence_id,
        request_id=row.messages[0].core.id,
        response_id=row.messages[1].core.id,
        origin="https://api.invalid",
        path="/tenants/1/orders/7",
        tenant="tenant-one",
        subject_tenant="tenant-one",
        resource_tenant="tenant-one",
        effective_subject="fixture-account-b",
        owner="fixture-account-a",
        delegation="absent",
        policy="owner_only_read",
        policy_version="fixture-v1",
        resource_field="id",
        resource_id="7",
        protected_field="status",
        protected_value="approved",
    )
    doc.update(changes)
    return source, arguments(source, requests, policy, doc)


def arguments(source, requests, policy, doc):
    raw = json.dumps(doc).encode()
    return dict(
        context_bytes=raw,
        accepted_context=AcceptedContext(
            case=source.case.case,
            document_digest=hashlib.sha256(raw).hexdigest(),
            authority="accepted_fixture_owner",
        ),
        requests=requests,
        policy=policy,
    )


def action(out, **changes):
    claim = out.case.claims[0]
    values = dict(
        claim_id=claim.id,
        evidence_ids=claim.evidence_ids,
        analyst="fixture-reviewer",
        at=datetime(2026, 1, 1, tzinfo=timezone.utc),
        policy_version="fixture-v1",
        rationale="Reviewed controlled fixture policy and protected data delivery.",
        verified_impact="disclosure_of_bound_protected_state",
        alternatives_reviewed="reviewed_and_excluded",
        decision="confirmed",
    )
    values.update(changes)
    return AssessmentInput(**values)


def test_positive_end_to_end_and_offline(monkeypatch):
    def offline(*args, **kwargs):
        pytest.fail("unexpected network operation")

    monkeypatch.setattr(socket, "socket", offline)
    monkeypatch.setattr(socket, "getaddrinfo", offline)
    source, kwargs = scenario()
    before = source.case
    out = evaluate_owner_only_read(source, **kwargs)
    assert out.status == "evidence_satisfied"
    assert out.diagnostic == "protected_state_disclosed"
    assert source.case is before and not before.findings
    c = out.case
    assert len(c.receipts) == len(c.blobs) == 2
    assert len(c.evidence) == len(c.observations) == 4
    assert len(c.claims) == len(c.findings) == 1
    assert not c.assessments
    assert all(o.datum.knowledge == Knowledge.OBSERVED for o in c.observations)
    assert c.claims[0].result.knowledge == Knowledge.INFERRED
    assert c.findings[0].status == "Potential Finding"
    assert c.evidence[-1].occurrence_id not in {e.occurrence_id for e in c.evidence[:3]}
    assert c.blobs[-1].id == kwargs["accepted_context"].document_digest
    assert ResearchCase(**dict(c)) == c
    repeated = evaluate_owner_only_read(source, **kwargs)
    assert repeated.case == c
    assert repeated.model_dump_json() == out.model_dump_json()
    approved = assess_owner_only_read(source, assessment=action(out), **kwargs)
    assert approved.diagnostic == "analyst_confirmed"
    assert len(approved.case.findings) == len(approved.case.assessments) == 1
    assert approved.case.findings[0].status == "Confirmed Vulnerability"
    assert approved.case.findings[0].id == c.findings[0].id
    assert c.findings[0].status == "Potential Finding"
    assert ResearchCase(**dict(approved.case)) == approved.case
    safe = approved.model_dump_json() + repr(approved)
    for value in (
        "fixture-account",
        "api.invalid",
        "approved",
        "fixture-reviewer",
        "fixture-v1",
        source.receipt.id,
    ):
        assert value not in safe


@pytest.mark.parametrize(
    "changes,expected",
    [
        ({"effective_subject": "fixture-account-a"}, "refuted"),
        ({"delegation": "present"}, "inconclusive"),
        ({"delegation": "unknown"}, "inconclusive"),
        ({"subject_tenant": "different"}, "inconclusive"),
        ({"resource_tenant": "different"}, "inconclusive"),
        ({"origin": "https://other.invalid"}, "inconclusive"),
        ({"path": "/orders/other"}, "inconclusive"),
        ({"receipt_id": "0" * 64}, "inconclusive"),
        ({"blob_id": "0" * 64}, "inconclusive"),
        ({"occurrence_id": "0" * 64}, "inconclusive"),
        ({"request_id": "0" * 64}, "inconclusive"),
        ({"response_id": "0" * 64}, "inconclusive"),
        ({"resource_id": "8"}, "inconclusive"),
        ({"resource_id": 7}, "inconclusive"),
        ({"protected_value": "completed"}, "inconclusive"),
        ({"protected_field": "id"}, "inconclusive"),
        ({"case": "different-case"}, "inconclusive"),
    ],
)
def test_policy_and_provenance_negative_cases(changes, expected):
    source, kwargs = scenario(**changes)
    out = evaluate_owner_only_read(source, **kwargs)
    assert out.status == expected
    assert out.case is None and out.claim_id is None


@pytest.mark.parametrize(
    "body",
    [
        {"id": "7"},
        {"id": "7", "status": None},
        {"id": "7", "status": "completed"},
        {"id": "8", "status": "approved"},
    ],
)
def test_protected_delivery_must_be_observed(body):
    source, kwargs = scenario(body)
    assert evaluate_owner_only_read(source, **kwargs).status == "inconclusive"


@pytest.mark.parametrize(
    "mode",
    [
        "digest",
        "duplicate_document",
        "oversize",
        "wrong_locator",
        "empty_policy",
        "partial",
        "prior_context",
        "invalid_options",
        "wrong_status",
        "truncated",
    ],
)
def test_fail_closed(mode):
    source, kwargs = scenario()
    if mode == "digest":
        kwargs["accepted_context"] = kwargs["accepted_context"].model_copy(
            update={"document_digest": "0" * 64}
        )
    elif mode == "duplicate_document":
        raw = kwargs["context_bytes"][:-1] + b', "owner":"fixture-account-c"}'
        kwargs["context_bytes"] = raw
        kwargs["accepted_context"] = kwargs["accepted_context"].model_copy(
            update={"document_digest": hashlib.sha256(raw).hexdigest()}
        )
    elif mode == "oversize":
        kwargs["context_bytes"] = b"x" * 16385
    elif mode == "wrong_locator":
        q = kwargs["requests"]
        kwargs["requests"] = (q[0], q[1].model_copy(update={"locator": q[0].locator}))
    elif mode == "empty_policy":
        kwargs["policy"] = kwargs["policy"].model_copy(update={"mappings": ()})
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
    elif mode == "invalid_options":
        kwargs["options"] = {}
    elif mode in ("wrong_status", "truncated"):
        row = source.exchanges[0]
        msg = row.messages[1]
        update = (
            {"status": 403}
            if mode == "wrong_status"
            else {"body": msg.body.model_copy(update={"state": "truncated"})}
        )
        changed = row.model_copy(
            update={"messages": (row.messages[0], msg.model_copy(update=update))}
        )
        source = source.model_copy(update={"exchanges": (changed,)})
    out = evaluate_owner_only_read(source, **kwargs)
    assert out.status == "inconclusive"
    assert out.case is None


@pytest.mark.parametrize(
    "mode", ["wrong_claim", "wrong_evidence", "wrong_policy", "forged_action"]
)
def test_assessment_must_match_owned_evidence(mode):
    source, kwargs = scenario()
    out = evaluate_owner_only_read(source, **kwargs)
    review = action(out)
    updates = {
        "wrong_claim": {"claim_id": "0" * 64},
        "wrong_evidence": {"evidence_ids": ("0" * 64,) * 4},
        "wrong_policy": {"policy_version": "other"},
        "forged_action": {"decision": "potential"},
    }
    review = review.model_copy(update=updates[mode])
    result = assess_owner_only_read(source, assessment=review, **kwargs)
    assert result.status == "inconclusive"
    assert result.diagnostic == "assessment_mismatch"
    assert result.case is None


def test_assessment_cannot_promote_authorized_owner():
    source, kwargs = scenario(effective_subject="fixture-account-a")
    other, positive = scenario()
    out = evaluate_owner_only_read(other, **positive)
    result = assess_owner_only_read(source, assessment=action(out), **kwargs)
    assert result.status == "refuted" and result.case is None


@pytest.mark.parametrize(
    "response_text, response_status, include_body",
    [
        ('{"id":"7","status":"approved","status":"approved"}', 200, True),
        ('{"id":"7","status":', 200, True),
        ('{"id":"7","status":"approved"}', 403, True),
        ('{"id":"7","status":"approved"}', 206, True),
        ('{"id":"7","status":"approved"}', 200, False),
    ],
)
def test_actual_har_response_controls(response_text, response_status, include_body):
    from test_sensitive_data import entry, imported

    _, kwargs = scenario()
    obj = entry(
        url="https://api.invalid/tenants/1/orders/7",
        response_body=response_text,
        response_status=response_status,
        response_include_body=include_body,
    )
    obj["request"]["method"] = "GET"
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
    requests = tuple(
        q.model_copy(
            update={
                "locator": q.locator.model_copy(
                    update={
                        "occurrence_id": row.occurrence_id,
                        "message_id": row.messages[1].core.id,
                    }
                )
            }
        )
        for q in kwargs["requests"]
    )
    out = evaluate_owner_only_read(
        source, **arguments(source, requests, kwargs["policy"], doc)
    )
    assert out.status == "inconclusive" and out.case is None


def test_privacy_block_prevents_verdict():
    from test_sensitive_data import entry, imported

    marker = "SYNTHETIC_PRIVATE_MARKER"
    _, kwargs = scenario()
    obj = entry(
        url="https://api.invalid/tenants/1/orders/7",
        response_body=json.dumps({"id": "7", "password": marker}),
    )
    obj["request"]["method"] = "GET"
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
        protected_field="password",
        protected_value=marker,
    )
    requests = tuple(
        q.model_copy(
            update={
                "locator": q.locator.model_copy(
                    update={
                        "occurrence_id": row.occurrence_id,
                        "message_id": row.messages[1].core.id,
                    }
                )
            }
        )
        for q in kwargs["requests"]
    )
    policy = kwargs["policy"]
    policy = policy.model_copy(
        update={
            "mappings": (
                policy.mappings[0],
                policy.mappings[1].model_copy(update={"name": "password"}),
            )
        }
    )
    out = evaluate_owner_only_read(source, **arguments(source, requests, policy, doc))
    assert out.status == "inconclusive" and out.case is None
    assert out.diagnostic == "coverage_missing"
    assert marker not in out.model_dump_json()


def test_input_exchange_limit_prevents_resolution(monkeypatch):
    from srf.engines import evidence_decision as engine

    source, kwargs = scenario()
    source = source.model_copy(update={"exchanges": source.exchanges * 1001})

    def forbidden(*args, **kwargs):
        pytest.fail("over-limit input reached source resolution")

    monkeypatch.setattr(engine, "_operands", forbidden)
    out = evaluate_owner_only_read(source, **kwargs)
    assert out.status == "inconclusive" and out.diagnostic == "limit_reached"


def test_reimport_stable_when_receipt_identity_is_preserved():
    a, first = scenario()
    b, second = scenario()
    assert a is not b and a.receipt == b.receipt
    assert first["context_bytes"] == second["context_bytes"]
    out = evaluate_owner_only_read(a, **first)
    again = evaluate_owner_only_read(b, **second)
    assert out.status == again.status == "evidence_satisfied"
    assert out.case == again.case
    assert out.claim_id == again.claim_id


def test_unaccepted_authority_fails_closed():
    source, kwargs = scenario()
    kwargs["accepted_context"] = kwargs["accepted_context"].model_copy(
        update={"authority": "unverified"}
    )
    out = evaluate_owner_only_read(source, **kwargs)
    assert out.status == "inconclusive" and out.case is None
