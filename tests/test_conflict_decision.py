"""Controlled synthetic non-temporal projection decision tests."""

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
    ConflictAssessment,
    assess_conflicting_projections,
    conflict_fixture_profile_id,
    evaluate_conflicting_projections,
)
from srf.engines import conflict_decision as engine


def body():
    return dict(
        id="7", tenant_id="1", epoch=1, version=2, status="approved", projection=True
    )


def arguments(source, *, outcome="completed", changes=None):
    def record(row, status):
        return dict(
            occurrence_id=row.occurrence_id,
            request_id=row.messages[0].core.id,
            response_id=row.messages[1].core.id,
            outcome=status,
        )

    doc = dict(
        schema_version="exclusive-projection-context.v1",
        case=source.case.case,
        blob_id=source.receipt.blob_id,
        receipt_id=source.receipt.id,
        origin="https://api.invalid",
        path="/tenants/1/orders/7",
        tenant="1",
        resource_id="7",
        policy_version="fixture-v1",
        profile_semantic_id=conflict_fixture_profile_id(),
        policy="exclusive_outcomes_per_resource_epoch_base",
        projection_basis="independent_fixture_outcome_registry",
        exception_basis="no_permitted_dual_outcome",
        epoch=1,
        base_version=2,
        first=record(source.exchanges[0], "approved"),
        second=record(source.exchanges[1], outcome),
    )
    doc.update(changes or {})
    return encode(source, doc)


def encode(source, doc):
    raw = json.dumps(doc).encode()
    return dict(
        context_bytes=raw,
        accepted_context=AcceptedContext(
            case=source.case.case,
            document_digest=hashlib.sha256(raw).hexdigest(),
            authority="accepted_fixture_owner",
        ),
    )


def scenario(*, outcome="completed", second=None, changes=None, **options):
    source, *_ = fixture(
        [body(), body() | {"status": outcome} | (second or {})],
        registration="synthetic-conflict-decision",
        **options,
    )
    return source, arguments(source, outcome=outcome, changes=changes)


def assessment(result, **changes):
    return ConflictAssessment(
        **(
            dict(
                claim_id=result.claim_id,
                evidence_ids=result.case.claims[0].evidence_ids,
                analyst="fixture-reviewer",
                at=datetime(2026, 1, 1, tzinfo=timezone.utc),
                policy_version="fixture-v1",
                rationale="Reviewed synthetic policy and projections.",
                verified_impact="violation_of_attested_exclusive_projection_policy",
                alternatives_reviewed="reviewed_and_excluded",
                decision="confirmed",
            )
            | changes
        )
    )


def test_end_to_end_and_offline(monkeypatch):
    def offline(*args, **kwargs):
        pytest.fail("unexpected network operation")

    monkeypatch.setattr(socket, "socket", offline)
    monkeypatch.setattr(socket, "getaddrinfo", offline)
    source, kwargs = scenario()
    before = source.case
    native = engine.analyze_concurrency
    coverage = engine.inspect_source_coverage
    calls = []
    coverages = []

    def recorded(*args, **kw):
        report = native(*args, **kw)
        calls.append(report)
        return report

    def covered(*args, **kw):
        report = coverage(*args, **kw)
        coverages.append(report)
        return report

    monkeypatch.setattr(engine, "analyze_concurrency", recorded)
    monkeypatch.setattr(engine, "inspect_source_coverage", covered)
    out = evaluate_conflicting_projections(source, **kwargs)
    assert out.diagnostic == "attested_projection_conflict"
    assert out.status == "evidence_satisfied"
    assert out.temporal_relation == "unknown"
    assert len(calls) == len(coverages) == 1
    assert calls[0].status == "complete"
    assert calls[0].temporal_relation == "unknown"
    assert len(calls[0].candidates[0].supporting) == 12
    assert coverages[0].summary.allowed == 12
    c = out.case
    assert source.case is before and not before.findings
    assert len(c.receipts) == len(c.blobs) == 2
    assert len(c.evidence) == len(c.observations) == 19
    assert len(c.claims) == len(c.findings) == 1 and not c.assessments
    assert all(o.datum.knowledge == Knowledge.OBSERVED for o in c.observations)
    assert c.claims[0].result.knowledge == Knowledge.INFERRED
    assert c.findings[0].status == "Potential Finding"
    assert c.blobs[-1].id == kwargs["accepted_context"].document_digest
    assert c.evidence[-1].occurrence_id not in {
        r.occurrence_id for r in source.exchanges
    }
    assert ResearchCase(**dict(c)) == c
    approved = assess_conflicting_projections(
        source, assessment=assessment(out), **kwargs
    )
    assert len(calls) == len(coverages) == 2
    assert approved.diagnostic == "analyst_confirmed"
    assert approved.temporal_relation == "unknown"
    assert len(approved.case.findings) == len(approved.case.assessments) == 1
    assert approved.case.findings[0].status == "Confirmed Vulnerability"
    assert approved.case.findings[0].id == c.findings[0].id
    assert c.findings[0].status == "Potential Finding"
    assert ResearchCase(**dict(approved.case)) == approved.case
    safe = approved.model_dump_json() + repr(approved)
    for value in (
        "approved",
        "completed",
        "api.invalid",
        "fixture-reviewer",
        "fixture-v1",
        source.receipt.id,
    ):
        assert value not in safe


def test_consistency_requires_positive_coverage(monkeypatch):
    source, kwargs = scenario(outcome="approved")
    out = evaluate_conflicting_projections(source, **kwargs)
    assert out.status == "refuted"
    assert out.diagnostic == "attested_projection_consistent"
    assert out.case is None and out.claim_id is None
    original = engine.inspect_source_coverage

    def partial(*args, **kw):
        return original(*args, **kw).model_copy(update={"status": "partial"})

    monkeypatch.setattr(engine, "inspect_source_coverage", partial)
    out = evaluate_conflicting_projections(source, **kwargs)
    assert out.status == "inconclusive" and out.diagnostic == "coverage_missing"


@pytest.mark.parametrize(
    "changes",
    [
        {"tenant": "2"},
        {"resource_id": "8"},
        {"origin": "https://other.invalid"},
        {"path": "/orders/8"},
        {"profile_semantic_id": "0" * 64},
        {"policy_version": "unknown"},
        {"policy": "unknown"},
        {"projection_basis": "unknown"},
        {"exception_basis": "unknown"},
        {"epoch": 2},
        {"base_version": 3},
        {"epoch": True},
        {"receipt_id": "0" * 64},
        {"blob_id": "0" * 64},
        {"case": "different"},
    ],
)
def test_context_mismatch(changes):
    source, kwargs = scenario(changes=changes)
    out = evaluate_conflicting_projections(source, **kwargs)
    assert out.status == "inconclusive" and out.case is None


@pytest.mark.parametrize(
    "changes",
    [
        {"occurrence_id": "0" * 64},
        {"request_id": "0" * 64},
        {"response_id": "0" * 64},
        {"outcome": "approved"},
        {"outcome": "unknown"},
    ],
)
def test_member_mismatch(changes):
    source, kwargs = scenario()
    doc = json.loads(kwargs["context_bytes"])
    doc["second"].update(changes)
    out = evaluate_conflicting_projections(source, **encode(source, doc))
    assert out.status == "inconclusive" and out.case is None


@pytest.mark.parametrize(
    "second",
    [
        {"id": "8"},
        {"tenant_id": "2"},
        {"epoch": 2},
        {"version": 3},
        {"status": "approved"},
        {"status": "pending"},
        {"status": "private-synthetic-value"},
        {"projection": False},
        {"projection": None},
        {"projection": 1},
        {"epoch": True},
    ],
)
def test_observed_value_mismatch(second):
    source, kwargs = scenario(second=second)
    out = evaluate_conflicting_projections(source, **kwargs)
    assert out.status == "inconclusive" and out.case is None


@pytest.mark.parametrize(
    "options",
    [
        {"origins": ["api.invalid", "other.invalid"]},
        {"tenants": ["1", "2"]},
        {"resources": ["7", "8"]},
        {"method": "GET"},
    ],
)
def test_request_scope_mismatch(options):
    source, kwargs = scenario(**options)
    out = evaluate_conflicting_projections(source, **kwargs)
    assert out.status == "inconclusive" and out.case is None


@pytest.mark.parametrize(
    "mode",
    [
        "digest",
        "authority",
        "duplicate_document",
        "oversize",
        "partial",
        "prior_context",
        "one_exchange",
        "three_exchanges",
        "limit",
    ],
)
def test_input_gate(mode, monkeypatch):
    source, kwargs = scenario()
    if mode == "digest":
        kwargs["accepted_context"] = kwargs["accepted_context"].model_copy(
            update={"document_digest": "0" * 64}
        )
    elif mode == "authority":
        kwargs["accepted_context"] = kwargs["accepted_context"].model_copy(
            update={"authority": "unverified"}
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
    elif mode == "one_exchange":
        source, *_ = fixture([body()])
    elif mode == "three_exchanges":
        source, *_ = fixture([body(), body() | {"status": "completed"}, body()])
    else:
        source = source.model_copy(update={"exchanges": source.exchanges * 501})

    def forbidden(*args, **kw):
        pytest.fail("invalid input reached coverage or native evaluation")

    monkeypatch.setattr(engine, "inspect_source_coverage", forbidden)
    monkeypatch.setattr(engine, "analyze_concurrency", forbidden)
    out = evaluate_conflicting_projections(source, **kwargs)
    assert out.status == "inconclusive" and out.case is None


@pytest.mark.parametrize(
    "mode",
    [
        "partial",
        "suppressed",
        "unserved",
        "binding",
        "role_slot",
        "complete",
        "proof_flag",
        "duplicate",
    ],
)
def test_coverage_gate(mode, monkeypatch):
    source, kwargs = scenario()
    original = engine.inspect_source_coverage

    def changed(*args, **kw):
        c = original(*args, **kw)
        if mode == "partial":
            return c.model_copy(update={"status": "partial"})
        if mode in ("suppressed", "unserved"):
            updates = (
                {"suppressed_records": 1} if mode == "suppressed" else {"unserved": 1}
            )
            return c.model_copy(
                update={"summary": c.summary.model_copy(update=updates)}
            )
        rec = c.records[0]
        if mode == "binding":
            update = {
                "binding": rec.binding.model_copy(update={"receipt_id": "0" * 64})
            }
        elif mode == "role_slot":
            update = {"request_slot": 1}
        elif mode == "complete":
            update = {"complete": False}
        elif mode == "proof_flag":
            update = {"proof": rec.proof.model_copy(update={"locator_unique": False})}
        else:
            return c.model_copy(update={"records": (c.records[1], *c.records[1:])})
        return c.model_copy(
            update={"records": (rec.model_copy(update=update), *c.records[1:])}
        )

    def forbidden(*args, **kw):
        pytest.fail("incomplete coverage reached native evaluation")

    monkeypatch.setattr(engine, "inspect_source_coverage", changed)
    monkeypatch.setattr(engine, "analyze_concurrency", forbidden)
    out = evaluate_conflicting_projections(source, **kwargs)
    assert out.status == "inconclusive" and out.case is None


@pytest.mark.parametrize(
    "mode",
    [
        "partial",
        "failed",
        "exhausted",
        "indeterminate",
        "temporal",
        "candidate_id",
        "candidate_kind",
        "candidate_temporal",
        "role",
        "binding",
        "observation",
        "request",
        "support_order",
        "no_candidate",
        "extra_candidate",
        "consistent",
    ],
)
def test_native_proof_gate(mode, monkeypatch):
    source, kwargs = scenario()
    original = engine.analyze_concurrency

    def changed(*args, **kw):
        r = original(*args, **kw)
        assert len(r.candidates) == 1
        candidate = r.candidates[0]
        if mode in (
            "partial",
            "failed",
            "exhausted",
            "indeterminate",
            "temporal",
            "no_candidate",
            "extra_candidate",
            "consistent",
        ):
            update = {
                "partial": {"status": "partial"},
                "failed": {"status": "failed"},
                "exhausted": {"exhausted": ("evidence",)},
                "indeterminate": {"indeterminate": 1},
                "temporal": {"temporal_relation": "overlap"},
                "no_candidate": {"candidates": ()},
                "extra_candidate": {"candidates": r.candidates * 2},
                "consistent": {"consistent": 1},
            }[mode]
            return r.model_copy(update=update)
        if mode in (
            "candidate_id",
            "candidate_kind",
            "candidate_temporal",
            "support_order",
        ):
            update = {
                "candidate_id": {"id": "0" * 64},
                "candidate_kind": {"kind": "race"},
                "candidate_temporal": {"temporal_relation": "overlap"},
                "support_order": {"supporting": candidate.supporting[::-1]},
            }[mode]
        else:
            index = 2 if mode == "observation" else 0
            e = candidate.supporting[index]
            if mode == "role":
                change = {"role": "tenant"}
            elif mode == "request":
                change = {"request_message_id": "0" * 64}
            elif mode == "observation":
                change = {
                    "proof": e.proof.model_copy(
                        update={"observation_kind": "requested_state"}
                    )
                }
            else:
                change = {
                    "proof": e.proof.model_copy(
                        update={
                            "binding": e.proof.binding.model_copy(
                                update={"receipt_id": "0" * 64}
                            )
                        }
                    )
                }
            support = list(candidate.supporting)
            support[index] = e.model_copy(update=change)
            update = {"supporting": tuple(support)}
        return r.model_copy(
            update={"candidates": (candidate.model_copy(update=update),)}
        )

    monkeypatch.setattr(engine, "analyze_concurrency", changed)
    out = evaluate_conflicting_projections(source, **kwargs)
    assert out.status == "inconclusive" and out.case is None


@pytest.mark.parametrize(
    "mode", ["claim", "evidence", "policy", "impact", "decision", "alternatives"]
)
def test_assessment_gate(mode):
    source, kwargs = scenario()
    out = evaluate_conflicting_projections(source, **kwargs)
    review = assessment(out)
    changes = {
        "claim": {"claim_id": "0" * 64},
        "evidence": {"evidence_ids": ("0" * 64,) * 19},
        "policy": {"policy_version": "other"},
        "impact": {"verified_impact": "other"},
        "decision": {"decision": "potential"},
        "alternatives": {"alternatives_reviewed": "unknown"},
    }
    result = assess_conflicting_projections(
        source, assessment=review.model_copy(update=changes[mode]), **kwargs
    )
    assert result.status == "inconclusive" and result.case is None
    assert result.diagnostic == "assessment_mismatch"


def test_reimport_stability():
    a, first = scenario()
    b, second = scenario()
    assert a is not b and a.receipt == b.receipt
    assert first["context_bytes"] == second["context_bytes"]
    out = evaluate_conflicting_projections(a, **first)
    again = evaluate_conflicting_projections(b, **second)
    assert out.status == again.status == "evidence_satisfied"
    assert out.case == again.case


@pytest.mark.parametrize(
    "mode", ["duplicate", "malformed", "absent", "missing", "status"]
)
def test_actual_har_representation_controls(mode):
    from test_coverage_sources import imported
    from test_sensitive_data import entry

    items = []
    for i, status in enumerate(("approved", "completed")):
        data = body() | {"status": status}
        if i and mode == "missing":
            del data["projection"]
        obj = entry(
            url="https://api.invalid/tenants/1/orders/7",
            response_body=json.dumps(data),
            response_status=403 if i and mode == "status" else 200,
        )
        obj["request"]["method"] = "PATCH"
        obj["startedDateTime"] = f"2026-01-01T00:00:0{i}.000000Z"
        if i:
            c = obj["response"]["content"]
            if mode == "duplicate":
                c["text"] = c["text"][:-1] + ', "projection":true}'
                c["size"] = len(c["text"].encode())
            elif mode == "malformed":
                c["text"] = '{"status":'
                c["size"] = len(c["text"].encode())
            elif mode == "absent":
                del c["text"]
        items.append(obj)
    source = imported(items)
    out = evaluate_conflicting_projections(source, **arguments(source))
    assert out.status == "inconclusive" and out.case is None
