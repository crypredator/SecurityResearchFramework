"""Offline synthetic registry and native proof controls."""

import hashlib
import json
import socket
from datetime import datetime, timezone

import pytest
from test_idempotency_attempts import attempt_fixture, capture_fixture

from srf.core.models import Knowledge
from srf.core.validation import ResearchCase
from srf.engines import (
    AcceptedContext,
    IdempotencyAssessment,
    assess_idempotency_records,
    evaluate_idempotency_records,
    idempotency_fixture_profile_id,
)
from srf.engines import idempotency_decision as engine


def attempts(expected_count=2, **changes):
    return [
        attempt_fixture(count=expected_count),
        attempt_fixture(
            **(
                dict(
                    attempt="attempt-two",
                    effect="effect-two" if expected_count == 2 else "effect-one",
                    admission=1020,
                    count=expected_count,
                )
                | changes
            )
        ),
    ]


def arguments(source, *, count=2, changes=None):
    rows = source.exchanges

    def record(row, attempt, effect, tick):
        return dict(
            occurrence_id=row.occurrence_id,
            request_id=row.messages[0].core.id,
            response_id=row.messages[1].core.id,
            attempt_id=attempt,
            effect_id=effect,
            admission_tick=tick,
        )

    doc = dict(
        schema_version="idempotency-record-context.v1",
        case=source.case.case,
        blob_id=source.receipt.blob_id,
        receipt_id=source.receipt.id,
        origin="https://api.invalid",
        path="/tenants/1/orders/7",
        tenant="1",
        resource_id="7",
        policy_version="fixture-v1",
        profile_semantic_id=idempotency_fixture_profile_id(),
        policy="one_effect_per_key_window",
        record_basis="independent_fixture_final_record_registry",
        window_id="window-one",
        clock_id="clock-one",
        window_start=1000,
        quantity=2,
        effect_count=count,
        first=record(rows[0], "attempt-one", "effect-one", 1010),
        second=record(
            rows[1], "attempt-two", "effect-two" if count == 2 else "effect-one", 1020
        ),
    )
    if changes:
        doc.update(changes)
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


def scenario(count=2, second=None, changes=None):
    source, *_ = capture_fixture(
        attempts(count, **(second or {})), registration="synthetic-idempotency-decision"
    )
    return source, arguments(source, count=count, changes=changes)


def assessment(result, **changes):
    return IdempotencyAssessment(
        **(
            dict(
                claim_id=result.claim_id,
                evidence_ids=result.case.claims[0].evidence_ids,
                analyst="fixture-reviewer",
                at=datetime(2026, 1, 1, tzinfo=timezone.utc),
                policy_version="fixture-v1",
                rationale="Reviewed independent fixture registry and policy.",
                verified_impact="violation_of_attested_one_effect_policy",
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
    native = engine.analyze_idempotency
    calls = []

    def recorded(*args, **kw):
        report = native(*args, **kw)
        calls.append(report)
        return report

    monkeypatch.setattr(engine, "analyze_idempotency", recorded)
    original_resolver = engine.SourceResolver

    class NonKeyResolver(original_resolver):
        def resolve(self, loc, name):
            assert name != "Idempotency-Key"
            return super().resolve(loc, name)

    monkeypatch.setattr(engine, "SourceResolver", NonKeyResolver)
    out = evaluate_idempotency_records(source, **kwargs)
    assert out.diagnostic == "attested_effect_violation"
    assert out.status == "evidence_satisfied"
    assert len(calls) == 1
    assert calls[0].status == "partial"
    assert [d.code for d in calls[0].diagnostics] == ["upstream_partial"]
    assert calls[0].coverage.status == "complete"
    c = out.case
    assert source.case is before and not before.findings
    assert len(c.receipts) == len(c.blobs) == 2
    assert len(c.evidence) == len(c.observations) == 41
    assert len(c.claims) == len(c.findings) == 1 and not c.assessments
    assert all(o.datum.knowledge == Knowledge.OBSERVED for o in c.observations)
    assert c.claims[0].result.knowledge == Knowledge.INFERRED
    assert c.findings[0].status == "Potential Finding"
    assert c.blobs[-1].id == kwargs["accepted_context"].document_digest
    assert c.evidence[-1].occurrence_id not in {
        r.occurrence_id for r in source.exchanges
    }
    assert ResearchCase(**dict(c)) == c
    approved = assess_idempotency_records(source, assessment=assessment(out), **kwargs)
    assert len(calls) == 2
    assert approved.diagnostic == "analyst_confirmed"
    assert len(approved.case.findings) == len(approved.case.assessments) == 1
    assert approved.case.findings[0].status == "Confirmed Vulnerability"
    assert approved.case.findings[0].id == c.findings[0].id
    assert c.findings[0].status == "Potential Finding"
    assert ResearchCase(**dict(approved.case)) == approved.case
    safe = approved.model_dump_json() + repr(approved)
    for value in (
        "repeat-safe",
        "effect-one",
        "attempt-two",
        "clock-one",
        "api.invalid",
        "fixture-reviewer",
        "fixture-v1",
        source.receipt.id,
    ):
        assert value not in safe


def test_consistent_control():
    source, kwargs = scenario(count=1)
    out = evaluate_idempotency_records(source, **kwargs)
    assert out.status == "refuted"
    assert out.diagnostic == "attested_effect_consistent"
    assert out.case is None and out.claim_id is None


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
        {"record_basis": "unknown"},
        {"window_id": "other-window"},
        {"clock_id": "other-clock"},
        {"window_start": 1001},
        {"quantity": 3},
        {"effect_count": 1},
        {"effect_count": True},
        {"receipt_id": "0" * 64},
        {"blob_id": "0" * 64},
        {"case": "different"},
    ],
)
def test_context_mismatch(changes):
    source, kwargs = scenario(changes=changes)
    out = evaluate_idempotency_records(source, **kwargs)
    assert out.status == "inconclusive" and out.case is None


@pytest.mark.parametrize(
    "changes",
    [
        {"effect_id": "other-effect"},
        {"attempt_id": "other-attempt"},
        {"admission_tick": 1021},
        {"occurrence_id": "0" * 64},
        {"request_id": "0" * 64},
        {"response_id": "0" * 64},
        {"effect_id": "effect-one"},
        {"attempt_id": "attempt-one"},
        {"effect_id": "unknown"},
    ],
)
def test_record_mismatch(changes):
    source, kwargs = scenario()
    doc = json.loads(kwargs["context_bytes"])
    doc["second"].update(changes)
    out = evaluate_idempotency_records(source, **encode(source, doc))
    assert out.status == "inconclusive" and out.case is None


@pytest.mark.parametrize(
    "changes",
    [
        {"key": "different-key"},
        {"key": None},
        {"quantity": 3},
        {"attempt": "attempt-one"},
        {"echo": "wrong-attempt"},
        {"effect": "effect-one"},
        {"clock": "different-clock"},
        {"window": "other-window"},
        {"start": 999},
        {"admission": 2000},
        {"authority": False},
        {"canonical": False},
        {"reversed": True},
        {"terminal": "pending"},
        {"count": 1},
        {"count": 3},
        {"complete": False},
        {"status": 202},
        {"status": 403},
        {"status": 206},
        {"method": "GET"},
        {"resource": "8"},
        {"tenant": "2"},
        {"url": "https://other.invalid/tenants/1/orders/7"},
    ],
)
def test_native_and_attested_record_controls(changes):
    source, kwargs = scenario(second=changes)
    out = evaluate_idempotency_records(source, **kwargs)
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
        source, *_ = capture_fixture(attempts()[:1])
    elif mode == "three_exchanges":
        source, *_ = capture_fixture(
            attempts()
            + [attempt_fixture(attempt="attempt-three", effect="effect-three")]
        )
    else:
        source = source.model_copy(update={"exchanges": source.exchanges * 501})

    def forbidden(*args, **kw):
        pytest.fail("invalid input reached native analysis")

    monkeypatch.setattr(engine, "analyze_idempotency", forbidden)
    out = evaluate_idempotency_records(source, **kwargs)
    assert out.status == "inconclusive" and out.case is None


@pytest.mark.parametrize(
    "mode",
    [
        "failed",
        "partial_other",
        "partial_coverage",
        "receipt",
        "profile",
        "suppressed",
        "unserved",
        "extra_evaluation",
        "bad_window",
        "wrong_member",
        "proof_role",
        "proof_id",
        "proof_binding",
        "coverage",
        "proof_flag",
        "candidate_id",
        "candidate_support",
        "contradiction",
        "no_window",
    ],
)
def test_native_proof_gate(mode, monkeypatch):
    source, kwargs = scenario()
    native = engine.analyze_idempotency

    def modified(*args, **kw):
        r = native(*args, **kw)
        assert r.summary.candidates == 1
        candidate = r.candidates[0]
        if mode == "failed":
            return r.model_copy(update={"status": "failed"})
        if mode == "partial_other":
            return r.model_copy(
                update={
                    "diagnostics": (
                        r.diagnostics[0].model_copy(
                            update={"code": "diagnostic_limit"}
                        ),
                    )
                }
            )
        if mode in ("partial_coverage", "receipt"):
            updates = (
                {"coverage_status": "partial"}
                if mode == "partial_coverage"
                else {"source_receipt_id": "0" * 64}
            )
            return r.model_copy(
                update={"manifest": r.manifest.model_copy(update=updates)}
            )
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
        if mode == "unserved":
            return r.model_copy(
                update={
                    "foundation_summary": r.foundation_summary.model_copy(
                        update={"unserved": 1}
                    )
                }
            )
        if mode == "extra_evaluation":
            return r.model_copy(update={"evaluations": r.evaluations * 2})
        if mode == "no_window":
            return r.model_copy(update={"window_proofs": ()})
        if mode in ("coverage", "proof_flag"):
            coverage = r.coverage
            rec = coverage.records[0]
            update = (
                {"complete": False}
                if mode == "coverage"
                else {"proof": rec.proof.model_copy(update={"locator_unique": False})}
            )
            records = (rec.model_copy(update=update), *coverage.records[1:])
            return r.model_copy(
                update={"coverage": coverage.model_copy(update={"records": records})}
            )
        if mode in ("candidate_id", "candidate_support", "contradiction"):
            update = {
                "candidate_id": {"id": "0" * 64},
                "candidate_support": {"supporting": candidate.supporting[:-1]},
                "contradiction": {"contradicting": (candidate.supporting[0],)},
            }[mode]
            return r.model_copy(
                update={"candidates": (candidate.model_copy(update=update),)}
            )
        window = r.window_proofs[0]
        member = window.members[0]
        if mode == "bad_window":
            window = window.model_copy(update={"ttl_ms": 999})
        elif mode == "wrong_member":
            window = window.model_copy(update={"members": (member, member)})
        else:
            e = member.evidence[0]
            if mode == "proof_role":
                update = {"role": "tenant"}
            elif mode == "proof_id":
                update = {"id": "0" * 64}
            else:
                update = {
                    "operand": e.operand.model_copy(
                        update={
                            "binding": e.operand.binding.model_copy(
                                update={"mapping_ref": 1}
                            )
                        }
                    )
                }
            member = member.model_copy(
                update={"evidence": (e.model_copy(update=update), *member.evidence[1:])}
            )
            window = window.model_copy(update={"members": (member, window.members[1])})
        return r.model_copy(update={"window_proofs": (window,)})

    monkeypatch.setattr(engine, "analyze_idempotency", modified)
    out = evaluate_idempotency_records(source, **kwargs)
    assert out.status == "inconclusive" and out.case is None


@pytest.mark.parametrize(
    "mode", ["claim", "evidence", "policy", "impact", "decision", "alternatives"]
)
def test_assessment_gate(mode):
    source, kwargs = scenario()
    out = evaluate_idempotency_records(source, **kwargs)
    review = assessment(out)
    changes = {
        "claim": {"claim_id": "0" * 64},
        "evidence": {"evidence_ids": ("0" * 64,) * 41},
        "policy": {"policy_version": "other"},
        "impact": {"verified_impact": "other"},
        "decision": {"decision": "potential"},
        "alternatives": {"alternatives_reviewed": "unknown"},
    }
    result = assess_idempotency_records(
        source, assessment=review.model_copy(update=changes[mode]), **kwargs
    )
    assert result.status == "inconclusive" and result.case is None
    assert result.diagnostic == "assessment_mismatch"


def test_reimport_stability():
    a, first = scenario()
    b, second = scenario()
    assert a is not b and a.receipt == b.receipt
    assert first["context_bytes"] == second["context_bytes"]
    out = evaluate_idempotency_records(a, **first)
    again = evaluate_idempotency_records(b, **second)
    assert out.status == again.status == "evidence_satisfied"
    assert out.case == again.case


@pytest.mark.parametrize(
    "mode", ["duplicate", "malformed", "absent", "request_duplicate"]
)
def test_actual_har_representation_controls(mode):
    items = attempts()
    raw = items[1][0]
    content = raw["response"]["content"]
    if mode == "duplicate":
        text = content["text"][:-1] + ', "effect_count":2}'
        content["text"] = text
        content["size"] = len(text.encode())
    elif mode == "malformed":
        content["text"] = '{"effect_id":'
        content["size"] = len(content["text"].encode())
    elif mode == "absent":
        del content["text"]
    else:
        raw["request"]["postData"]["text"] = (
            '{"quantity":2,"quantity":2,"attempt_id":"attempt-two"}'
        )
    source, *_ = capture_fixture(items, registration="synthetic-idempotency-decision")
    out = evaluate_idempotency_records(source, **arguments(source))
    assert out.status == "inconclusive" and out.case is None


@pytest.mark.parametrize("changes", [{"count": 3}, {"complete": False}])
def test_native_candidate_is_not_independent_effect_proof(changes, monkeypatch):
    items = [
        attempt_fixture(**changes),
        attempt_fixture(
            **(
                {"attempt": "attempt-two", "effect": "effect-two", "admission": 1020}
                | changes
            )
        ),
    ]
    source, *_ = capture_fixture(items, registration="synthetic-idempotency-decision")
    native = engine.analyze_idempotency
    calls = []

    def recorded(*args, **kwargs):
        result = native(*args, **kwargs)
        calls.append(result)
        return result

    monkeypatch.setattr(engine, "analyze_idempotency", recorded)
    out = evaluate_idempotency_records(source, **arguments(source))
    assert len(calls) == 1 and len(calls[0].candidates) == 1
    assert out.status == "inconclusive"
    assert out.diagnostic == "record_context_mismatch"
    assert out.case is None
