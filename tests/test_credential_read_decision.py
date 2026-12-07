"""Synthetic redacted credential evidence; never contact a service."""

import json
import socket

import pytest
from test_evidence_decision import action, arguments
from test_sensitive_data import entry, imported

from srf.analyzers import (
    CoverageRequest,
    PrivacyPolicyV1,
    SensitiveOptions,
    SourceLocator,
    SourceMapping,
    analyze_sensitive_data,
)
from srf.core.validation import ResearchCase
from srf.engines import (
    assess_restricted_credential_read,
    evaluate_restricted_credential_read,
)
from srf.engines import evidence_decision as engine

MARKER = "SYNTHETIC_PRIVATE_MARKER"
RULE = "D01.restricted-credential-read.v1"


def credential_case(body=None, status=200, **changes):
    if body is None:
        body = json.dumps({"id": "7", "authorization": "Bearer " + MARKER})
    obj = entry(
        url="https://api.invalid/tenants/1/orders/7",
        response_body=body,
        response_status=status,
    )
    obj["request"]["method"] = "GET"
    source = imported([obj])
    row = source.exchanges[0]
    native = analyze_sensitive_data(
        source,
        options=SensitiveOptions(
            max_exchanges=1000, max_total_evidence=2048, max_diagnostics=64
        ),
    )
    matches = [
        e
        for e in native.evidence
        if e.direction == "response"
        and e.json_pointer == "/authorization"
        and e.detector_code == "bearer_credential"
    ]
    match = matches[0] if matches else None
    doc = dict(
        schema_version="restricted-credential-read.v1",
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
        excluded_subject="fixture-account-b",
        delegation="absent",
        policy="owner_only_credential_read",
        operation_policy="both_declared_subjects",
        policy_version="fixture-v1",
        resource_field="id",
        resource_id="7",
        classification="attested_nonplaceholder_restricted_fixture_credential",
        protected_field="authorization",
        sensitive_evidence_id=match.id if match else "0" * 64,
        sensitive_ordinal=match.ordinal if match else 2000,
        detector_version="1",
        ruleset_version="1",
    )
    doc.update(changes)
    request = CoverageRequest(
        mapping_ref=0,
        usage="resource_identity_comparison",
        locator=SourceLocator(
            occurrence_id=row.occurrence_id,
            message_id=row.messages[1].core.id,
            direction="response",
            slot=1,
            kind="response_json_member",
            ordinal=0,
        ),
    )
    policy = PrivacyPolicyV1(
        mappings=(
            SourceMapping(
                name="id",
                kind="response_json_member",
                operand="string",
                usage="resource_identity_comparison",
            ),
        ),
    )
    return source, arguments(source, (request,), policy, doc), native


def test_restricted_credential_end_to_end(monkeypatch):
    source, kwargs, native = credential_case()
    original = engine.SourceResolver.resolve
    names = []
    calls = []

    def resolve(self, locator, name):
        names.append(name)
        assert name == "id", "credential extracted as an operand"
        return original(self, locator, name)

    def fresh_analysis(*args, **kw):
        assert args[0] is source
        calls.append(kw["options"])
        return analyze_sensitive_data(*args, **kw)

    def offline(*args, **kwargs):
        pytest.fail("unexpected network operation")

    monkeypatch.setattr(engine.SourceResolver, "resolve", resolve)
    monkeypatch.setattr(engine, "analyze_sensitive_data", fresh_analysis)
    monkeypatch.setattr(socket, "socket", offline)
    monkeypatch.setattr(socket, "getaddrinfo", offline)
    out = evaluate_restricted_credential_read(source, **kwargs)
    assert out.rule == RULE
    assert out.status == "evidence_satisfied"
    assert out.diagnostic == "restricted_credential_disclosed"
    assert len(calls) == 1 and names and set(names) == {"id"}
    assert calls[0].max_total_evidence == 2048
    c = out.case
    assert len(c.blobs) == len(c.receipts) == 2
    assert len(c.evidence) == len(c.observations) == 4
    assert len(c.claims) == len(c.findings) == 1
    assert c.evidence[2].representation == "redacted"
    assert "sensitive[" in c.evidence[2].selector
    assert any(e.id in c.evidence[2].transformations[-1] for e in native.evidence)
    assert c.findings[0].status == "Potential Finding"
    assert not c.assessments and not source.case.findings
    assert ResearchCase(**dict(c)) == c
    assert MARKER not in kwargs["context_bytes"].decode()
    assert MARKER not in c.model_dump_json()
    assert MARKER not in out.model_dump_json()
    wrong = assess_restricted_credential_read(source, assessment=action(out), **kwargs)
    assert wrong.diagnostic == "assessment_mismatch"
    approved = assess_restricted_credential_read(
        source,
        assessment=action(
            out, verified_impact="disclosure_of_attested_restricted_credential"
        ),
        **kwargs,
    )
    assert approved.diagnostic == "analyst_confirmed"
    assert approved.rule == RULE
    assert len(approved.case.findings) == len(approved.case.assessments) == 1
    assert approved.case.findings[0].id == c.findings[0].id
    assert approved.case.findings[0].status == "Confirmed Vulnerability"
    assert c.findings[0].status == "Potential Finding"
    assert ResearchCase(**dict(approved.case)) == approved.case
    assert MARKER not in approved.model_dump_json() + repr(approved)
    assert set(names) == {"id"}
    again = evaluate_restricted_credential_read(source, **kwargs)
    assert again.case == c


def test_authorized_credential_control():
    source, kwargs, _ = credential_case(effective_subject="fixture-account-a")
    out = evaluate_restricted_credential_read(source, **kwargs)
    assert out.rule == RULE and out.status == "refuted"
    assert out.case is None


@pytest.mark.parametrize(
    "changes",
    [
        {"effective_subject": "unlisted"},
        {"excluded_subject": "fixture-account-a"},
        {"excluded_subject": "unknown", "effective_subject": "unknown"},
        {"delegation": "present"},
        {"delegation": "unknown"},
        {"subject_tenant": "wrong"},
        {"resource_tenant": "wrong"},
        {"origin": "https://other.invalid"},
        {"receipt_id": "0" * 64},
        {"response_id": "0" * 64},
        {"resource_id": "8"},
        {"resource_id": 7},
        {"operation_policy": "unknown"},
        {"classification": "pattern_only"},
        {"detector_version": "2"},
        {"ruleset_version": "2"},
        {"sensitive_evidence_id": "0" * 64},
        {"sensitive_ordinal": 1000},
        {"protected_field": "password"},
    ],
)
def test_credential_context_negative_controls(changes):
    source, kwargs, _ = credential_case(**changes)
    out = evaluate_restricted_credential_read(source, **kwargs)
    assert out.rule == RULE and out.status == "inconclusive"
    assert out.case is None


@pytest.mark.parametrize(
    "body,status",
    [
        ('{"id":"7"}', 200),
        ('{"id":"7","authorization":""}', 200),
        ('{"id":"7","authorization":false}', 200),
        ('{"id":"7","authorization":"not a credential"}', 200),
        (json.dumps({"id": "7", "nested": {"authorization": "Bearer " + MARKER}}), 200),
        (json.dumps({"id": "7", "authorization": ["Bearer " + MARKER]}), 200),
        (
            json.dumps(
                {
                    "id": "7",
                    "authorization": "Bearer "
                    + MARKER
                    + " Bearer OTHER_SYNTHETIC_MARKER",
                }
            ),
            200,
        ),
        (
            '{"id":"7","authorization":"Bearer '
            + MARKER
            + '","authorization":"Bearer '
            + MARKER
            + '"}',
            200,
        ),
        ('{"id":"7","authorization":', 200),
        (json.dumps({"id": "7", "authorization": "Bearer " + MARKER}), 403),
        (json.dumps({"id": "7", "authorization": "Bearer " + MARKER}), 206),
    ],
)
def test_credential_native_delivery_controls(body, status):
    source, kwargs, _ = credential_case(body, status)
    out = evaluate_restricted_credential_read(source, **kwargs)
    assert out.status == "inconclusive" and out.case is None


@pytest.mark.parametrize(
    "mode", ["receipt", "version", "partial", "duplicate", "redaction"]
)
def test_sensitive_proof_mismatch_abstains(mode, monkeypatch):
    source, kwargs, native = credential_case()
    updates = {
        "receipt": {"source_receipt_id": "0" * 64},
        "version": {"ruleset_version": "2"},
        "partial": {"status": "partial"},
        "duplicate": {
            "evidence": native.evidence * 2,
            "summary": native.summary.model_copy(
                update={"evidence_count": len(native.evidence) * 2}
            ),
        },
        "redaction": {
            "evidence": tuple(
                e.model_copy(update={"redaction": "not-redacted"})
                for e in native.evidence
            ),
        },
    }
    monkeypatch.setattr(
        engine,
        "analyze_sensitive_data",
        lambda *a, **k: native.model_copy(update=updates[mode]),
    )
    out = evaluate_restricted_credential_read(source, **kwargs)
    assert out.status == "inconclusive"
    assert out.diagnostic == "sensitive_evidence_unproven"
    assert out.case is None


def test_no_credential_scan_on_failed_resource_binding(monkeypatch):
    source, kwargs, _ = credential_case(resource_id="wrong")

    def forbidden(*args, **kwargs):
        pytest.fail("sensitive scan dispatched with wrong resource")

    monkeypatch.setattr(engine, "analyze_sensitive_data", forbidden)
    assert (
        evaluate_restricted_credential_read(source, **kwargs).status == "inconclusive"
    )


def test_reject_extra_secret_operand(monkeypatch):
    source, kwargs, _ = credential_case()
    request = kwargs["requests"][0]
    kwargs["requests"] = (request, request)

    def forbidden(*args, **kwargs):
        pytest.fail("sensitive scan dispatched with invalid requests")

    monkeypatch.setattr(engine, "analyze_sensitive_data", forbidden)
    out = evaluate_restricted_credential_read(source, **kwargs)
    assert out.diagnostic == "invalid_config" and out.case is None


@pytest.mark.parametrize("mode", ["summary", "identity"])
def test_redacted_proof_summary_and_identity_checks(mode, monkeypatch):
    source, kwargs, native = credential_case()
    if mode == "summary":
        altered = native.model_copy(
            update={
                "summary": native.summary.model_copy(update={"processed_exchanges": 0})
            }
        )
    else:
        doc = json.loads(kwargs["context_bytes"])
        doc["sensitive_evidence_id"] = "0" * 64
        kwargs = arguments(source, kwargs["requests"], kwargs["policy"], doc)
        altered = native.model_copy(
            update={
                "evidence": tuple(
                    e.model_copy(update={"id": "0" * 64})
                    if e.detector_code == "bearer_credential"
                    else e
                    for e in native.evidence
                )
            }
        )
    monkeypatch.setattr(engine, "analyze_sensitive_data", lambda *a, **k: altered)
    out = evaluate_restricted_credential_read(source, **kwargs)
    assert out.diagnostic == "sensitive_evidence_unproven" and out.case is None
