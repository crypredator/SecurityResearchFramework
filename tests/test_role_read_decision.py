"""Labelled synthetic policy controls; no real endpoints or credentials."""

import json
import socket

import pytest
from test_evidence_decision import action, arguments, scenario

from srf.core.validation import ResearchCase
from srf.engines import (
    assess_owner_only_read,
    assess_privileged_read,
    assess_protected_field_read,
    evaluate_owner_only_read,
    evaluate_privileged_read,
    evaluate_protected_field_read,
)

RULES = (
    (
        evaluate_privileged_read,
        assess_privileged_read,
        "I02.privileged-read.v1",
        "role_only_operation_read",
        "allowed_role_only",
    ),
    (
        evaluate_protected_field_read,
        assess_protected_field_read,
        "I03.protected-field-read.v1",
        "role_only_field_read",
        "both_declared_roles",
    ),
)


def role_context(rule, body=None, **changes):
    source, kwargs = scenario(body)
    doc = json.loads(kwargs["context_bytes"])
    del doc["owner"]
    doc.update(
        schema_version="role-restricted-read.v1",
        policy=rule[3],
        effective_role="fixture-member",
        allowed_role="fixture-admin",
        denied_role="fixture-member",
        authenticated=True,
        single_effective_role=True,
        operation_policy=rule[4],
    )
    doc.update(changes)
    return source, arguments(source, kwargs["requests"], kwargs["policy"], doc)


@pytest.mark.parametrize("rule", RULES)
def test_role_read_evidence_and_assessment(rule, monkeypatch):
    def offline(*args, **kwargs):
        pytest.fail("unexpected network operation")

    monkeypatch.setattr(socket, "socket", offline)
    monkeypatch.setattr(socket, "getaddrinfo", offline)
    source, kwargs = role_context(rule)
    evaluate, assess, rule_id, _, _ = rule
    out = evaluate(source, **kwargs)
    assert out.rule == rule_id
    assert out.status == "evidence_satisfied"
    assert out.diagnostic == "protected_state_disclosed"
    assert not source.case.findings
    c = out.case
    assert len(c.evidence) == len(c.observations) == 4
    assert len(c.blobs) == len(c.receipts) == 2
    assert len(c.findings) == len(c.claims) == 1
    assert c.findings[0].status == "Potential Finding"
    assert not c.assessments
    assert ResearchCase(**dict(c)) == c
    assert evaluate(source, **kwargs).case == c
    confirmed = assess(source, assessment=action(out), **kwargs)
    assert confirmed.rule == rule_id
    assert confirmed.diagnostic == "analyst_confirmed"
    assert len(confirmed.case.findings) == len(confirmed.case.assessments) == 1
    assert confirmed.case.findings[0].id == c.findings[0].id
    assert confirmed.case.findings[0].status == "Confirmed Vulnerability"
    assert ResearchCase(**dict(confirmed.case)) == confirmed.case
    assert c.findings[0].status == "Potential Finding"
    for marker in (
        "fixture-member",
        "fixture-admin",
        "approved",
        "api.invalid",
        "fixture-account",
        "fixture-reviewer",
        source.receipt.id,
    ):
        assert marker not in confirmed.model_dump_json() + repr(confirmed)


@pytest.mark.parametrize("rule", RULES)
def test_authorized_role_control(rule):
    source, kwargs = role_context(rule, effective_role="fixture-admin")
    out = rule[0](source, **kwargs)
    assert out.rule == rule[2] and out.status == "refuted"
    assert out.diagnostic == "role_authorized" and out.case is None


@pytest.mark.parametrize("rule", RULES)
@pytest.mark.parametrize(
    "changes",
    [
        {"effective_role": "unknown"},
        {"effective_role": "unlisted-role"},
        {"denied_role": "fixture-admin"},
        {"denied_role": "unknown", "effective_role": "unknown"},
        {"authenticated": False},
        {"authenticated": 1},
        {"single_effective_role": False},
        {"single_effective_role": 1},
        {"delegation": "present"},
        {"delegation": "unknown"},
        {"resource_tenant": "wrong-tenant"},
        {"subject_tenant": "wrong-tenant"},
        {"origin": "https://other.invalid"},
        {"receipt_id": "0" * 64},
        {"response_id": "0" * 64},
        {"protected_value": "completed"},
        {"resource_id": 7},
    ],
)
def test_role_context_fail_closed(rule, changes):
    source, kwargs = role_context(rule, **changes)
    out = rule[0](source, **kwargs)
    assert out.rule == rule[2]
    assert out.status == "inconclusive" and out.case is None


@pytest.mark.parametrize("rule", RULES)
@pytest.mark.parametrize(
    "body",
    [
        {"id": "7"},
        {"id": "7", "status": "completed"},
        {"id": "8", "status": "approved"},
        {"id": "7", "status": None},
    ],
)
def test_role_requires_matching_delivery(rule, body):
    source, kwargs = role_context(rule, body)
    assert rule[0](source, **kwargs).status == "inconclusive"


@pytest.mark.parametrize("rule", RULES)
def test_wrong_operation_policy(rule):
    other = RULES[1] if rule is RULES[0] else RULES[0]
    source, kwargs = role_context(rule, operation_policy=other[4])
    assert rule[0](source, **kwargs).status == "inconclusive"


def test_rule_namespaces_and_cross_policy_rejected():
    operation, field = RULES
    source, op_kwargs = role_context(operation)
    _, field_kwargs = role_context(field)
    op = evaluate_privileged_read(source, **op_kwargs)
    f = evaluate_protected_field_read(source, **field_kwargs)
    assert op.status == f.status == "evidence_satisfied"
    assert op.claim_id != f.claim_id
    assert op.case.findings[0].id != f.case.findings[0].id
    assert evaluate_privileged_read(source, **field_kwargs).status == "inconclusive"
    assert evaluate_protected_field_read(source, **op_kwargs).status == "inconclusive"
    assert evaluate_owner_only_read(source, **op_kwargs).status == "inconclusive"
    assert (
        assess_protected_field_read(
            source, assessment=action(op), **field_kwargs
        ).diagnostic
        == "assessment_mismatch"
    )
    assert (
        assess_owner_only_read(source, assessment=action(op), **op_kwargs).status
        == "inconclusive"
    )


@pytest.mark.parametrize("rule", RULES)
def test_role_requires_live_coverage_and_exact_assessment(rule):
    source, kwargs = role_context(rule)
    result = rule[0](source, **kwargs)
    assert result.status == "evidence_satisfied"
    assert (
        rule[1](
            source, assessment=action(result, policy_version="wrong"), **kwargs
        ).diagnostic
        == "assessment_mismatch"
    )
    bad = dict(kwargs, policy=kwargs["policy"].model_copy(update={"mappings": ()}))
    assert rule[1](source, assessment=action(result), **bad).status == "inconclusive"


@pytest.mark.parametrize("rule", RULES)
def test_role_does_not_promote_partial_capture(rule):
    source, kwargs = role_context(rule)
    source = source.model_copy(
        update={
            "status": "partial",
            "run": source.run.model_copy(update={"status": "partial"}),
        }
    )
    out = rule[0](source, **kwargs)
    assert out.status == "inconclusive" and out.case is None


@pytest.mark.parametrize("rule", RULES)
@pytest.mark.parametrize(
    "changes",
    [
        {"effective_subject": "unknown"},
        {
            "tenant": "unknown",
            "subject_tenant": "unknown",
            "resource_tenant": "unknown",
        },
        {"policy_version": "unknown"},
    ],
)
def test_unknown_context_never_becomes_role_violation(rule, changes):
    source, kwargs = role_context(rule, **changes)
    out = rule[0](source, **kwargs)
    assert out.status == "inconclusive" and out.case is None


def test_owner_only_identity_is_compatible_with_published_namespace():
    from srf.core.models import identity

    source, kwargs = scenario()
    out = evaluate_owner_only_read(source, **kwargs)
    doc = json.loads(kwargs["context_bytes"])
    context = out.case.occurrences[-1]
    anchor = identity(
        "owner-read.v1", doc["receipt_id"], doc["occurrence_id"], context.id, 0, 1
    )
    assert out.claim_id == identity("owner-read.claim.v1", anchor)
    assert out.case.findings[0].id == identity("owner-read.potential.v1", anchor)


@pytest.mark.parametrize(
    "changes", [{"owner": "unknown"}, {"effective_subject": "unknown"}]
)
def test_unknown_owner_context_never_becomes_violation(changes):
    source, kwargs = scenario(**changes)
    out = evaluate_owner_only_read(source, **kwargs)
    assert out.status == "inconclusive" and out.case is None
