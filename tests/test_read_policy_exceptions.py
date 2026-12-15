"""Independent tests of explicit read policy applicability, not native proof."""

import hashlib
import json
from copy import deepcopy

import pytest

from scripts import benchmark_controlled_application_v12 as v12
from scripts import controlled_application_v12 as app
from scripts.benchmark_discovery_diversity_v10 import capture
from srf.engines import (
    AcceptedReadPolicy,
    ReadPolicyScenario,
    review_read_policy_exceptions,
)
from srf.knowledge import SourceReplayError


def prepared(family="owner", access="restricted", change=None):
    execution = app.execute(
        family=family, access=access, implementation="permissive", projection="complete"
    )
    host = v12.load_corpus()["host"]
    entries = execution.visible()
    if change:
        change(entries)
    raw = capture({"host": host, "entries": entries})
    source, args, report, _ = v12.discover(raw, host)
    rule, ordinals = v12.PLANS[family]
    binding = next(
        b
        for b in report.bindings
        if b.rule_id == rule and b.status == "RELATED_TARGET_ONLY"
    )
    target = source.exchanges[binding.target_position]
    p = execution.policy
    fields = entries[-1]["body"]
    resource_field, resource_id = tuple(fields.items())[ordinals[0]]
    protected_field, protected_value = tuple(fields.items())[ordinals[1]]
    base = (
        dict(kind="owner_only", owner=p.owner)
        if family == "owner"
        else dict(
            kind="role_only",
            effective_role=p.role,
            allowed_role=app.ALLOWED_ROLE,
            denied_role=app.ROLE,
            single_effective_role=True,
        )
    )
    doc = dict(
        schema_version="read-policy-exceptions.h13g1.v1",
        scope=args["acceptance"].model_dump(),
        question_id=binding.question_id,
        rule_id=rule,
        revision=binding.revision,
        descriptor_digest=binding.descriptor_digest,
        occurrence_id=target.occurrence_id,
        request_id=target.messages[0].core.id,
        response_id=target.messages[1].core.id,
        method="GET",
        url=target.messages[0].url,
        member_ordinals=list(ordinals),
        effective_subject=app.ACTOR,
        subject_tenant=app.TENANT,
        resource_tenant=p.tenant,
        policy_version="fixture-v12",
        authenticated=True,
        policy_complete=True,
        resource_field=resource_field,
        resource_id=resource_id,
        resource_numeric_domain=p.resource_numeric_domain,
        protected_field=protected_field,
        protected_scalar_type={str: "string", int: "integer", bool: "boolean"}[
            type(protected_value)
        ],
        base=base,
        exception_state="none",
        grant=None,
    )
    return (
        source,
        args
        | dict(question_id=binding.question_id, rule_id=rule, member_ordinals=ordinals),
        doc,
    )


def grant(doc, kind="delegated"):
    return doc | dict(
        exception_state="granted",
        grant=dict(
            kind=kind,
            method="GET",
            resource_field=doc["resource_field"],
            resource_id=doc["resource_id"],
            protected_field=doc["protected_field"],
            tenant=doc["resource_tenant"],
            policy_version=doc["policy_version"],
            state="active",
            valid_at_observation=True,
            grantee=doc["effective_subject"] if kind == "delegated" else None,
            grantor=doc["base"].get("owner") if kind == "delegated" else None,
        ),
    )


def scenario(args, doc, accept=True):
    raw = json.dumps(doc, sort_keys=True).encode()
    return ReadPolicyScenario(
        document_bytes=raw,
        accepted_policy=AcceptedReadPolicy(
            scope=args["acceptance"],
            document_digest=hashlib.sha256(raw).hexdigest(),
            authority="analyst_accepted_policy_description",
        )
        if accept
        else None,
    )


def invoke(source, args, *scenarios):
    return review_read_policy_exceptions(
        source, **args, scenarios=scenarios or (ReadPolicyScenario(),)
    )


@pytest.mark.parametrize(
    "family,kind",
    [("owner", "delegated"), ("operation", "public"), ("property", "public")],
)
def test_exact_policy_exception_comparison(family, kind, monkeypatch):
    monkeypatch.setattr("socket.socket", v12._offline)
    monkeypatch.setattr("socket.getaddrinfo", v12._offline)
    source, args, doc = prepared(family)
    before = source.case.model_dump()
    denied = scenario(args, doc)
    permitted = scenario(args, grant(doc, kind))
    out = invoke(source, args, denied, permitted)
    assert out.conclusion == "CONTEXT_DEPENDENT"
    assert tuple(r.status for r in out.outcomes) == ("DECLARED_DENY", "DECLARED_PERMIT")
    assert out.outcomes[0].diagnostic == "base_policy_denies"
    assert out.outcomes[1].diagnostic == kind + "_exception_permits"
    assert (
        out.question_id == args["question_id"]
        and out.member_ordinals == args["member_ordinals"]
    )
    assert (
        out.replay.normalized_projection_matched
        and out.acceptance == args["acceptance"]
    )
    assert out.target_occurrence_id == source.exchanges[-1].occurrence_id
    assert out.original_members and out.unverified_premises
    assert not any(
        (
            out.policy_truth_verified,
            out.authorization_verified,
            out.delivery_verified,
            out.native_proof_created,
            out.finding_created,
            out.dispatch_enabled,
            out.suppression_allowed,
        )
    )
    assert source.case.model_dump() == before and not source.case.findings
    assert invoke(source, args, denied).conclusion == "CONDITIONAL_DENY"
    assert invoke(source, args, permitted).conclusion == "CONDITIONAL_PERMIT"
    assert invoke(source, args, permitted, denied).conclusion == out.conclusion
    assert (
        invoke(source, args, permitted, ReadPolicyScenario()).conclusion == "UNRESOLVED"
    )
    for marker in (
        "p71",
        "p82",
        "d82",
        "/lab/",
        "fixture-v12",
        "settled",
        "manager",
        "grantor",
        "resource_field",
    ):
        assert marker not in out.model_dump_json()


@pytest.mark.parametrize(
    "field,value",
    [
        ("resource_id", "different"),
        ("resource_field", "different"),
        ("protected_field", "different"),
        ("tenant", "different"),
        ("policy_version", "different"),
        ("method", "POST"),
        ("grantee", "different"),
        ("grantor", "different"),
        ("state", "inactive"),
        ("state", "unknown"),
        ("valid_at_observation", False),
        ("valid_at_observation", None),
    ],
)
def test_bad_grant_never_falls_back_to_deny(field, value):
    source, args, doc = prepared()
    doc = grant(doc)
    doc["grant"][field] = value
    out = invoke(source, args, scenario(args, doc))
    assert out.conclusion == "UNRESOLVED" and out.outcomes[0].status == "UNRESOLVED"


@pytest.mark.parametrize(
    "field,value",
    [
        ("policy_complete", False),
        ("authenticated", False),
        ("exception_state", "unknown"),
        ("effective_subject", "unknown"),
        ("resource_tenant", "different"),
        ("response_id", "f" * 64),
        ("request_id", "f" * 64),
        ("question_id", "f" * 64),
        ("descriptor_digest", "f" * 64),
        ("revision", 999),
        ("url", "https://different.invalid/"),
        ("resource_id", "wrong"),
        ("resource_field", "wrong"),
        ("protected_field", "wrong"),
        ("protected_scalar_type", "integer"),
        ("member_ordinals", [1, 0]),
    ],
)
def test_wrong_or_incomplete_context_abstains(field, value):
    source, args, doc = prepared()
    doc[field] = value
    assert invoke(source, args, scenario(args, doc)).conclusion == "UNRESOLVED"


def test_numeric_identity_semantics_and_scalar_type():
    source, args, doc = prepared("property")
    assert (
        invoke(source, args, scenario(args, grant(doc, "public"))).conclusion
        == "CONDITIONAL_PERMIT"
    )
    for bad in ("unspecified", "quantity"):
        changed = deepcopy(doc)
        changed["resource_numeric_domain"] = bad
        assert invoke(source, args, scenario(args, changed)).conclusion == "UNRESOLVED"
    for value in (True, "91", 92):
        changed = doc | {"resource_id": value}
        assert invoke(source, args, scenario(args, changed)).conclusion == "UNRESOLVED"


def test_public_grant_does_not_accept_subject_or_grantor():
    source, args, doc = prepared("operation")
    doc = grant(doc, "public")
    for field in ("grantee", "grantor"):
        bad = deepcopy(doc)
        bad["grant"][field] = "p71"
        assert invoke(source, args, scenario(args, bad)).conclusion == "UNRESOLVED"
    assert (
        invoke(source, args, scenario(args, grant(doc, "delegated"))).conclusion
        == "UNRESOLVED"
    )


def test_base_permit_and_unknown_exception():
    source, args, doc = prepared()
    doc["base"]["owner"] = doc["effective_subject"]
    assert invoke(source, args, scenario(args, doc)).conclusion == "CONDITIONAL_PERMIT"
    doc["exception_state"] = "unknown"
    assert invoke(source, args, scenario(args, doc)).conclusion == "UNRESOLVED"


def test_missing_unaccepted_digest_duplicate_and_scope():
    source, args, doc = prepared()
    assert invoke(source, args).conclusion == "UNRESOLVED"
    assert (
        invoke(source, args, scenario(args, doc, accept=False)).conclusion
        == "UNRESOLVED"
    )
    s = scenario(args, doc)
    bad = s.model_copy(update={"document_bytes": s.document_bytes + b" "})
    assert invoke(source, args, bad).conclusion == "UNRESOLVED"
    raw = s.document_bytes.replace(
        b'"authenticated": true', b'"authenticated": false, "authenticated": true'
    )
    assert raw != s.document_bytes
    accepted = s.accepted_policy.model_copy(
        update={"document_digest": hashlib.sha256(raw).hexdigest()}
    )
    assert (
        invoke(
            source,
            args,
            ReadPolicyScenario(document_bytes=raw, accepted_policy=accepted),
        ).conclusion
        == "UNRESOLVED"
    )
    doc["scope"]["snapshot_digest"] = "f" * 64
    assert invoke(source, args, scenario(args, doc)).conclusion == "UNRESOLVED"


def test_source_replay_selection_and_scope_gate():
    source, args, doc = prepared()
    with pytest.raises(SourceReplayError):
        invoke(source, args | {"raw": args["raw"] + b" "}, scenario(args, doc))
    for overrides in (
        {"question_id": "f" * 64},
        {"rule_id": "D01.restricted-credential-read.v1"},
        {"member_ordinals": (True, 2)},
        {"member_ordinals": (0, 0)},
    ):
        with pytest.raises(ValueError, match="invalid_policy_exception_selection"):
            invoke(source, args | overrides)
    from srf.knowledge import ScopeManifest, ScopeRule, accept_import_scope

    m = ScopeManifest(
        program="test",
        source_reference="test",
        includes=(ScopeRule(scheme="https", host="outside.invalid", methods=("GET",)),),
    )
    a = accept_import_scope(m, source, analyst_accepted=True)
    with pytest.raises(ValueError):
        invoke(source, args | {"manifest": m, "acceptance": a})


def test_conflicting_application_status_is_not_read_proof():
    execution = app.execute(
        family="owner",
        access="restricted",
        implementation="permissive",
        projection="complete",
    )
    entries = execution.visible()
    entries[-1]["body"].update(ok=False, success=True)
    host = v12.load_corpus()["host"]
    source, args, report, _ = v12.discover(
        capture({"host": host, "entries": entries}), host
    )
    assert not any(
        b.status == "RELATED_TARGET_ONLY" and b.rule_id == v12.PLANS["owner"][0]
        for b in report.bindings
    )
    with pytest.raises(ValueError, match="invalid_policy_exception_selection"):
        invoke(
            source,
            args
            | dict(
                question_id="f" * 64,
                rule_id=v12.PLANS["owner"][0],
                member_ordinals=(0, 2),
            ),
        )


def test_scenario_count_and_authority_flags():
    from pydantic import ValidationError

    from srf.engines import ReadPolicyExceptionReport

    source, args, doc = prepared()
    s = scenario(args, doc)
    with pytest.raises(ValueError, match="invalid_policy_scenarios"):
        invoke(source, args, *([s] * 9))
    out = invoke(source, args, s)
    for field in (
        "policy_truth_verified",
        "authorization_verified",
        "delivery_verified",
        "native_proof_created",
        "finding_created",
        "dispatch_enabled",
        "suppression_allowed",
    ):
        for bad in (True, 0):
            with pytest.raises(ValidationError):
                ReadPolicyExceptionReport.model_validate(
                    out.model_dump() | {field: bad}
                )


@pytest.mark.parametrize(
    "flag,value", [("analyst_accepted", 1), ("authorization_verified", 0)]
)
def test_scope_acceptance_requires_exact_booleans(flag, value):
    source, args, doc = prepared()
    submitted = deepcopy(doc)
    submitted["scope"][flag] = value
    assert (
        invoke(source, args, scenario(args, submitted)).outcomes[0].diagnostic
        == "invalid_context"
    )
    s = scenario(args, doc)
    forged = s.accepted_policy.scope.model_copy(update={flag: value})
    accepted = s.accepted_policy.model_copy(update={"scope": forged})
    assert (
        invoke(source, args, s.model_copy(update={"accepted_policy": accepted}))
        .outcomes[0]
        .diagnostic
        == "invalid_context"
    )


def test_invalid_document_bounds_and_grant_consistency():
    source, args, doc = prepared()
    s = scenario(args, doc)
    for raw in (b"", b"x" * 16385, {"unexpected": "type"}):
        out = invoke(source, args, s.model_copy(update={"document_bytes": raw}))
        assert out.outcomes[0].diagnostic == "invalid_context"
    assert (
        invoke(
            source, args, scenario(args, grant(doc) | {"exception_state": "none"})
        ).conclusion
        == "UNRESOLVED"
    )
    assert (
        invoke(
            source, args, scenario(args, doc | {"exception_state": "granted"})
        ).conclusion
        == "UNRESOLVED"
    )
    assert (
        invoke(source, args, scenario(args, doc | {"extra": "not_allowed"})).conclusion
        == "UNRESOLVED"
    )


@pytest.mark.parametrize(
    "field,value",
    [
        ("effective_role", "unlisted"),
        ("single_effective_role", False),
        ("allowed_role", "reader"),
        ("denied_role", "unknown"),
    ],
)
def test_role_context_requires_complete_distinct_roles(field, value):
    source, args, doc = prepared("operation")
    doc["base"][field] = value
    assert (
        invoke(source, args, scenario(args, grant(doc, "public"))).conclusion
        == "UNRESOLVED"
    )


def test_protected_locator_cannot_be_substituted():
    source, args, doc = prepared("property")
    with pytest.raises(ValueError, match="invalid_policy_exception_selection"):
        invoke(source, args | {"member_ordinals": (1, 2)}, scenario(args, doc))


def test_policy_comparison_does_not_invoke_native_reasoning(monkeypatch):
    def forbidden(*a, **kw):
        pytest.fail("native reasoning/decision not allowed")

    monkeypatch.setattr(
        "srf.engines.question_rule_binding.reason_over_policy_premises", forbidden
    )
    source, args, doc = prepared()
    out = invoke(source, args, scenario(args, grant(doc)))
    assert out.conclusion == "CONDITIONAL_PERMIT"
    assert (
        not out.native_proof_created
        and not out.proof_sufficiency_verified
        and not out.rule_applicability_verified
    )


def test_unsupported_tenant_nested_and_business_cannot_enter_read_policy():
    base = v12.load_corpus()
    for world in (
        "tenant-faulty",
        "nested_owner-faulty",
        "workflow-faulty",
        "ledger-faulty",
    ):
        case = next(c for c in base["cases"] if c["id"] == world)
        e = v12.execute_case(case)
        source, args, report, _ = v12.discover(
            v12.capture_execution(base["host"], e), base["host"]
        )
        selected = report.bindings[0].question_id if report.bindings else "f" * 64
        with pytest.raises(ValueError, match="invalid_policy_exception_selection"):
            invoke(
                source,
                args
                | dict(
                    question_id=selected,
                    rule_id=v12.PLANS["owner"][0],
                    member_ordinals=(0, 2),
                ),
            )


def test_frozen_exception_extension_and_integrity(tmp_path, monkeypatch):
    from scripts import benchmark_policy_exceptions_v12_extension as ext

    result = ext.run()
    assert result["metrics"] == dict(
        cases=35,
        correct=35,
        conclusions={
            "CONDITIONAL_DENY": 3,
            "CONDITIONAL_PERMIT": 3,
            "CONTEXT_DEPENDENT": 3,
            "UNRESOLVED": 26,
        },
        outcomes={"DECLARED_DENY": 6, "DECLARED_PERMIT": 9, "UNRESOLVED": 26},
        fixture_context_checks=15,
        fixture_context_correct=15,
        unique_captures=3,
        hidden_pairs_equal=3,
        resolved=6,
        incorrect_resolved=0,
        native_proofs=0,
        confirmed_findings=0,
    )
    path = tmp_path / "changed.json"
    path.write_bytes(ext.CORPUS.read_bytes() + b" ")
    monkeypatch.setattr(ext, "CORPUS", path)
    with pytest.raises(ValueError, match="frozen_corpus_mismatch"):
        ext.load_corpus()
