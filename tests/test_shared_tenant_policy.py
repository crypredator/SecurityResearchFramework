"""Independent tests for the declared shared-tenant read proposition."""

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
    review_shared_tenant_policy,
)
from srf.knowledge import SourceReplayError


def prepared(access="restricted", change=None, projection="complete"):
    execution = app.execute(
        family="tenant",
        access=access,
        implementation="permissive",
        projection=projection,
    )
    entries = execution.visible()
    if change:
        change(entries)
    host = v12.load_corpus()["host"]
    source, args, report, _ = v12.discover(
        capture({"host": host, "entries": entries}), host
    )
    q = next(
        q
        for q in report.obligations.rows
        if q.family == "response_identity" and q.kind == "tenant_policy"
    )
    anchor, target = source.exchanges

    def member(e):
        return dict(
            occurrence_id=e.occurrence_id,
            request_id=e.messages[0].core.id,
            response_id=e.messages[1].core.id,
        )

    doc = dict(
        schema_version="tenant-read-policy.h13g2.v1",
        scope=args["acceptance"].model_dump(),
        question_id=q.question_id,
        anchor=member(anchor),
        target=member(target),
        method="GET",
        url=target.messages[0].url,
        protected_ordinal=1,
        protected_field="count",
        protected_scalar_type="integer",
        effective_subject=app.ACTOR,
        context_tenant=app.TENANT,
        resource_tenant=app.OTHER_TENANT,
        tenant_namespace="fixture-tenant",
        policy_version="fixture-v12",
        authenticated=True,
        policy_complete=True,
        policy="tenant_partition_members_or_explicit_share",
        source_membership=dict(
            subject=app.ACTOR,
            tenant=app.TENANT,
            state="active",
            valid_at_observation=True,
        ),
        resource_membership=dict(
            subject=app.ACTOR,
            tenant=app.OTHER_TENANT,
            state="absent",
            valid_at_observation=True,
        ),
        exception_state="none",
        grant=None,
    )
    return source, args | dict(question_id=q.question_id, protected_ordinal=1), doc


def shared(doc):
    return doc | dict(
        exception_state="granted",
        grant=dict(
            audience_tenant=doc["context_tenant"],
            grantor_tenant=doc["resource_tenant"],
            resource_tenant=doc["resource_tenant"],
            method="GET",
            url=doc["url"],
            protected_field=doc["protected_field"],
            tenant_namespace=doc["tenant_namespace"],
            policy_version=doc["policy_version"],
            state="active",
            valid_at_observation=True,
            grantor_authority_declared=True,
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
    return review_shared_tenant_policy(
        source, **args, scenarios=scenarios or (ReadPolicyScenario(),)
    )


def test_opposed_contexts_preserve_question_and_source(monkeypatch):
    monkeypatch.setattr("socket.socket", v12._offline)
    monkeypatch.setattr("socket.getaddrinfo", v12._offline)
    source, args, doc = prepared()
    before = source.case.model_dump()
    deny = scenario(args, doc)
    permit = scenario(args, shared(doc))
    out = invoke(source, args, deny, permit)
    assert out.conclusion == "CONTEXT_DEPENDENT"
    assert tuple(x.status for x in out.outcomes) == ("DECLARED_DENY", "DECLARED_PERMIT")
    assert out.outcomes[0].diagnostic == "tenant_policy_denies"
    assert out.outcomes[1].diagnostic == "sharing_grant_permits"
    assert (
        out.replay.normalized_projection_matched
        and out.acceptance == args["acceptance"]
    )
    assert out.question_id == args["question_id"] and out.protected_ordinal == 1
    assert tuple(m.occurrence_id for m in out.members) == tuple(
        e.occurrence_id for e in source.exchanges
    )
    for m, e in zip(out.members, source.exchanges, strict=True):
        assert (m.request_id, m.response_id) == tuple(x.core.id for x in e.messages)
    assert "tenant_membership_truth" in out.unverified_premises
    assert "tenant_switch_or_multiple_memberships" in out.unassessed_alternatives
    assert not any(
        (
            out.policy_truth_verified,
            out.membership_verified,
            out.authorization_verified,
            out.delivery_verified,
            out.native_proof_created,
            out.finding_created,
            out.dispatch_enabled,
            out.suppression_allowed,
        )
    )
    assert source.case.model_dump() == before and not source.case.findings
    assert invoke(source, args, deny).conclusion == "CONDITIONAL_DENY"
    assert invoke(source, args, permit).conclusion == "CONDITIONAL_PERMIT"
    assert invoke(source, args, permit, deny).conclusion == out.conclusion
    assert invoke(source, args, permit, ReadPolicyScenario()).conclusion == "UNRESOLVED"
    for marker in (
        "p71",
        "t19",
        "t23",
        "fixture-v12",
        "fixture-tenant",
        "/lab/",
        "grantor_tenant",
        "records",
    ):
        assert marker not in out.model_dump_json()


def test_multiple_membership_not_derived_from_tenant_contrast():
    source, args, doc = prepared()
    doc["resource_membership"]["state"] = "active"
    out = invoke(source, args, scenario(args, doc))
    assert out.conclusion == "CONDITIONAL_PERMIT"
    assert out.outcomes[0].diagnostic == "resource_membership_permits"
    assert not out.membership_verified
    doc["exception_state"] = "unknown"
    assert invoke(source, args, scenario(args, doc)).conclusion == "UNRESOLVED"


@pytest.mark.parametrize(
    "record,field,value",
    [
        ("source_membership", "state", "unknown"),
        ("source_membership", "state", "inactive"),
        ("source_membership", "state", "absent"),
        ("source_membership", "subject", "other"),
        ("source_membership", "tenant", "other"),
        ("source_membership", "valid_at_observation", False),
        ("resource_membership", "state", "unknown"),
        ("resource_membership", "state", "inactive"),
        ("resource_membership", "subject", "other"),
        ("resource_membership", "tenant", "other"),
        ("resource_membership", "valid_at_observation", None),
    ],
)
def test_membership_uncertainty_never_falls_back_to_permit_or_deny(
    record, field, value
):
    source, args, doc = prepared()
    doc = shared(doc)
    doc[record][field] = value
    assert invoke(source, args, scenario(args, doc)).conclusion == "UNRESOLVED"


@pytest.mark.parametrize(
    "field,value",
    [
        ("audience_tenant", "other"),
        ("grantor_tenant", "other"),
        ("resource_tenant", "other"),
        ("method", "POST"),
        ("url", "https://other.invalid/"),
        ("protected_field", "unit"),
        ("policy_version", "old"),
        ("tenant_namespace", "other"),
        ("state", "inactive"),
        ("state", "unknown"),
        ("valid_at_observation", False),
        ("valid_at_observation", None),
        ("grantor_authority_declared", False),
    ],
)
def test_bad_sharing_grant_abstains_even_if_member(field, value):
    source, args, doc = prepared()
    doc = shared(doc)
    doc["resource_membership"]["state"] = "active"
    doc["grant"][field] = value
    assert invoke(source, args, scenario(args, doc)).conclusion == "UNRESOLVED"


@pytest.mark.parametrize(
    "field,value",
    [
        ("effective_subject", "other"),
        ("context_tenant", "other"),
        ("resource_tenant", "other"),
        ("protected_field", "unit"),
        ("protected_scalar_type", "string"),
        ("protected_ordinal", 2),
        ("url", "https://other.invalid/"),
        ("authenticated", False),
        ("policy_complete", False),
        ("tenant_namespace", "unknown"),
        ("policy_version", "unknown"),
        ("exception_state", "unknown"),
    ],
)
def test_unbound_or_incomplete_context(field, value):
    source, args, doc = prepared()
    doc[field] = value
    assert invoke(source, args, scenario(args, doc)).conclusion == "UNRESOLVED"


def test_replay_and_selection():
    source, args, doc = prepared()
    with pytest.raises(SourceReplayError):
        invoke(source, args | {"raw": args["raw"] + b" "})
    for overrides in (
        {"question_id": "f" * 64},
        {"protected_ordinal": True},
        {"protected_ordinal": 0},
        {"protected_ordinal": 512},
    ):
        with pytest.raises(ValueError, match="invalid_tenant_policy_selection"):
            invoke(source, args | overrides)
    for role in ("anchor", "target"):
        for key in ("occurrence_id", "request_id", "response_id"):
            bad = deepcopy(doc)
            bad[role][key] = "f" * 64
            assert invoke(source, args, scenario(args, bad)).conclusion == "UNRESOLVED"


def test_acceptance_and_document_integrity():
    source, args, doc = prepared()
    assert invoke(source, args).conclusion == "UNRESOLVED"
    assert (
        invoke(source, args, scenario(args, doc, accept=False)).conclusion
        == "UNRESOLVED"
    )
    s = scenario(args, doc)
    assert (
        invoke(
            source,
            args,
            s.model_copy(update={"document_bytes": s.document_bytes + b" "}),
        ).conclusion
        == "UNRESOLVED"
    )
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
    for flag, value in (("analyst_accepted", 1), ("authorization_verified", 0)):
        bad = deepcopy(doc)
        bad["scope"][flag] = value
        assert invoke(source, args, scenario(args, bad)).conclusion == "UNRESOLVED"
        forged = s.accepted_policy.scope.model_copy(update={flag: value})
        assert (
            invoke(
                source,
                args,
                s.model_copy(
                    update={
                        "accepted_policy": s.accepted_policy.model_copy(
                            update={"scope": forged}
                        )
                    }
                ),
            ).conclusion
            == "UNRESOLVED"
        )


def test_no_grant_and_granted_consistency():
    source, args, doc = prepared()
    for bad in (
        shared(doc) | {"exception_state": "none"},
        doc | {"exception_state": "granted"},
        doc | {"extra": "x"},
    ):
        assert invoke(source, args, scenario(args, bad)).conclusion == "UNRESOLVED"


def test_scope_and_non_tenant_questions_rejected():
    from srf.knowledge import ScopeManifest, ScopeRule, accept_import_scope

    source, args, doc = prepared()
    m = ScopeManifest(
        program="test",
        source_reference="test",
        includes=(ScopeRule(scheme="https", host="outside.invalid", methods=("GET",)),),
    )
    a = accept_import_scope(m, source, analyst_accepted=True)
    with pytest.raises(ValueError):
        invoke(source, args | {"manifest": m, "acceptance": a})
    base = v12.load_corpus()
    for world in (
        "owner-faulty",
        "tenant-missing-anchor",
        "tenant-enforced",
        "tenant-authorized",
    ):
        case = next(c for c in base["cases"] if c["id"] == world)
        e = v12.execute_case(case)
        source, args, report, _ = v12.discover(
            v12.capture_execution(base["host"], e), base["host"]
        )
        selected = (
            report.obligations.rows[0].question_id
            if report.obligations.rows
            else "f" * 64
        )
        with pytest.raises(ValueError, match="invalid_tenant_policy_selection"):
            invoke(source, args | dict(question_id=selected, protected_ordinal=1))


def test_scenario_count_and_authority_flags():
    from pydantic import ValidationError

    from srf.engines import TenantPolicyReport

    source, args, doc = prepared()
    s = scenario(args, doc)
    with pytest.raises(ValueError, match="invalid_tenant_policy_scenarios"):
        invoke(source, args, *([s] * 9))
    out = invoke(source, args, s)
    for field in (
        "policy_truth_verified",
        "membership_verified",
        "authorization_verified",
        "delivery_verified",
        "native_proof_created",
        "finding_created",
        "dispatch_enabled",
        "suppression_allowed",
        "proof_sufficiency_verified",
    ):
        for bad in (True, 0):
            with pytest.raises(ValidationError):
                TenantPolicyReport.model_validate(out.model_dump() | {field: bad})


def test_frozen_tenant_extension_and_integrity(tmp_path, monkeypatch):
    from scripts import benchmark_tenant_policy_v12_extension as ext

    result = ext.run()
    assert result["metrics"] == dict(
        cases=24,
        correct=24,
        conclusions={
            "CONDITIONAL_DENY": 1,
            "CONDITIONAL_PERMIT": 2,
            "CONTEXT_DEPENDENT": 1,
            "UNRESOLVED": 20,
        },
        outcomes={"DECLARED_DENY": 2, "DECLARED_PERMIT": 4, "UNRESOLVED": 20},
        fixture_context_checks=5,
        fixture_context_correct=5,
        unique_captures=1,
        hidden_pairs_equal=1,
        fixture_resolved=2,
        incorrect_fixture_resolved=0,
        counterfactual_member_permits=1,
        native_proofs=0,
        confirmed_findings=0,
    )
    path = tmp_path / "changed.json"
    path.write_bytes(ext.CORPUS.read_bytes() + b" ")
    monkeypatch.setattr(ext, "CORPUS", path)
    with pytest.raises(ValueError, match="frozen_corpus_mismatch"):
        ext.load_corpus()


def test_numeric_and_nested_assertions_not_supported():
    for change in (
        lambda rows: rows[0].update(body={"data": rows[0]["body"]}),
        lambda rows: rows[-1].update(body={"data": rows[-1]["body"]}),
        lambda rows: (
            rows[0]["body"].update(tenant_id=19),
            rows[-1]["body"].update(tenant_id=23),
        ),
    ):
        source, args, doc = prepared(change=change)
        with pytest.raises(ValueError, match="invalid_tenant_policy_selection"):
            invoke(source, args, scenario(args, doc))


def test_non_scalar_or_application_marker_not_selected():
    source, args, doc = prepared(
        change=lambda rows: rows[-1]["body"].update(detail={"key": "value"}, ok=True)
    )
    for ordinal in (3, 4, 511):
        with pytest.raises(ValueError, match="invalid_tenant_policy_selection"):
            invoke(source, args | {"protected_ordinal": ordinal})


def test_invalid_document_bounds_and_normalized_tamper():
    from test_scope_import import change_message

    source, args, doc = prepared()
    s = scenario(args, doc)
    for raw in (b"", b"x" * 16385, {"unexpected": "type"}):
        assert (
            invoke(source, args, s.model_copy(update={"document_bytes": raw}))
            .outcomes[0]
            .diagnostic
            == "invalid_context"
        )
    with pytest.raises(SourceReplayError):
        invoke(change_message(source, 1, status=404), args, s)


def test_tenant_report_members_and_conclusion_validated():
    from pydantic import ValidationError

    from srf.engines import TenantPolicyReport

    source, args, doc = prepared()
    out = invoke(source, args, scenario(args, doc))
    for overrides in (
        {"conclusion": "CONDITIONAL_PERMIT"},
        {"members": (out.members[0].model_dump(), out.members[0].model_dump())},
        {"unverified_premises": ("fake",) * 6},
        {"unassessed_alternatives": ("duplicate", "duplicate")},
    ):
        with pytest.raises(ValidationError):
            TenantPolicyReport.model_validate(out.model_dump() | overrides)


def test_reject_same_policy_context_from_different_receipt():
    import io

    from srf.core.validation import ResearchCase
    from srf.integrations.http.har import import_artifact
    from srf.integrations.http.models import ImportOptions
    from srf.knowledge import accept_import_scope

    source, args, doc = prepared()
    fresh = import_artifact(
        ResearchCase(case="other-case"),
        io.BytesIO(args["raw"]),
        ImportOptions(source="synthetic", registration_key="other-registration"),
    )
    a = accept_import_scope(args["manifest"], fresh, analyst_accepted=True)
    from srf.analyzers import build_research_review

    q = next(
        q
        for q in build_research_review(
            fresh, manifest=args["manifest"], acceptance=a
        ).inventory.response_identity.questions
        if q.kind == "tenant_policy"
    )
    out = invoke(
        fresh, args | {"acceptance": a, "question_id": q.id}, scenario(args, doc)
    )
    assert (
        out.conclusion == "UNRESOLVED"
        and out.outcomes[0].diagnostic == "context_unaccepted"
    )


def test_no_native_policy_invocation(monkeypatch):
    def forbidden(*a, **kw):
        pytest.fail("native reasoning/decision not allowed")

    monkeypatch.setattr(
        "srf.engines.question_rule_binding.reason_over_policy_premises", forbidden
    )
    source, args, doc = prepared()
    out = invoke(source, args, scenario(args, shared(doc)))
    assert out.conclusion == "CONDITIONAL_PERMIT"
    assert not out.native_proof_created


def test_active_resource_membership_and_exact_grant_can_coexist():
    source, args, doc = prepared()
    doc["resource_membership"]["state"] = "active"
    out = invoke(source, args, scenario(args, shared(doc)))
    assert out.conclusion == "CONDITIONAL_PERMIT" and not out.membership_verified
