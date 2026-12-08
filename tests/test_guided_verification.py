"""Guided orchestration against existing controlled synthetic rule fixtures."""

import hashlib
import json
import socket
from dataclasses import replace

import pytest
from test_conflict_decision import (
    assessment as conflict_assessment,
)
from test_conflict_decision import (
    scenario as conflict,
)
from test_credential_read_decision import credential_case
from test_evidence_decision import action as read_assessment
from test_evidence_decision import scenario as owner
from test_idempotency_decision import (
    assessment as idempotency_assessment,
)
from test_idempotency_decision import (
    scenario as idempotency,
)
from test_invariant_decision import (
    action as relationship_assessment,
)
from test_invariant_decision import (
    scenario as relationship,
)
from test_role_read_decision import RULES, role_context

from srf.engines import (
    AcceptedContext,
    assess_guided,
    evaluate_guided,
    list_verification_options,
    prepare_verification,
)
from srf.engines import guided_verification as g

OWNER = "I01.owner-only-read.v1"
OPERATION = "I02.privileged-read.v1"
FIELD = "I03.protected-field-read.v1"
SECRET = "D01.restricted-credential-read.v1"
RELATION = "business.required-relationship.v1"
IDEMPOTENCY = "business.idempotency-records.v1"
CONFLICT = "business.exclusive-projection.v1"
RULE_IDS = (OWNER, OPERATION, FIELD, SECRET, RELATION, IDEMPOTENCY, CONFLICT)


def fixture(rule):
    if rule == OWNER:
        source, kwargs = owner()
    elif rule in (OPERATION, FIELD):
        source, kwargs = role_context(RULES[int(rule == FIELD)])
    elif rule == SECRET:
        source, kwargs, _ = credential_case()
    elif rule == RELATION:
        source, kwargs = relationship()
    elif rule == IDEMPOTENCY:
        source, kwargs = idempotency()
    else:
        source, kwargs = conflict()
    args = dict(
        rule=rule,
        positions=tuple(range(len(source.exchanges))),
        context_bytes=kwargs["context_bytes"],
        accepted_context=kwargs["accepted_context"],
        member_ordinals=tuple(q.locator.ordinal for q in kwargs.get("requests", ())),
    )
    return source, args


def assessment(rule, out):
    if rule == SECRET:
        return read_assessment(
            out, verified_impact="disclosure_of_attested_restricted_credential"
        )
    if rule in (OWNER, OPERATION, FIELD):
        return read_assessment(out)
    if rule == RELATION:
        return relationship_assessment(out)
    if rule == IDEMPOTENCY:
        return idempotency_assessment(out)
    return conflict_assessment(out)


def reencode(source, args, doc):
    raw = json.dumps(doc).encode()
    return args | dict(
        context_bytes=raw,
        accepted_context=AcceptedContext(
            case=source.case.case,
            document_digest=hashlib.sha256(raw).hexdigest(),
            authority="accepted_fixture_owner",
        ),
    )


@pytest.mark.parametrize("rule", RULE_IDS)
def test_complete_workflow(rule, monkeypatch):
    def offline(*args, **kwargs):
        pytest.fail("unexpected network operation")

    monkeypatch.setattr(socket, "socket", offline)
    monkeypatch.setattr(socket, "getaddrinfo", offline)
    source, args = fixture(rule)
    before = source.case
    catalog = list_verification_options(source)
    assert catalog.status == "ready" and len(catalog.rules) == 7
    option = next(x for x in catalog.rules if x.rule == rule)
    assert option.matching_shape
    plan = prepare_verification(source, rule=rule, positions=args["positions"])
    assert plan.status == "context_required" and plan.missing_fields
    draft = json.loads(plan.draft_bytes)
    actual = json.loads(args["context_bytes"])
    for key in ("case", "receipt_id", "blob_id", "schema_version", "policy"):
        assert draft[key] == actual[key]
    assert draft["origin"] is None and draft["path"] is None
    assert draft["policy_version"] is None
    assert "policy_version" in plan.missing_fields
    if "first" in draft:
        assert draft["first"]["occurrence_id"] == actual["first"]["occurrence_id"]
        assert draft["profile_semantic_id"] == actual["profile_semantic_id"]
    else:
        assert draft["request_id"] == actual["request_id"]
        assert draft["response_id"] == actual["response_id"]
    assert (
        evaluate_guided(source, rule=rule, positions=args["positions"]).status
        == "context_required"
    )
    out = evaluate_guided(source, **args)
    assert out.status == "evidence_satisfied", out.diagnostic
    assert out.finding_count == 1 and out.confirmed_count == 0
    assert out.case.findings[0].status == "Potential Finding"
    assert out.native.case == out.case
    assert source.case is before and not before.findings
    approved = assess_guided(source, **args, assessment=assessment(rule, out.native))
    assert approved.diagnostic == "analyst_confirmed"
    assert approved.confirmed_count == approved.finding_count == 1
    assert approved.case.findings[0].id == out.case.findings[0].id
    assert out.case.findings[0].status == "Potential Finding"
    for obj in (catalog, plan, out, approved):
        safe = obj.model_dump_json() + repr(obj)
        for marker in (
            source.receipt.id,
            "api.invalid",
            "fixture-account",
            "fixture-reviewer",
            "SYNTHETIC_PRIVATE_MARKER",
            "fixture-v1",
        ):
            assert marker not in safe


@pytest.mark.parametrize("rule", RULE_IDS)
def test_draft_is_not_authority(rule):
    source, args = fixture(rule)
    plan = prepare_verification(source, rule=rule, positions=args["positions"])
    raw = plan.draft_bytes
    accepted = AcceptedContext(
        case=source.case.case,
        document_digest=hashlib.sha256(raw).hexdigest(),
        authority="accepted_fixture_owner",
    )
    result = evaluate_guided(
        source, **(args | dict(context_bytes=raw, accepted_context=accepted))
    )
    assert result.status == "inconclusive" and result.case is None


@pytest.mark.parametrize("rule", RULE_IDS)
def test_changed_context_requires_new_acceptance(rule):
    source, args = fixture(rule)
    assert evaluate_guided(source, **args).finding_count == 1
    doc = json.loads(args["context_bytes"])
    doc["policy_version"] = "fixture-v2"
    new = reencode(source, args, doc)
    stale = evaluate_guided(
        source, **(new | {"accepted_context": args["accepted_context"]})
    )
    assert stale.status == "context_required"
    assert stale.diagnostic == "context_unaccepted" and stale.case is None
    updated = evaluate_guided(source, **new)
    assert updated.status == "evidence_satisfied"
    assert updated.native.claim_id != evaluate_guided(source, **args).native.claim_id


@pytest.mark.parametrize("rule", RULE_IDS)
def test_wrong_selection_or_document_binding(rule):
    source, args = fixture(rule)
    wrong = evaluate_guided(source, **(args | {"positions": (999,)}))
    assert wrong.diagnostic == "shape_mismatch"
    doc = json.loads(args["context_bytes"])
    member = doc["first"] if "first" in doc else doc
    member["request_id"] = "0" * 64
    wrong = evaluate_guided(source, **reencode(source, args, doc))
    assert wrong.diagnostic == "scope_mismatch" and wrong.case is None


@pytest.mark.parametrize("rule", RULE_IDS)
def test_missing_acceptance_never_dispatches(rule, monkeypatch):
    source, args = fixture(rule)

    def forbidden(*args, **kwargs):
        pytest.fail("unaccepted input reached decision engine")

    monkeypatch.setitem(g._RULES, rule, replace(g._RULES[rule], evaluate=forbidden))
    result = evaluate_guided(source, **(args | {"accepted_context": None}))
    assert result.status == "context_required" and result.finding_count == 0


@pytest.mark.parametrize("rule", RULE_IDS)
def test_stale_assessment_is_not_carried_forward(rule):
    source, args = fixture(rule)
    old = evaluate_guided(source, **args)
    action = assessment(rule, old.native)
    doc = json.loads(args["context_bytes"])
    doc["policy_version"] = "fixture-v2"
    new = reencode(source, args, doc)
    result = assess_guided(source, **new, assessment=action)
    assert result.status == "inconclusive"
    assert result.diagnostic == "assessment_mismatch"
    assert not result.confirmed_count and result.case is None


@pytest.mark.parametrize(
    "ordinals", [(), (0,), (0, 0), (0, True), (-1, 1), (0, 512), [0, 1]]
)
def test_read_locator_validation(ordinals):
    source, args = fixture(OWNER)
    result = evaluate_guided(source, **(args | {"member_ordinals": ordinals}))
    assert result.diagnostic == "invalid_config" and result.case is None


def test_wrong_rule_policy_and_unsupported_rule():
    source, args = fixture(OPERATION)
    wrong = evaluate_guided(source, **(args | {"rule": FIELD}))
    assert wrong.diagnostic == "invalid_config"
    for result in (
        prepare_verification(source, rule="private-marker", positions=(0,)),
        evaluate_guided(source, **(args | {"rule": "private-marker"})),
    ):
        assert result.diagnostic == "unsupported_rule"
        assert result.rule is None and "private-marker" not in result.model_dump_json()


def test_refuted_does_not_keep_previous_finding():
    source, args = fixture(OWNER)
    old = evaluate_guided(source, **args)
    doc = json.loads(args["context_bytes"])
    doc["effective_subject"] = doc["owner"]
    out = evaluate_guided(source, **reencode(source, args, doc))
    assert out.status == "refuted"
    assert out.case is None and out.finding_count == 0
    assert old.finding_count == 1


def test_limit_and_partial_input():
    source, args = fixture(OWNER)
    over = source.model_copy(update={"exchanges": source.exchanges * 1001})
    partial = source.model_copy(
        update={
            "status": "partial",
            "run": source.run.model_copy(update={"status": "partial"}),
        }
    )
    for obj, expected in ((over, "limit_reached"), (partial, "incomplete_capture")):
        assert list_verification_options(obj).diagnostic == expected
        assert (
            prepare_verification(obj, rule=OWNER, positions=(0,)).diagnostic == expected
        )
        assert evaluate_guided(obj, **args).diagnostic == expected


def test_false_positive_shape_is_not_verdict():
    source, args = fixture(OWNER)
    catalog = list_verification_options(source)
    assert sum(o.matching_shape for o in catalog.rules) == 4
    assert "finding_count" not in catalog.model_dump()
    result = evaluate_guided(source, rule=SECRET, positions=(0,))
    assert result.status == "context_required" and result.finding_count == 0


def test_business_whole_capture_gate():
    source, args = fixture(CONFLICT)
    assert (
        prepare_verification(source, rule=RELATION, positions=(0,)).diagnostic
        == "shape_mismatch"
    )
    assert (
        evaluate_guided(source, **(args | {"positions": (1, 0)})).diagnostic
        == "shape_mismatch"
    )
    assert (
        evaluate_guided(source, **(args | {"member_ordinals": (0,)})).diagnostic
        == "invalid_config"
    )


@pytest.mark.parametrize(
    "mode",
    [
        "wrong_type",
        "wrong_rule",
        "unknown_code",
        "wrong_status",
        "no_case",
        "auto_confirm",
    ],
)
def test_dependency_fail_closed(mode, monkeypatch):
    source, args = fixture(OWNER)
    spec = g._RULES[OWNER]
    native = evaluate_guided(source, **args).native
    if mode == "wrong_type":
        result = {"status": "evidence_satisfied"}
    elif mode == "auto_confirm":
        result = spec.assess(
            source,
            assessment=assessment(OWNER, native),
            context_bytes=args["context_bytes"],
            accepted_context=args["accepted_context"],
            **g._read_configuration(
                spec.document.model_validate_json(args["context_bytes"]),
                spec,
                args["member_ordinals"],
            ),
        )
    else:
        change = {
            "wrong_rule": {"rule": FIELD},
            "unknown_code": {"diagnostic": "private-marker"},
            "wrong_status": {"status": "refuted"},
            "no_case": {"case": None},
        }[mode]
        result = native.model_copy(update=change)
    monkeypatch.setitem(
        g._RULES, OWNER, replace(spec, evaluate=lambda *a, **kw: result)
    )
    out = evaluate_guided(source, **args)
    assert out.diagnostic == "dependency_error"
    assert out.case is None and out.finding_count == 0


@pytest.mark.parametrize(
    "status,diagnostic",
    [
        ("refuted", "protected_state_disclosed"),
        ("inconclusive", "owner_authorized"),
        ("refuted", "role_authorized"),
        ("inconclusive", "analyst_confirmed"),
    ],
)
def test_inconsistent_dependency_diagnostic(status, diagnostic, monkeypatch):
    source, args = fixture(OWNER)
    spec = g._RULES[OWNER]
    native = evaluate_guided(source, **args).native.model_copy(
        update={
            "status": status,
            "diagnostic": diagnostic,
            "case": None,
            "claim_id": None,
        }
    )
    monkeypatch.setitem(
        g._RULES, OWNER, replace(spec, evaluate=lambda *a, **kw: native)
    )
    assert evaluate_guided(source, **args).diagnostic == "dependency_error"
