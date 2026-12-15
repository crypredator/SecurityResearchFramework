"""Independent tests of H13b2: related target propositions, not question verdicts."""

import json

import pytest
from test_business_effect_context import capture, setup
from test_business_invariant_review import repeated
from test_capability_contrasts import CAP, OBJECT, OP, PROPERTY
from test_guided_verification import FIELD, OPERATION, OWNER, SECRET, reencode
from test_interleaved_business_events import intervening
from test_replayed_reasoning import capture as native_capture
from test_response_identity_contrasts import ANCHOR, TARGET, row
from test_scope_import import change_message
from test_semantic_response import raw_har

from srf.analyzers import build_research_review, project_question_obligations
from srf.engines.context_reasoning import ReasoningScenario
from srf.engines.question_rule_binding import (
    reason_over_question_rule,
    review_question_rule_bindings,
)
from srf.knowledge import RuleRegistry, SourceReplayError


def build(entries):
    source, args = setup(entries)
    args = dict(args, raw=raw_har(entries))
    return source, args, review_question_rule_bindings(source, **args)


def select(report, family, kind):
    q = next(q for q in report.obligations.rows if (q.family, q.kind) == (family, kind))
    return next(b for b in report.bindings if b.question_id == q.question_id)


@pytest.mark.parametrize(
    ("entries", "family", "kind", "rule"),
    [
        (
            [
                capture(
                    "/api/loans?user_id=OTHER",
                    '{"password":"SYNTHETIC_OFFLINE_MARKER"}',
                )
            ],
            "identity_policy",
            "object_policy",
            OWNER,
        ),
        (
            [
                capture(
                    "/api/loans?user_id=OTHER",
                    '{"password":"SYNTHETIC_OFFLINE_MARKER"}',
                )
            ],
            "delivery",
            "property_policy",
            FIELD,
        ),
        (
            [
                capture(
                    "/api/loans?user_id=OTHER",
                    '{"password":"SYNTHETIC_OFFLINE_MARKER"}',
                )
            ],
            "delivery",
            "sensitive_policy",
            SECRET,
        ),
        (
            [row(ANCHOR, 0), row(TARGET, 1, "/data/entry")],
            "response_identity",
            "object_policy",
            OWNER,
        ),
        (
            [row(CAP, 0), row(OP, 1, "/data/entry")],
            "capability",
            "function_policy",
            OPERATION,
        ),
        (
            [row(PROPERTY, 0), row(OBJECT, 1, "/data/entry")],
            "capability",
            "property_policy",
            FIELD,
        ),
    ],
)
def test_exact_related_rule_bindings(entries, family, kind, rule, monkeypatch):
    def offline(*a, **kw):
        pytest.fail("unexpected network operation")

    monkeypatch.setattr("socket.socket", offline)
    monkeypatch.setattr("socket.getaddrinfo", offline)
    source, args, report = build(entries)
    before = source.case.model_dump()
    assert report.obligations == project_question_obligations(
        build_research_review(
            source, manifest=args["manifest"], acceptance=args["acceptance"]
        )
    )
    assert report == review_question_rule_bindings(source, **args)
    assert report.replay.normalized_projection_matched
    assert not report.semantic_equivalence_verified and not report.suppression_allowed
    assert tuple(b.question_id for b in report.bindings) == tuple(
        q.question_id for q in report.obligations.rows
    )
    b = select(report, family, kind)
    q = next(q for q in report.obligations.rows if q.question_id == b.question_id)
    assert b.status == "RELATED_TARGET_ONLY" and b.rule_id == rule
    record = RuleRegistry().latest(rule)
    assert (b.revision, b.descriptor_digest, b.security_property) == (
        record.descriptor.revision,
        record.digest,
        record.descriptor.security_property,
    )
    assert b.original_members == q.occurrence_ids + q.intervening_ids
    assert b.excluded_members == tuple(
        x for x in b.original_members if x != q.target_occurrence_id
    )
    assert (
        source.exchanges[b.target_position].occurrence_id
        == b.target_occurrence_id
        == q.target_occurrence_id
    )
    assert all(
        o.status == "UNVERIFIED" for q in report.obligations.rows for o in q.obligations
    )
    assert all(q.alternatives_status == "UNASSESSED" for q in report.obligations.rows)
    assert source.case.model_dump() == before and not source.case.findings


def test_no_equivalent_tenant_business_or_nested_rule():
    _, _, report = build([row(ANCHOR, 0), row(TARGET, 1, "/data/entry")])
    b = select(report, "response_identity", "tenant_policy")
    assert b.status == "UNSUPPORTED" and b.rule_id is None
    entries = repeated()
    entries.insert(3, intervening())
    _, _, report = build(entries)
    b = select(report, "business_invariant", "business_policy")
    assert b.status == "UNSUPPORTED" and b.rule_id is None
    assert len(b.original_members) == 6 and b.excluded_members == b.original_members
    _, _, report = build([row(ANCHOR, 0), row({"data": TARGET}, 1, "/data/entry")])
    b = select(report, "response_identity", "object_policy")
    assert b.status == "UNSUPPORTED" and b.diagnostic == "nested_target_not_supported"
    _, _, report = build([row(PROPERTY, 0), row({"data": OBJECT}, 1, "/data/entry")])
    b = select(report, "capability", "property_policy")
    assert b.status == "UNSUPPORTED" and b.diagnostic == "nested_target_not_supported"


def test_noncredential_delivery_has_no_d01_binding():
    _, _, report = build(
        [capture("/api/loans?user_id=OTHER", '{"email":"synthetic@example.invalid"}')]
    )
    b = select(report, "delivery", "sensitive_policy")
    assert b.status == "UNSUPPORTED" and b.diagnostic == "no_credential_class_anchor"
    assert b.rule_id is None


def test_native_context_outcomes_stay_conditional(monkeypatch):
    data, raw = native_capture(monkeypatch, OWNER)
    source, kwargs, original, manifest, acceptance = data
    args = dict(raw=raw, manifest=manifest, acceptance=acceptance)
    report = review_question_rule_bindings(source, **args)
    b = select(report, "identity_policy", "object_policy")

    def scenario(args):
        return ReasoningScenario(
            context_bytes=args["context_bytes"],
            accepted_context=args["accepted_context"],
        )

    doc = json.loads(kwargs["context_bytes"])
    doc["effective_subject"] = doc["owner"]
    opposite = reencode(source, kwargs, doc)
    result = reason_over_question_rule(
        source,
        **args,
        question_id=b.question_id,
        rule_id=OWNER,
        member_ordinals=original.member_ordinals,
        scenarios=(scenario(kwargs), scenario(opposite)),
    )
    native = result.native.context_reasoning
    assert native.selection == original
    assert native.conclusion == "CONTEXT_DEPENDENT"
    assert {r.status for r in native.outcomes} == {"evidence_satisfied", "refuted"}
    assert native.occurrence_ids == (b.target_occurrence_id,)
    assert result.report == report and result.binding == b
    assert result.conclusion_scope == "NATIVE_TARGET_PROPOSITION_ONLY"
    assert not native.policy_truth_verified and not native.confirmed_finding_created
    assert not source.case.findings
    assert all(
        o.status == "UNVERIFIED"
        for q in result.report.obligations.rows
        for o in q.obligations
    )
    assert all(
        q.alternatives_status == "UNASSESSED" for q in result.report.obligations.rows
    )
    missing = reason_over_question_rule(
        source,
        **args,
        question_id=b.question_id,
        rule_id=OWNER,
        member_ordinals=original.member_ordinals,
    )
    assert missing.native.context_reasoning.conclusion == "UNRESOLVED"
    assert missing.native.context_reasoning.outcomes[0].status == "context_required"


def test_exact_h8_property_locator_scope_and_excluded_anchor():
    source, args, report = build([row(PROPERTY, 0), row(OBJECT, 1, "/data/entry")])
    b = select(report, "capability", "property_policy")
    assert b.protected_ordinals == (3, 4)
    for ordinals in ((1, 2), (0, 3), (1, 1), (True, 3), (1, 512), (1,), [1, 3]):
        with pytest.raises(ValueError, match="invalid_question_rule_locators"):
            reason_over_question_rule(
                source,
                **args,
                question_id=b.question_id,
                rule_id=FIELD,
                member_ordinals=ordinals,
            )
    result = reason_over_question_rule(
        source, **args, question_id=b.question_id, rule_id=FIELD, member_ordinals=(1, 3)
    )
    assert result.native.context_reasoning.selection.positions == (1,)
    assert result.native.context_reasoning.occurrence_ids == (
        source.exchanges[1].occurrence_id,
    )
    assert result.binding.excluded_members == (source.exchanges[0].occurrence_id,)
    assert result.native.context_reasoning.conclusion == "UNRESOLVED"


def test_wrong_question_rule_and_source_fail_closed(monkeypatch):
    source, args, report = build([row(ANCHOR, 0), row(TARGET, 1, "/data/entry")])
    b = select(report, "response_identity", "object_policy")

    def forbidden(*a, **kw):
        pytest.fail("invalid binding reached native reasoning")

    monkeypatch.setattr(
        "srf.engines.question_rule_binding.reason_over_policy_premises", forbidden
    )
    for qid, rule in (
        ("0" * 64, OWNER),
        (b.question_id, FIELD),
        (select(report, "response_identity", "tenant_policy").question_id, OWNER),
    ):
        with pytest.raises(ValueError, match="invalid_question_rule_selection"):
            reason_over_question_rule(
                source, **args, question_id=qid, rule_id=rule, member_ordinals=(0, 1)
            )
    with pytest.raises(SourceReplayError, match="source_mismatch"):
        review_question_rule_bindings(source, **(args | {"raw": args["raw"] + b" "}))
    body = source.exchanges[0].messages[1].body
    changed = change_message(source, 1, body=body.model_copy(update={"text": "{}"}))
    with pytest.raises(SourceReplayError, match="normalized_mismatch"):
        review_question_rule_bindings(changed, **args)


def test_scope_and_empty():
    entries = [capture(host="outside.invalid")]
    source, args = setup(entries)
    with pytest.raises(ValueError, match="question_rule_scope_not_fully_matched"):
        review_question_rule_bindings(source, raw=raw_har(entries), **args)
    _, _, report = build([capture(body='{"ok":true}')])
    assert not report.obligations.rows and not report.bindings


def test_public_api_and_credential_native_context(monkeypatch):
    from srf.engines import (
        QuestionRuleReasoning,
        reason_over_question_rule,
        review_question_rule_bindings,
    )

    data, raw = native_capture(monkeypatch, SECRET)
    source, kwargs, original, manifest, acceptance = data
    args = dict(raw=raw, manifest=manifest, acceptance=acceptance)
    report = review_question_rule_bindings(source, **args)
    binding = select(report, "delivery", "sensitive_policy")
    result = reason_over_question_rule(
        source,
        **args,
        question_id=binding.question_id,
        rule_id=SECRET,
        member_ordinals=original.member_ordinals,
        scenarios=(
            ReasoningScenario(
                context_bytes=kwargs["context_bytes"],
                accepted_context=kwargs["accepted_context"],
            ),
        ),
    )
    assert type(result) is QuestionRuleReasoning
    assert result.native.context_reasoning.selection == original
    assert result.native.context_reasoning.conclusion == "CONDITIONAL_SUPPORT"
    assert result.native.context_reasoning.confirmed_finding_created is False
    assert not result.report.suppression_allowed
    assert not source.case.findings


def test_untrusted_descriptor_or_shape_not_offered(monkeypatch):
    from srf.engines import question_rule_binding as module

    entries = [row(ANCHOR, 0), row(TARGET, 1, "/data/entry")]
    original = RuleRegistry.latest

    def changed(self, rule):
        record = original(self, rule)
        return (
            record.model_copy(update={"digest": "0" * 64}) if rule == OWNER else record
        )

    with monkeypatch.context() as m:
        m.setattr(RuleRegistry, "latest", changed)
        _, _, report = build(entries)
        b = select(report, "response_identity", "object_policy")
        assert (
            b.status == "UNSUPPORTED" and b.diagnostic == "native_descriptor_mismatch"
        )
        assert b.excluded_members == b.original_members
    original_catalog = module.list_verification_options

    def no_shape(source):
        catalog = original_catalog(source)
        return catalog.model_copy(
            update={
                "rules": tuple(
                    o.model_copy(update={"matching_shape": False})
                    for o in catalog.rules
                )
            }
        )

    monkeypatch.setattr(module, "list_verification_options", no_shape)
    _, _, report = build(entries)
    b = select(report, "response_identity", "object_policy")
    assert b.status == "UNSUPPORTED" and b.diagnostic == "native_shape_unavailable"


def test_invalid_native_binding_rejected(monkeypatch):
    from srf.engines import question_rule_binding as module

    source, args, report = build([row(ANCHOR, 0), row(TARGET, 1, "/data/entry")])
    b = select(report, "response_identity", "object_policy")
    original = module.reason_over_policy_premises

    def altered(*a, **kw):
        result = original(*a, **kw)
        bad = result.context_reasoning.model_copy(
            update={"occurrence_ids": (source.exchanges[0].occurrence_id,)}
        )
        return result.model_copy(update={"context_reasoning": bad})

    monkeypatch.setattr(module, "reason_over_policy_premises", altered)
    with pytest.raises(ValueError, match="invalid_question_rule_native_binding"):
        reason_over_question_rule(
            source,
            **args,
            question_id=b.question_id,
            rule_id=OWNER,
            member_ordinals=(0, 1),
        )
