"""Independent tests for shared, scoped native delivery questions."""

import pytest
from pydantic import ValidationError
from test_business_effect_context import capture, setup

from srf.analyzers import _shared_application_analysis as shared
from srf.analyzers import build_extended_policy_review, build_policy_question_review
from srf.analyzers import extended_policy_review as ep
from srf.analyzers.delivery_policy_context import DeliveryPolicyError
from srf.knowledge import ScopeError

BODY = '{"password":"SYNTHETIC_OFFLINE_MARKER","email":"fixture@example.invalid"}'


def test_exact_native_anchors_one_pass_and_old_report(monkeypatch):
    entries = [
        capture("/api/example?order_id=ONE", BODY),
        capture("/api/catalog", '{"public_note":"SYNTHETIC_PUBLIC"}', second=1),
        capture("/api/other", BODY, status=403, second=2),
        capture("/api/outside", BODY, host="other.invalid", second=3),
    ]
    source, args = setup(entries)
    expected = build_policy_question_review(source, **args)
    native = shared.analyze_pipeline
    calls = []

    def spy(value):
        result = native(value)
        calls.append(result)
        return result

    monkeypatch.setattr(shared, "analyze_pipeline", spy)
    before = source.case.model_dump()
    report = build_extended_policy_review(source, **args)
    assert len(calls) == 1
    assert report.base == expected
    assert source.case.model_dump() == before and not source.case.findings
    stage = next(s for s in calls[0].stages if s.name == "sensitive")
    by_id = {e.id: e for e in stage.native.evidence}
    admitted = {a.native_id for a in report.delivery.anchors}
    expected_ids = {
        e.id
        for e in stage.native.evidence
        if e.direction == "response"
        and e.occurrence_id != source.exchanges[3].occurrence_id
    }
    assert admitted == expected_ids and admitted
    for anchor in report.delivery.anchors:
        e = by_id[anchor.native_id]
        assert (
            anchor.occurrence_id,
            anchor.response_message_id,
            anchor.data_class,
        ) == (e.occurrence_id, e.message_id, e.data_class)
    assert {q.kind for q in report.questions} == {"property_policy", "sensitive_policy"}
    assert all(
        q.occurrence_id == source.exchanges[0].occurrence_id for q in report.questions
    )
    assert all(
        q.state == "REVIEW_ONLY" and q.rule_applicability == "UNKNOWN"
        for q in report.questions
    )
    assert report.questions[0].signal_ids == report.questions[1].signal_ids
    assert report.delivery.unresolved_count == 0 and report.incomplete
    output = report.model_dump_json() + repr(report)
    for marker in (
        "SYNTHETIC_OFFLINE_MARKER",
        "fixture@example.invalid",
        "SYNTHETIC_PUBLIC",
        "order_id=ONE",
        "other.invalid",
        "/password",
    ):
        assert marker not in output
    assert not report.finding_created and not report.authorization_verified
    assert not report.applicability_verified and not report.dispatch_enabled
    assert not report.evidence_provenance_verified


@pytest.mark.parametrize(
    "kwargs",
    [
        {"status": 403},
        {"status": 404},
        {"method": "POST"},
        {"redirect": "https://example.invalid/api/next"},
    ],
)
def test_transport_gates_keep_observations(kwargs):
    source, args = setup([capture(body=BODY, **kwargs)])
    report = build_extended_policy_review(source, **args)
    assert report.delivery.anchors
    assert not report.questions


def test_request_only_observation_not_delivery():
    e = capture(body='{"ok":true}')
    e["request"]["headers"].append(
        {"name": "Authorization", "value": "Bearer SYNTHETIC_OFFLINE_MARKER"}
    )
    source, args = setup([e])
    report = build_extended_policy_review(source, **args)
    assert not report.delivery.anchors and not report.questions


def test_header_signal_is_not_json_property():
    e = capture(body='{"ok":true}')
    e["response"]["headers"].append(
        {"name": "Set-Cookie", "value": "sessionid=SYNTHETIC_OFFLINE_MARKER"}
    )
    source, args = setup([e])
    report = build_extended_policy_review(source, **args)
    assert report.delivery.anchors
    assert not any(a.json_property_hint for a in report.delivery.anchors)
    assert {q.kind for q in report.questions} == {"sensitive_policy"}


def test_no_name_only_policy_guess():
    source, args = setup([capture("/api/admin/internal", '{"private_note":"sample"}')])
    report = build_extended_policy_review(source, **args)
    assert not report.delivery.anchors and not report.questions


def test_scope_and_offline(monkeypatch):
    source, args = setup([capture(body=BODY)])

    def forbidden(*a, **kw):
        pytest.fail("unexpected I/O or native analysis")

    monkeypatch.setattr("socket.socket", forbidden)
    monkeypatch.setattr("socket.getaddrinfo", forbidden)
    assert build_extended_policy_review(source, **args) == build_extended_policy_review(
        source, **args
    )
    args["manifest"] = args["manifest"].model_copy(update={"program": "different"})
    monkeypatch.setattr(shared, "analyze_pipeline", forbidden)
    with pytest.raises(ScopeError):
        build_extended_policy_review(source, **args)


def test_invalid_native_message_withheld(monkeypatch):
    source, args = setup([capture(body=BODY)])
    native = shared.analyze_pipeline

    def spy(value):
        p = native(value)
        stages = []
        for stage in p.stages:
            if stage.name == "sensitive":
                data = stage.native
                data = data.model_copy(
                    update={
                        "evidence": tuple(
                            e.model_copy(update={"message_id": "f" * 64})
                            for e in data.evidence
                        )
                    }
                )
                stage = stage.model_copy(update={"native": data})
            stages.append(stage)
        return p.model_copy(update={"stages": tuple(stages)})

    monkeypatch.setattr(shared, "analyze_pipeline", spy)
    report = build_extended_policy_review(source, **args)
    assert report.delivery.admitted_count > 0
    assert report.delivery.unresolved_count == report.delivery.admitted_count
    assert not report.delivery.anchors and not report.questions and report.incomplete


def test_cross_import_delivery_binding_and_invalid_report(monkeypatch):
    source, args = setup([capture(body=BODY)])
    report = build_extended_policy_review(source, **args)
    for changes in (
        {"questions": ()},
        {"dispatch_enabled": 0},
        {"incomplete": not report.incomplete},
        {
            "questions": (
                report.questions[0].model_copy(update={"signal_ids": ("f" * 64,)}),
            )
        },
    ):
        with pytest.raises(ValidationError):
            ep.ExtendedPolicyReview(**(dict(report) | changes))
    other, other_args = setup([capture("/api/other", BODY)])
    wrong = build_extended_policy_review(other, **other_args).delivery
    original = ep._compose_application_full

    def substitute(*a, **kw):
        *parts, _ = original(*a, **kw)
        return (*parts, wrong)

    monkeypatch.setattr(ep, "_compose_application_full", substitute)
    with pytest.raises(DeliveryPolicyError, match="^invalid_delivery_binding$"):
        build_extended_policy_review(source, **args)


@pytest.mark.parametrize("kind", ["receipt", "duplicate"])
def test_corrupt_native_index_rejected(monkeypatch, kind):
    source, args = setup([capture(body=BODY)])
    native = shared.analyze_pipeline

    def spy(value):
        p = native(value)
        stages = []
        for stage in p.stages:
            if stage.name == "sensitive":
                data = stage.native
                updates = (
                    {"source_receipt_id": "f" * 64}
                    if kind == "receipt"
                    else {"evidence": data.evidence + (data.evidence[0],)}
                )
                stage = stage.model_copy(
                    update={"native": data.model_copy(update=updates)}
                )
            stages.append(stage)
        return p.model_copy(update={"stages": tuple(stages)})

    monkeypatch.setattr(shared, "analyze_pipeline", spy)
    # Duplicate admitted response evidence is rejected by the existing
    # discovery projector before the new delivery adapter sees it.
    from srf.analyzers.hypothesis_models import HypothesisError

    error, diagnostic = (
        (DeliveryPolicyError, "invalid_delivery_binding")
        if kind == "receipt"
        else (HypothesisError, "ambiguous_native_detail")
    )
    with pytest.raises(error, match=diagnostic):
        build_extended_policy_review(source, **args)


def test_invalid_anchor_id_rejected():
    source, args = setup([capture(body=BODY)])
    report = build_extended_policy_review(source, **args)
    ctx = report.delivery
    anchors = (
        ctx.anchors[0].model_copy(update={"signal_id": "f" * 64}),
    ) + ctx.anchors[1:]
    with pytest.raises(ValidationError):
        type(ctx)(**(dict(ctx) | {"anchors": anchors}))


def test_changed_response_binding_rejected():
    source, args = setup([capture(body=BODY)])
    report = build_extended_policy_review(source, **args)
    ctx = report.delivery
    anchors = (
        ctx.anchors[0].model_copy(update={"response_message_id": "f" * 64}),
    ) + ctx.anchors[1:]
    changed = ctx.model_copy(update={"anchors": anchors})
    with pytest.raises(ValidationError, match="invalid_delivery_message"):
        ep.ExtendedPolicyReview(**(dict(report) | {"delivery": changed}))


def test_adapter_rejects_replaced_base(monkeypatch):
    source, args = setup([capture(body=BODY)])
    other, other_args = setup([capture("/api/other", BODY)])
    wrong = build_policy_question_review(other, **other_args)
    monkeypatch.setattr(ep, "discover_policy_questions", lambda value: wrong)
    with pytest.raises(DeliveryPolicyError, match="^invalid_question_binding$"):
        build_extended_policy_review(source, **args)
