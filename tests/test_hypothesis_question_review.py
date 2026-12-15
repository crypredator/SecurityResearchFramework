"""Fresh-source integration tests and adversarial budget checks for H1b."""

import pytest
from test_business_effect_context import capture, setup
from test_hypothesis_question_discovery import context, digest, row

from srf.analyzers import _shared_application_analysis as shared
from srf.analyzers import build_policy_question_review
from srf.analyzers import hypothesis_question_discovery as hd
from srf.analyzers import hypothesis_question_models as qm
from srf.analyzers import hypothesis_question_review as hr
from srf.analyzers.hypothesis_question_context import prepare_question_context
from srf.knowledge import ScopeError


def test_fresh_source_exact_review_and_one_native_pass(monkeypatch):
    entries = [
        capture("/api/order?order_id=ONE", '{"summary":"PRIVATE_MARKER"}', second=1),
        capture("/api/ledger?tenant_id=TWO", '{"amount":2}', second=2),
        capture("/api/order?order_id=THREE", status=403, second=3),
        capture("/api/help", second=4),
        capture("/api/order?order_id=OUTSIDE", host="other.invalid", second=5),
    ]
    source, args = setup(entries)
    expected = prepare_question_context(source, **args)
    native = shared.analyze_pipeline
    calls = []

    def spy(value):
        calls.append(value)
        return native(value)

    monkeypatch.setattr(shared, "analyze_pipeline", spy)
    before = source.case.model_dump()
    report = build_policy_question_review(source, **args)
    assert calls == [source]
    assert report.context == expected
    assert source.case.model_dump() == before and not source.case.findings
    by_id = {e.occurrence_id: e for e in report.evaluations}
    assert set(by_id) == {e.occurrence_id for e in source.exchanges[:4]}
    for index, kind in ((0, "object_policy"), (1, "tenant_policy")):
        (q,) = by_id[source.exchanges[index].occurrence_id].questions
        assert q.kind == kind and q.state == "REVIEW_ONLY"
        assert q.rule_applicability == "UNKNOWN"
    assert (
        by_id[source.exchanges[2].occurrence_id].disposition == "unsupported_transport"
    )
    assert by_id[source.exchanges[3].occurrence_id].disposition == "no_supported_anchor"
    assert report.incomplete
    output = report.model_dump_json() + repr(report)
    for marker in ("PRIVATE_MARKER", "order_id=ONE", "tenant_id=TWO", "other.invalid"):
        assert marker not in output
    assert all(
        getattr(report, f) is False
        for f in (
            "applicability_verified",
            "authorization_verified",
            "independent_corroboration_verified",
            "evidence_provenance_verified",
            "finding_created",
            "dispatch_enabled",
        )
    )


def test_adapter_rejects_different_context(monkeypatch):
    source, args = setup([capture()])
    other, other_args = setup([capture("/api/other")])
    wrong = build_policy_question_review(other, **other_args)
    monkeypatch.setattr(hr, "discover_policy_questions", lambda value: wrong)
    with pytest.raises(qm.HypothesisQuestionError, match="^invalid_question_binding$"):
        build_policy_question_review(source, **args)


def test_scope_rejected_before_native(monkeypatch):
    source, args = setup([capture()])
    args["manifest"] = args["manifest"].model_copy(update={"program": "different"})

    def forbidden(*a, **kw):
        pytest.fail("unexpected native dispatch")

    monkeypatch.setattr(shared, "analyze_pipeline", forbidden)
    with pytest.raises(ScopeError):
        build_policy_question_review(source, **args)


@pytest.mark.parametrize(
    "limit, kwargs",
    [
        ("MAX_MEMBERSHIPS", {"kinds": ("structural",)}),
        ("MAX_REFERENCES", {"roles": ("resource_reference",)}),
    ],
)
def test_aggregate_caps_checked_before_next_row(monkeypatch, limit, kwargs):
    c = context(row(0, **kwargs), row(1, **kwargs))
    monkeypatch.setattr(hd, limit, 1)
    with pytest.raises(qm.HypothesisQuestionError, match="^invalid_question_context$"):
        hd.discover_policy_questions(c)


def test_invalid_digest_and_extra_fields():
    r = row(roles=("tenant_reference",))
    c = context(r)
    for transport in (
        r.transport.model_copy(update={"request_message_id": "z" * 64}),
        r.transport.model_copy(update={"graph_observation_ids": ["f" * 64]}),
        r.transport.model_copy(update={"redirect_observed": 1}),
        r.transport.model_copy(
            update={"identity_candidate_ids": (digest("same"),) * 2}
        ),
    ):
        bad = c.model_copy(
            update={"rows": (r.model_copy(update={"transport": transport}),)}
        )
        with pytest.raises(
            qm.HypothesisQuestionError, match="^invalid_question_context$"
        ) as exc:
            hd.discover_policy_questions(bad)
        assert exc.value.__context__ is None and exc.value.__cause__ is None


def test_conflicting_graph_kind_rejected():
    a, b = row(0, kinds=("structural",)), row(1, kinds=("native_task",))
    b = b.model_copy(
        update={
            "graph": (b.graph[0].model_copy(update={"id": a.graph[0].id}),),
            "transport": b.transport.model_copy(
                update={"graph_observation_ids": (a.graph[0].id,)}
            ),
        }
    )
    c = context(a)
    unchecked = c.model_copy(
        update={"rows": tuple(sorted((a, b), key=lambda r: r.transport.occurrence_id))}
    )
    with pytest.raises(qm.HypothesisQuestionError, match="^invalid_question_context$"):
        hd.discover_policy_questions(unchecked)


def test_exact_type_and_field_set_guards():
    good = context(row())
    wrong_fields = good.model_copy()
    del wrong_fields.__dict__["upstream_incomplete"]
    wrong_fields.__dict__["unexpected"] = False
    for bad in (
        None,
        {},
        wrong_fields,
        good.model_copy(update={"upstream_incomplete": 1}),
        good.model_copy(
            update={
                "acceptance": good.acceptance.model_copy(update={"receipt_id": "short"})
            }
        ),
    ):
        with pytest.raises(
            qm.HypothesisQuestionError, match="^invalid_question_context$"
        ) as exc:
            hd.discover_policy_questions(bad)
        assert exc.value.__context__ is None and exc.value.__cause__ is None
