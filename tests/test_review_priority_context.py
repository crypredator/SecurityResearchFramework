"""Independent tests for exact-target review priority context and plan models."""

import socket

import pytest
from pydantic import ValidationError
from test_business_data_context import setup
from test_resource_shape_context import capture_entry

from srf.analyzers import review_priority_context as pc
from srf.analyzers import review_priority_models as pm
from srf.knowledge import ScopeError


def fixture():
    return setup(
        [
            capture_entry("/api/data?private=ONE", '{"amount":2,"currency":"EUR"}'),
            capture_entry("/api/data?private=ONE", '{"quantity":3,"unit":"kg"}'),
            capture_entry("/api/data?private=TWO", '{"amount":2,"currency":"EUR"}'),
            capture_entry("/api/widgets/37", '{"id":37,"amount":2,"currency":"EUR"}'),
            capture_entry("/api/help", '{"title":"Help"}'),
            capture_entry(
                "/api/private", '{"amount":2,"currency":"EUR"}', host="outside.invalid"
            ),
        ]
    )


def test_exact_target_grouping_and_membership():
    source, args = fixture()
    report = pc.prepare_review_priority_context(source, **args)
    assert len(report.rows) == 4
    rows = {r.occurrence_id: r for r in report.rows}
    one, two, three, four = [rows[e.occurrence_id] for e in source.exchanges[:4]]
    assert (
        one.target_group_id
        == two.target_group_id
        == min(one.occurrence_id, two.occurrence_id)
    )
    assert three.target_group_id == three.occurrence_id
    assert four.target_group_id == four.occurrence_id
    assert one.category == three.category == four.category == "monetary"
    assert two.category == "quantity"
    assert not one.existing_review and not two.existing_review
    assert not three.existing_review and four.existing_review
    assert report.upstream_incomplete
    for exchange in source.exchanges[:4]:
        row = rows[exchange.occurrence_id]
        assert (row.request_message_id, row.response_message_id) == tuple(
            m.core.id for m in exchange.messages
        )
    output = report.model_dump_json() + repr(report)
    for marker in ("private=ONE", "private=TWO", "outside.invalid", "EUR"):
        assert marker not in output
    assert report == pc.prepare_review_priority_context(source, **args)


def test_empty_and_offline(monkeypatch):
    source, args = setup([capture_entry("/api/help", '{"title":"Help"}')])
    before = source.case.model_dump()

    def forbidden(*a, **kw):
        pytest.fail("unexpected network operation")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    assert not pc.prepare_review_priority_context(source, **args).rows
    assert source.case.model_dump() == before


def test_unaccepted_scope_rejected():
    source, args = fixture()
    args["manifest"] = args["manifest"].model_copy(update={"program": "different"})
    with pytest.raises(ScopeError):
        pc.prepare_review_priority_context(source, **args)


def test_context_model_rejects_invalid_rows():
    source, args = fixture()
    context = pc.prepare_review_priority_context(source, **args)
    row = context.rows[0]
    with pytest.raises(ValidationError):
        pm.ReviewPriorityRow(
            **(dict(row) | {"response_message_id": row.request_message_id})
        )
    for changes in (
        {"rows": context.rows + (row,)},
        {"rows": tuple(reversed(context.rows))},
        {
            "rows": (row.model_copy(update={"target_group_id": "f" * 64}),)
            + context.rows[1:]
        },
    ):
        with pytest.raises(ValidationError):
            pm.ReviewPriorityContext(**(dict(context) | changes))


def test_plan_model_accounting_and_explanations():
    source, args = fixture()
    context = pc.prepare_review_priority_context(source, **args)
    candidates = tuple(r for r in context.rows if not r.existing_review)
    row = next(r for r in candidates if r.category == "quantity")
    selection = pm.ReviewPrioritySelection(
        occurrence_id=row.occurrence_id,
        novel_target_category=True,
        novel_category=True,
        novel_target=True,
        prior_pair_count=0,
        prior_target_count=0,
    )
    plan = pm.ReviewPriorityPlan(
        context=context,
        budget=1,
        selected=(selection,),
        deferred=tuple(r.occurrence_id for r in candidates if r != row),
        incomplete=context.upstream_incomplete,
    )
    for changes in (
        {"budget": 0},
        {"deferred": ()},
        {"incomplete": not plan.incomplete},
        {"risk_ranked": True},
        {"authorization_verified": 0},
        {"selected": (selection.model_copy(update={"novel_category": False}),)},
    ):
        with pytest.raises(ValidationError):
            pm.ReviewPriorityPlan(**(dict(plan) | changes))
    with pytest.raises(ValidationError):
        pm.ReviewPrioritySelection(**(dict(selection) | {"prior_pair_count": 1}))
