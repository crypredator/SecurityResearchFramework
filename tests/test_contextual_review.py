"""Independent tests for the occurrence-level review projection."""

import socket

import pytest
from pydantic import ValidationError
from test_business_data_context import setup
from test_resource_shape_context import capture_entry

from srf.analyzers import contextual_review as cr


def fixture():
    return setup(
        [
            capture_entry("/api/widgets/37", '{"id":37,"amount":7,"currency":"EUR"}'),
            capture_entry(
                "/api/widgets/38", '{"id":38,"password":"SYNTHETIC_PRIVATE"}'
            ),
            capture_entry("/api/stock", '{"quantity":2,"unit":"kg"}'),
            capture_entry("/api/range", '{"start_date":"x","end_date":"y"}'),
            capture_entry("/api/help", '{"title":"Help"}'),
        ]
    )


def test_default_preserves_prior_and_inventory():
    source, args = fixture()
    before = source.case.model_dump()
    result = cr.build_contextual_review(source, **args)
    assert (result.existing_count, result.optional_count, result.inventory_count) == (
        2,
        0,
        2,
    )
    assert len(result.rows) == 4
    refs = {r.occurrence_id: r for r in result.rows}
    first = refs[source.exchanges[0].occurrence_id]
    assert first.structural_id and first.business_id
    second = refs[source.exchanges[1].occurrence_id]
    assert second.task_ids and second.structural_id and not second.business_id
    for exchange in source.exchanges[2:4]:
        assert refs[exchange.occurrence_id].disposition == "INVENTORY_ONLY"
    assert result.prior.queue == cr.build_structural_review(source, **args).queue
    assert source.case.model_dump() == before
    assert "SYNTHETIC_PRIVATE" not in result.model_dump_json()
    assert not result.risk_ranked and not result.finding_created
    assert not result.authorization_verified and not result.dispatch_enabled


@pytest.mark.parametrize("budget,optional", [(0, 0), (1, 1), (2, 2), (512, 2)])
def test_budget_changes_selection_not_inventory(budget, optional):
    source, args = fixture()
    report = cr.build_contextual_review(source, **args, extra_budget=budget)
    assert report.existing_count == 2
    assert report.optional_count == optional
    assert report.inventory_count == 2 - optional
    expected = sorted(e.occurrence_id for e in source.exchanges[2:4])[:budget]
    assert [
        r.occurrence_id for r in report.rows if r.disposition == "OPTIONAL_REVIEW"
    ] == expected
    assert report == cr.build_contextual_review(source, **args, extra_budget=budget)


@pytest.mark.parametrize("budget", [True, -1, 513, 1.0, "1", None])
def test_bad_budget_stops_work(monkeypatch, budget):
    source, args = fixture()

    def forbidden(*a, **kw):
        pytest.fail("invalid budget reached scope")

    monkeypatch.setattr(cr, "classify_import_scope", forbidden)
    with pytest.raises(cr.ContextualReviewError, match="^invalid_review_budget$"):
        cr.build_contextual_review(source, **args, extra_budget=budget)


def test_excluded_and_missing_rows_not_selected():
    source, args = setup(
        [
            capture_entry(
                "/api/stock", '{"quantity":1,"unit":"kg"}', host="outside.invalid"
            ),
            capture_entry("/api/range", include_text=False),
        ]
    )
    report = cr.build_contextual_review(source, **args, extra_budget=512)
    assert not report.rows and report.incomplete
    assert report.business.excluded_exchanges == 1
    assert report.business.unassessed_exchanges == 1


def test_report_validation():
    source, args = fixture()
    report = cr.build_contextual_review(source, **args)
    other, other_args = setup([capture_entry()])
    mismatch = cr.analyze_business_data(other, **other_args)
    for changes in (
        {"business": mismatch},
        {"rows": report.rows[:-1]},
        {"existing_count": 0},
        {"extra_budget": 1},
        {"incomplete": not report.incomplete},
        {"risk_ranked": True},
        {"authorization_verified": 0},
    ):
        with pytest.raises(ValidationError):
            cr.ContextualReview(**(dict(report) | changes))


def test_inconsistent_internal_message_rejected(monkeypatch):
    source, args = fixture()
    real = cr.analyze_business_data(source, **args)
    obs = real.observations[0].model_copy(update={"response_message_id": "a" * 64})
    altered = real.model_copy(update={"observations": (obs,) + real.observations[1:]})
    monkeypatch.setattr(cr, "analyze_business_data", lambda *a, **kw: altered)
    with pytest.raises(cr.ContextualReviewError, match="^contextual_message_mismatch$"):
        cr.build_contextual_review(source, **args)


def test_offline(monkeypatch):
    source, args = fixture()

    def forbidden(*a, **kw):
        pytest.fail("unexpected network")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    assert cr.build_contextual_review(source, **args).rows
