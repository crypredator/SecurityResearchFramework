"""Independent tests for the opt-in prioritized review companion."""

import pytest
from pydantic import ValidationError
from test_business_data_context import setup
from test_resource_shape_context import capture_entry
from test_review_priority_context import fixture

from srf.analyzers import prioritized_review as pr


def test_single_fresh_inventory_and_complete_membership(monkeypatch):
    source, args = fixture()
    before = source.case.model_dump()
    original = pr.build_contextual_review
    calls = []

    def spy(*a, **kw):
        calls.append(kw["extra_budget"])
        return original(*a, **kw)

    monkeypatch.setattr(pr, "build_contextual_review", spy)
    report = pr.build_prioritized_review(source, **args, extra_budget=2)
    assert calls == [0]
    assert report.inventory.existing_count == 1
    assert report.inventory.inventory_count == 3
    assert len(report.plan.selected) == 2
    assert len(report.plan.deferred) == 1
    assert report.plan.incomplete
    assert source.case.model_dump() == before
    assert not report.plan.finding_created and not report.plan.authorization_verified
    assert "private=ONE" not in report.model_dump_json()


def test_preserves_existing_nonbusiness_review_and_budget_prefix():
    source, args = setup(
        [
            capture_entry("/api/widgets/37", '{"id":37}'),
            capture_entry("/api/data", '{"amount":2,"currency":"EUR"}'),
            capture_entry("/api/data", '{"amount":3,"currency":"EUR"}'),
            capture_entry("/api/stock", '{"quantity":2,"unit":"kg"}'),
        ]
    )
    zero = pr.build_prioritized_review(source, **args)
    one = pr.build_prioritized_review(source, **args, extra_budget=1)
    all_rows = pr.build_prioritized_review(source, **args, extra_budget=512)
    assert zero.inventory == one.inventory == all_rows.inventory
    assert zero.inventory.existing_count == 1
    assert len(zero.plan.context.rows) == 3
    assert not zero.plan.selected and len(zero.plan.deferred) == 3
    assert one.plan.selected == all_rows.plan.selected[:1]
    assert len(all_rows.plan.selected) == 3 and not all_rows.plan.deferred


def test_bad_budget_precedes_analysis(monkeypatch):
    source, args = fixture()

    def forbidden(*a, **kw):
        pytest.fail("invalid budget reached inventory")

    monkeypatch.setattr(pr, "build_contextual_review", forbidden)
    with pytest.raises(pr.ReviewPriorityError, match="^invalid_priority_budget$"):
        pr.build_prioritized_review(source, **args, extra_budget=True)


def test_inconsistent_plan_binding_rejected(monkeypatch):
    source, args = fixture()
    original = pr.prioritize_review

    def wrong(ctx, *, budget):
        return original(ctx, budget=0)

    monkeypatch.setattr(pr, "prioritize_review", wrong)
    with pytest.raises(pr.ReviewPriorityError, match="^invalid_priority_plan_binding$"):
        pr.build_prioritized_review(source, **args, extra_budget=1)


def test_model_rejects_mixed_imports_and_nonzero_inventory_budget():
    source, args = fixture()
    report = pr.build_prioritized_review(source, **args)
    other, other_args = setup([capture_entry()])
    different = pr.build_prioritized_review(other, **other_args)
    with pytest.raises(ValidationError):
        pr.PrioritizedReview(inventory=report.inventory, plan=different.plan)
    nonzero = pr.build_contextual_review(source, **args, extra_budget=1)
    with pytest.raises(ValidationError):
        pr.PrioritizedReview(inventory=nonzero, plan=report.plan)
