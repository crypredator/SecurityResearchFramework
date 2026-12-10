"""Independent pending acceptance; collect after Codex delivers algorithm."""

import itertools
from collections import Counter

import pytest
from test_review_priority_context import fixture

from srf.analyzers import review_priority as algo
from srf.analyzers import review_priority_models as pm
from srf.analyzers.review_priority_context import prepare_review_priority_context
from srf.core.models import identity


def context(specs):
    source, args = fixture()
    acceptance = prepare_review_priority_context(source, **args).acceptance
    groups = {}
    rows = []
    for i, (group, category, existing) in enumerate(specs):
        ref = identity("priority-fixture-occurrence", i)
        groups.setdefault(group, []).append(ref)
        rows.append((ref, i, group, category, existing))
    return pm.ReviewPriorityContext(
        acceptance=acceptance,
        upstream_incomplete=False,
        rows=tuple(
            sorted(
                (
                    pm.ReviewPriorityRow(
                        occurrence_id=ref,
                        business_id=identity("priority-fixture-business", i),
                        request_message_id=identity("priority-fixture-request", i),
                        response_message_id=identity("priority-fixture-response", i),
                        target_group_id=min(groups[group]),
                        category=category,
                        existing_review=existing,
                    )
                    for ref, i, group, category, existing in rows
                ),
                key=lambda row: row.occurrence_id,
            )
        ),
    )


def oracle(ctx, budget):
    covered = [r for r in ctx.rows if r.existing_review]
    remaining = [r for r in ctx.rows if not r.existing_review]
    expected = []
    for _ in range(min(budget, len(remaining))):

        def features(row):
            pair = sum(
                r.target_group_id == row.target_group_id and r.category == row.category
                for r in covered
            )
            target = sum(r.target_group_id == row.target_group_id for r in covered)
            category = any(r.category == row.category for r in covered)
            return (pair != 0, category, target != 0, pair, target, row.occurrence_id)

        best = min(remaining, key=features)
        p, c, t, pn, tn, ref = features(best)
        expected.append(
            pm.ReviewPrioritySelection(
                occurrence_id=ref,
                novel_target_category=not p,
                novel_category=not c,
                novel_target=not t,
                prior_pair_count=pn,
                prior_target_count=tn,
            )
        )
        covered.append(best)
        remaining.remove(best)
    return tuple(expected), tuple(sorted(r.occurrence_id for r in remaining))


@pytest.mark.parametrize("budget", [0, 1, 2, 3, 5, 512])
def test_dynamic_coverage_and_prefix(budget):
    ctx = context(
        [
            ("a", "monetary", True),
            ("a", "monetary", False),
            ("a", "quantity", False),
            ("b", "monetary", False),
            ("b", "monetary", False),
            ("c", "temporal", False),
            ("d", "lifecycle", False),
        ]
    )
    report = algo.prioritize_review(ctx, budget=budget)
    selected, deferred = oracle(ctx, budget)
    assert report.context == ctx
    assert report.selected == selected and report.deferred == deferred
    assert report.budget == budget
    assert report.selected == algo.prioritize_review(ctx, budget=512).selected[:budget]
    assert not report.risk_ranked and not report.finding_created
    assert not report.authorization_verified and not report.sensitivity_verified
    assert not report.evidence_provenance_verified and not report.dispatch_enabled


@pytest.mark.parametrize(
    "specs",
    [
        [],
        [("a", "quantity", True)],
        [("a", "quantity", False)],
        [("a", "quantity", False)] * 4,
        [
            ("a", "quantity", True),
            ("a", "quantity", False),
            ("b", "quantity", False),
            ("b", "temporal", False),
        ],
    ],
)
def test_empty_existing_only_and_repeated_targets(specs):
    ctx = context(specs)
    report = algo.prioritize_review(ctx, budget=512)
    assert (report.selected, report.deferred) == oracle(ctx, 512)


def test_exhaustive_small_cohorts():
    variants = [
        ("a", "monetary", False),
        ("a", "temporal", False),
        ("b", "monetary", False),
        ("a", "monetary", True),
    ]
    for specs in itertools.product(variants, repeat=3):
        ctx = context(specs)
        for budget in (1, 2, 3):
            report = algo.prioritize_review(ctx, budget=budget)
            assert (report.selected, report.deferred) == oracle(ctx, budget)


@pytest.mark.parametrize("budget", [True, -1, 513, 1.0, "1", None])
def test_invalid_budget(budget):
    with pytest.raises(pm.ReviewPriorityError, match="^invalid_priority_budget$"):
        algo.prioritize_review(context([]), budget=budget)


@pytest.mark.parametrize(
    "kind",
    [
        "wrong_type",
        "rows_list",
        "duplicate_row",
        "unknown_extra",
        "wrong_row",
        "invalid_group",
        "invalid_category",
        "bool_flag",
        "bad_digest",
        "duplicate_message",
        "duplicate_business",
        "invalid_acceptance",
        "bool_incomplete",
        "too_many_rows",
    ],
)
def test_unchecked_nested_context_rejected(kind):
    ctx = context([("a", "quantity", False), ("b", "temporal", False)])
    first, second = ctx.rows

    def changed(**kw):
        return ctx.model_copy(update={"rows": (first.model_copy(update=kw), second)})

    variants = {
        "wrong_type": {},
        "rows_list": ctx.model_copy(update={"rows": list(ctx.rows)}),
        "duplicate_row": ctx.model_copy(update={"rows": (first, first)}),
        "unknown_extra": ctx.model_copy(update={"extra": "PRIVATE_MARKER"}),
        "wrong_row": ctx.model_copy(update={"rows": ({}, second)}),
        "invalid_group": changed(target_group_id="f" * 64),
        "invalid_category": changed(category="PRIVATE_MARKER"),
        "bool_flag": changed(existing_review=1),
        "bad_digest": changed(occurrence_id="PRIVATE_MARKER"),
        "duplicate_message": changed(response_message_id=second.response_message_id),
        "duplicate_business": changed(business_id=second.business_id),
        "invalid_acceptance": ctx.model_copy(
            update={
                "acceptance": ctx.acceptance.model_copy(
                    update={"authorization_verified": 0}
                )
            }
        ),
        "bool_incomplete": ctx.model_copy(update={"upstream_incomplete": 0}),
        "too_many_rows": ctx.model_copy(update={"rows": (first,) * 513}),
    }
    with pytest.raises(
        pm.ReviewPriorityError, match="^invalid_priority_context$"
    ) as exc:
        algo.prioritize_review(variants[kind], budget=1)
    assert exc.value.__context__ is None


def test_maximum_bound_and_diversity():
    specs = [
        (str(i % 64), ("monetary", "quantity", "lifecycle", "temporal")[i % 4], False)
        for i in range(512)
    ]
    ctx = context(specs)
    result = algo.prioritize_review(ctx, budget=64)
    rows = {r.occurrence_id: r for r in ctx.rows}
    counts = Counter(rows[s.occurrence_id].target_group_id for s in result.selected)
    assert len(counts) == 64 and set(counts.values()) == {1}
    assert len(result.deferred) == 448
    assert (result.selected, result.deferred) == oracle(ctx, 64)


def test_incompleteness_and_offline(monkeypatch):
    ctx = context([("a", "quantity", False)]).model_copy(
        update={"upstream_incomplete": True}
    )

    def forbidden(*a, **kw):
        pytest.fail("unexpected I/O")

    monkeypatch.setattr("socket.socket", forbidden)
    monkeypatch.setattr("socket.getaddrinfo", forbidden)
    monkeypatch.setattr("builtins.open", forbidden)
    monkeypatch.setattr("subprocess.Popen", forbidden)
    result = algo.prioritize_review(ctx, budget=1)
    assert result.incomplete and len(result.selected) == 1
