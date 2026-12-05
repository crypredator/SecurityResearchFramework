"""Synthetic C3 final-effect premises, not public candidate emission."""

import pytest
from test_idempotency_attempts import attempt_fixture, capture_fixture, own
from test_source_coverage import MARKER

from srf.analyzers._idempotency_attempts import prepare_attempt
from srf.analyzers._idempotency_effects import compare_effects, prepare_final_effect
from srf.analyzers._invariant_rules import build_index
from srf.analyzers.analysis_foundation import FoundationOptions


def effects(run, p):
    assert run.bundle is not None, run.analysis().diagnostics
    index = build_index(run)
    out = []
    for occurrence in run.events:
        attempt = prepare_attempt(run, p, index, occurrence)
        assert attempt.decision == "ready", attempt.reason
        out.append(prepare_final_effect(run, p, index, attempt.attempt))
    return out


@pytest.mark.parametrize(
    "second,first,expected",
    [
        (
            {"effect": "effect-two"},
            {},
            ("potential_duplicate", "different_final_effects"),
        ),
        (
            {"count": 1},
            {"count": 1},
            ("consistent_with_observations", "same_canonical_effect"),
        ),
        (
            {"complete": False},
            {"complete": False},
            ("consistent_with_observations", "same_canonical_effect"),
        ),
        ({}, {}, ("indeterminate", "additional_effect_identity_unknown")),
        (
            {"effect": "effect-two", "count": 1},
            {"count": 1},
            ("indeterminate", "window_count_conflict"),
        ),
        (
            {"effect": "effect-two", "count": 3},
            {},
            ("indeterminate", "window_count_conflict"),
        ),
        (
            {"effect": "effect-two", "complete": False},
            {"complete": False},
            ("potential_duplicate", "different_final_effects"),
        ),
        (
            {"effect": "effect-two", "quantity": 3},
            {},
            ("not_applicable", "different_request_semantics"),
        ),
    ],
)
def test_pair_level_effect_relation(second, first, expected):
    c = capture_fixture(
        [
            attempt_fixture(**first),
            attempt_fixture(**({"attempt": "attempt-two", "admission": 1020} | second)),
        ]
    )
    with own(c) as run:
        a, b = effects(run, c[2])
        assert a.decision == b.decision == "ready", (a.reason, b.reason)
        assert compare_effects(run, a.effect, b.effect) == expected
        assert "effect-one" not in repr(a.effect)
        assert "effect-two" not in run.analysis().model_dump_json()


@pytest.mark.parametrize(
    "changes,expected",
    [
        ({"status": 202}, ("indeterminate", "nonfinal_response")),
        ({"status": 500}, ("indeterminate", "nonfinal_response")),
        ({"terminal": "pending"}, ("indeterminate", "nonfinal_effect")),
        ({"terminal": "cancelled"}, ("indeterminate", "nonfinal_effect")),
        ({"canonical": False}, ("indeterminate", "canonical_identity_unknown")),
        ({"reversed": True}, ("not_applicable", "reversal_observed")),
        ({"canonical": None}, ("indeterminate", "missing_final_evidence")),
        ({"reversed": None}, ("indeterminate", "missing_final_evidence")),
        ({"effect": MARKER}, ("indeterminate", "missing_final_evidence")),
        ({"effect": None}, ("indeterminate", "missing_final_evidence")),
        ({"count": 0}, ("indeterminate", "window_count_conflict")),
    ],
)
def test_no_final_effect_from_http_success_or_unresolved_guards(changes, expected):
    c = capture_fixture([attempt_fixture(**changes)])
    with own(c) as run:
        outcome = effects(run, c[2])[0]
        assert (outcome.decision, outcome.reason) == expected
        assert outcome.effect is None


def test_effect_pair_from_another_owner_is_not_transferable():
    c = capture_fixture([attempt_fixture(), attempt_fixture(attempt="attempt-two")])
    with own(c) as first:
        a, b = effects(first, c[2])
        with own(c) as second:
            assert compare_effects(second, a.effect, b.effect) == (
                "indeterminate",
                "closed_context",
            )
    assert compare_effects(first, a.effect, b.effect) == (
        "indeterminate",
        "closed_context",
    )


def test_final_effect_budget_checked_before_pair():
    c = capture_fixture([attempt_fixture(), attempt_fixture(attempt="attempt-two")])
    # Each attempt uses three premise checks, five final-effect checks.
    with own(c, FoundationOptions(max_comparisons=16)) as run:
        a, b = effects(run, c[2])
        assert a.decision == b.decision == "ready", (a.reason, b.reason)
        assert compare_effects(run, a.effect, b.effect) == (
            "indeterminate",
            "comparison_limit",
        )
        assert run.analysis().summary.comparisons == 16


def plan(run, assessments, **kw):
    from srf.analyzers._idempotency_effects import plan_window_group

    return plan_window_group(
        run,
        tuple(assessments),
        **({"max_members": 128, "remaining_evaluations": 100} | kw),
    )


def test_third_authoritative_count_refutes_pair_before_publication():
    c = capture_fixture(
        [
            attempt_fixture(complete=False),
            attempt_fixture(attempt="attempt-two", effect="effect-two", complete=False),
            attempt_fixture(attempt="attempt-three", count=1),
        ]
    )
    with own(c) as run:
        results = effects(run, c[2])
        assert all(r.decision == "ready" for r in results)
        assert (
            compare_effects(run, results[0].effect, results[1].effect)[0]
            == "potential_duplicate"
        )
        group = plan(run, results)
        assert group.decision == "indeterminate"
        assert group.reason == "window_count_conflict"
        assert not group.pairs


def test_repeated_canonical_effect_uses_existing_representative():
    c = capture_fixture(
        [
            attempt_fixture(),
            attempt_fixture(attempt="attempt-two", effect="effect-two"),
            attempt_fixture(attempt="attempt-three", effect="effect-two"),
        ]
    )
    with own(c) as run:
        group = plan(run, effects(run, c[2]))
        assert group.decision == "ready"
        assert group.pairs == ((0, 1), (1, 2))


def test_duplicate_nonanchor_attempt_is_not_independent():
    c = capture_fixture(
        [
            attempt_fixture(),
            attempt_fixture(attempt="attempt-two", effect="effect-two"),
            attempt_fixture(attempt="attempt-two", effect="effect-two", admission=1011),
        ]
    )
    with own(c) as run:
        group = plan(run, effects(run, c[2]))
        assert group.reason == "attempt_not_distinct" and not group.pairs


def test_group_planning_does_not_skip_nonfinal_member():
    c = capture_fixture(
        [
            attempt_fixture(),
            attempt_fixture(attempt="attempt-two", effect="effect-two"),
            attempt_fixture(attempt="attempt-three", terminal="pending"),
        ]
    )
    with own(c) as run:
        group = plan(run, effects(run, c[2]))
        assert group.reason == "group_final_evidence_unknown"
        assert not group.pairs


@pytest.mark.parametrize(
    "kw,reason",
    [
        ({"max_members": 1}, "group_members_limit"),
        ({"remaining_evaluations": 0}, "evaluation_limit"),
    ],
)
def test_group_limits_before_pair_planning(kw, reason):
    c = capture_fixture([attempt_fixture(), attempt_fixture(attempt="attempt-two")])
    with own(c) as run:
        results = effects(run, c[2])
        before = run.analysis().summary.comparisons
        group = plan(run, results, **kw)
        assert group.reason == reason and not group.pairs
        assert run.analysis().summary.comparisons == before
