"""Independent tests for C2 output membership and metadata invariants."""

import pytest
from pydantic import ValidationError
from test_business_effect_context import capture, prepare

from srf.analyzers import business_effect_models as em


def fixture(equal=False):
    ctx = prepare(
        [
            capture(body='{"state":"PRIVATE_BEFORE"}', second=1),
            capture(body='{"success":true}', method="PATCH", second=2),
            capture(
                body='{"state":"PRIVATE_BEFORE"}'
                if equal
                else '{"state":"PRIVATE_AFTER"}',
                second=3,
            ),
        ]
    )
    before, operation, after = sorted(ctx.rows, key=lambda row: row.exporter_bounds_us)
    return ctx, before, operation, after


def evaluation(ctx, operation, before=None, after=None, *, outcome, reason):
    op = operation.occurrence_id
    b = before.occurrence_id if before else None
    a = after.occurrence_id if after else None
    return em.BusinessEffectEvaluation(
        id=em.effect_evaluation_id(ctx.acceptance, op, b, a, outcome, reason),
        operation_id=op,
        before_id=b,
        after_id=a,
        outcome=outcome,
        reason=reason,
    )


def report(ctx, item):
    return em.BusinessEffectReport(
        context=ctx,
        evaluations=(item,),
        mutation_rows=1,
        different_rows=int(item.outcome == "different_snapshot_values"),
        equal_rows=int(item.outcome == "equal_snapshot_values"),
        abstained_rows=int(item.outcome == "abstained"),
        incomplete=ctx.incomplete or item.outcome == "abstained",
    )


@pytest.mark.parametrize("equal", [True, False])
def test_resolved_report(equal):
    ctx, b, op, a = fixture(equal)
    outcome = "equal_snapshot_values" if equal else "different_snapshot_values"
    item = evaluation(
        ctx, op, b, a, outcome=outcome, reason="ordered_adjacent_snapshots"
    )
    result = report(ctx, item)
    assert result.evaluations == (item,)
    assert result.mutation_rows == result.equal_rows + result.different_rows == 1
    assert not result.incomplete and not result.backend_effect_verified
    assert not result.causality_verified and not result.resource_identity_verified
    assert not result.authorization_verified and not result.evidence_provenance_verified
    assert not result.invariant_violation_verified and not result.finding_created
    assert not result.dispatch_enabled
    assert "PRIVATE_BEFORE" not in result.model_dump_json()
    assert "PRIVATE_AFTER" not in repr(result)
    assert len(item.questions) == 5


def test_abstained_report_and_fixed_reason():
    ctx, _, op, _ = fixture()
    item = evaluation(ctx, op, outcome="abstained", reason="unknown_order")
    result = report(ctx, item)
    assert result.incomplete and result.abstained_rows == 1
    assert item.before_id is item.after_id is None
    with pytest.raises(ValidationError):
        em.BusinessEffectEvaluation(**(dict(item) | {"before_id": op.occurrence_id}))
    with pytest.raises(ValidationError):
        em.BusinessEffectEvaluation(
            **(dict(item) | {"reason": "ordered_adjacent_snapshots"})
        )


def test_report_rejects_bad_binding_counts_and_authority():
    ctx, b, op, a = fixture()
    item = evaluation(
        ctx,
        op,
        b,
        a,
        outcome="different_snapshot_values",
        reason="ordered_adjacent_snapshots",
    )
    result = report(ctx, item)
    for changes in (
        {"evaluations": ()},
        {"evaluations": (item, item)},
        {"equal_rows": 1},
        {"incomplete": True},
        {"backend_effect_verified": True},
        {"authorization_verified": 0},
        {"evaluations": (item.model_copy(update={"id": "a" * 64}),)},
    ):
        with pytest.raises(ValidationError):
            em.BusinessEffectReport(**(dict(result) | changes))


@pytest.mark.parametrize(
    "kind", ["wrong_outcome", "reverse_time", "missing_ref", "wrong_role"]
)
def test_resolved_evidence_rejected(kind):
    ctx, b, op, a = fixture()
    if kind == "wrong_outcome":
        item = evaluation(
            ctx,
            op,
            b,
            a,
            outcome="equal_snapshot_values",
            reason="ordered_adjacent_snapshots",
        )
    elif kind == "reverse_time":
        item = evaluation(
            ctx,
            op,
            a,
            b,
            outcome="different_snapshot_values",
            reason="ordered_adjacent_snapshots",
        )
    elif kind == "missing_ref":
        item = evaluation(
            ctx,
            op,
            b.model_copy(update={"occurrence_id": "a" * 64}),
            a,
            outcome="different_snapshot_values",
            reason="ordered_adjacent_snapshots",
        )
    else:
        item = evaluation(
            ctx,
            op,
            b,
            a,
            outcome="different_snapshot_values",
            reason="ordered_adjacent_snapshots",
        )
        ctx = ctx.model_copy(
            update={
                "rows": tuple(
                    r.model_copy(update={"role": "barrier"})
                    if r.occurrence_id == b.occurrence_id
                    else r
                    for r in ctx.rows
                )
            }
        )
    with pytest.raises(ValidationError):
        report(ctx, item)
