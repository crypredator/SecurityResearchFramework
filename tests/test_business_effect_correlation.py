"""Pending independent C2 acceptance; collect after algorithm delivery."""

from itertools import product

import pytest
from test_business_effect_context import capture, prepare

from srf.analyzers import business_effect_context as ec
from srf.analyzers import business_effect_correlation as algo
from srf.analyzers import business_effect_models as em
from srf.core.models import identity


def read(second, state="draft", **kw):
    return capture(body='{"state":"' + state + '"}', second=second, **kw)


def mutation(second, **kw):
    return capture(body='{"success":true}', second=second, method="PATCH", **kw)


def test_order_not_har_position_and_exact_refs():
    ctx = prepare([read(3, "approved"), mutation(2), read(1)])
    report = algo.correlate_business_effects(ctx)
    b, op, a = sorted(ctx.rows, key=lambda r: r.exporter_bounds_us)
    (item,) = report.evaluations
    assert (item.before_id, item.operation_id, item.after_id) == (
        b.occurrence_id,
        op.occurrence_id,
        a.occurrence_id,
    )
    assert item.outcome == "different_snapshot_values"
    assert item.reason == "ordered_adjacent_snapshots"
    assert item.id == em.effect_evaluation_id(
        ctx.acceptance,
        op.occurrence_id,
        b.occurrence_id,
        a.occurrence_id,
        item.outcome,
        item.reason,
    )
    assert report.context == ctx and not report.incomplete
    assert report == algo.correlate_business_effects(ctx)
    for flag in (
        "backend_effect_verified",
        "resource_identity_verified",
        "causality_verified",
        "authorization_verified",
        "evidence_provenance_verified",
        "invariant_violation_verified",
        "finding_created",
        "dispatch_enabled",
    ):
        assert getattr(report, flag) is False
    assert item.state == "REVIEW_ONLY" and len(item.questions) == 5


def test_equal_is_not_no_backend_effect():
    report = algo.correlate_business_effects(prepare([read(1), mutation(2), read(3)]))
    assert report.equal_rows == 1 and not report.different_rows
    assert report.evaluations[0].outcome == "equal_snapshot_values"
    assert not report.backend_effect_verified


@pytest.mark.parametrize(
    "kind,reason",
    [
        ("missing_before", "missing_neighbor"),
        ("missing_after", "missing_neighbor"),
        ("barrier", "barrier_neighbor"),
        ("second_mutation", "barrier_neighbor"),
        ("unavailable", "unavailable_snapshot"),
        ("overlap", "overlapping_intervals"),
        ("untimed", "unknown_order"),
        ("other_target", "missing_neighbor"),
        ("scope_gap", "capture_scope_gap"),
        ("redirect", "barrier_neighbor"),
        ("async", "barrier_neighbor"),
        ("touch", "overlapping_intervals"),
    ],
)
def test_abstention_controls(kind, reason):
    b, op, a = read(1), mutation(3), read(5, "approved")
    entries = [b, op, a]
    if kind == "missing_before":
        entries.remove(b)
    elif kind == "missing_after":
        entries.remove(a)
    elif kind == "barrier":
        entries.append(capture(second=2, method="HEAD"))
    elif kind == "second_mutation":
        entries.append(mutation(2))
    elif kind == "unavailable":
        entries.append(capture(second=4, include_text=False))
    elif kind == "overlap":
        entries.append(read(3))
    elif kind == "untimed":
        a["startedDateTime"] = "2026-01-01T00:00:05Z"
    elif kind == "other_target":
        a["request"]["url"] += "?variant=other"
    elif kind == "scope_gap":
        entries.append(capture(second=2, host="outside.invalid"))
    elif kind == "redirect":
        entries.append(capture(second=2, redirect="https://example.invalid/next"))
    elif kind == "async":
        entries.append(mutation(4, status=202))
    elif kind == "touch":
        b["time"] = 1996  # fractional milliseconds + exporter padding touch at t=2.998s
    ctx = prepare(entries)
    result = algo.correlate_business_effects(ctx)
    assert result.abstained_rows == result.mutation_rows
    assert {e.reason for e in result.evaluations} == {reason}
    assert all(e.before_id is e.after_id is None for e in result.evaluations)
    assert result.incomplete


def test_nearest_read_only_and_shared_snapshot():
    ctx = prepare(
        [
            read(0, "old"),
            read(1),
            mutation(2),
            read(3, "approved"),
            mutation(4),
            read(5, "approved"),
            read(6, "new"),
        ]
    )
    result = algo.correlate_business_effects(ctx)
    order = sorted(ctx.rows, key=lambda r: r.exporter_bounds_us)
    by_op = {e.operation_id: e for e in result.evaluations}
    first, second = by_op[order[2].occurrence_id], by_op[order[4].occurrence_id]
    assert (first.before_id, first.after_id) == (
        order[1].occurrence_id,
        order[3].occurrence_id,
    )
    assert (second.before_id, second.after_id) == (
        order[3].occurrence_id,
        order[5].occurrence_id,
    )
    assert first.outcome == "different_snapshot_values"
    assert second.outcome == "equal_snapshot_values"


def test_local_unknown_order_does_not_block_other_group():
    untimed = capture("/api/elsewhere", second=4)
    untimed["startedDateTime"] = "2026-01-01T00:00:04Z"
    ctx = prepare([read(1), mutation(2), read(3, "approved"), untimed])
    result = algo.correlate_business_effects(ctx)
    assert result.different_rows == 1 and result.incomplete


def test_no_mutations():
    ctx = prepare([read(1), read(2, "approved")])
    result = algo.correlate_business_effects(ctx)
    assert not result.evaluations and not result.mutation_rows
    assert not result.incomplete


def synthetic(roles):
    """Build bounded valid contexts without depending on import or algorithm."""
    acceptance = prepare([read(1)]).acceptance
    ids = [identity("effect-fixture-occ", i) for i in range(len(roles))]
    anchor = min(ids) if ids else None
    state_groups = {}
    for i, role in enumerate(roles):
        if role in ("a", "b"):
            state_groups.setdefault(role, []).append(ids[i])
    rows = []
    for i, role in enumerate(roles):
        read_role = role in ("a", "b", "u")
        rows.append(
            ec.BusinessEffectRow(
                occurrence_id=ids[i],
                request_message_id=identity("effect-fixture-req", i),
                response_message_id=identity("effect-fixture-res", i),
                target_group_id=anchor,
                method="GET" if read_role else "PATCH",
                response_status=403 if role == "x" else 200,
                redirect_observed=False,
                role="read_snapshot"
                if read_role
                else "mutation_response"
                if role == "m"
                else "barrier",
                snapshot="available"
                if role in ("a", "b")
                else "unavailable"
                if role == "u"
                else "not_applicable",
                state_group_id=min(state_groups[role]) if role in ("a", "b") else None,
                exporter_bounds_us=(i * 100, i * 100 + 10),
            )
        )
    return ec.BusinessEffectContext(
        acceptance=acceptance,
        rows=tuple(sorted(rows, key=lambda r: r.occurrence_id)),
        import_complete=True,
        scoped_exchanges=len(rows),
        excluded_exchanges=0,
        unknown_exchanges=0,
        unprojected_exchanges=0,
        unavailable_snapshots=roles.count("u"),
        unknown_intervals=0,
        unknown_responses=0,
        incomplete="u" in roles,
    )


def test_exhaustive_local_adjacency():
    # Independent truth table for every four-neighbor role/state combination.
    for left, right in product(("a", "b", "u", "m", "x"), repeat=2):
        ctx = synthetic((left, "m", right))
        rows = sorted(ctx.rows, key=lambda r: r.exporter_bounds_us)
        result = algo.correlate_business_effects(ctx)
        item = next(
            e for e in result.evaluations if e.operation_id == rows[1].occurrence_id
        )
        if left in ("m", "x") or right in ("m", "x"):
            assert (item.outcome, item.reason) == ("abstained", "barrier_neighbor")
        elif "u" in (left, right):
            assert (item.outcome, item.reason) == ("abstained", "unavailable_snapshot")
        else:
            assert item.outcome == (
                "equal_snapshot_values"
                if left == right
                else "different_snapshot_values"
            )


def test_maximum_bound_all_operations_accounted():
    ctx = synthetic(tuple("m" for _ in range(ec.MAX_ROWS)))
    result = algo.correlate_business_effects(ctx)
    assert result.mutation_rows == result.abstained_rows == ec.MAX_ROWS
    assert len(result.evaluations) == ec.MAX_ROWS
    assert tuple(e.operation_id for e in result.evaluations) == tuple(
        r.occurrence_id for r in ctx.rows
    )


@pytest.mark.parametrize(
    "kind",
    [
        "wrong_type",
        "list_rows",
        "extra",
        "duplicate",
        "too_many",
        "wrong_row",
        "bad_digest",
        "wrong_role",
        "wrong_group",
        "bool_status",
        "bool_redirect",
        "list_bounds",
        "bool_bounds",
        "reverse_bounds",
        "bool_count",
        "false_acceptance",
        "authority_zero",
        "wrong_state_group",
    ],
)
def test_unchecked_context_rejected(kind):
    ctx = synthetic(("a", "m", "b"))
    row = next(r for r in ctx.rows if r.role == "read_snapshot")

    def altered(**kw):
        return ctx.model_copy(
            update={
                "rows": tuple(
                    r.model_copy(update=kw) if r == row else r for r in ctx.rows
                )
            }
        )

    variants = {
        "wrong_type": {},
        "list_rows": ctx.model_copy(update={"rows": list(ctx.rows)}),
        "extra": ctx.model_copy(update={"unexpected": "PRIVATE_MARKER"}),
        "duplicate": ctx.model_copy(update={"rows": (row, row)}),
        "too_many": ctx.model_copy(update={"rows": (row,) * (ec.MAX_ROWS + 1)}),
        "wrong_row": ctx.model_copy(update={"rows": ({},)}),
        "bad_digest": altered(occurrence_id="PRIVATE_MARKER"),
        "wrong_role": altered(role="mutation_response"),
        "wrong_group": altered(target_group_id="f" * 64),
        "bool_status": altered(response_status=True),
        "bool_redirect": altered(redirect_observed=0),
        "list_bounds": altered(exporter_bounds_us=[0, 10]),
        "bool_bounds": altered(exporter_bounds_us=(False, 10)),
        "reverse_bounds": altered(exporter_bounds_us=(10, 0)),
        "bool_count": ctx.model_copy(update={"unknown_responses": False}),
        "false_acceptance": ctx.model_copy(
            update={
                "acceptance": ctx.acceptance.model_copy(
                    update={"analyst_accepted": False}
                )
            }
        ),
        "authority_zero": ctx.model_copy(update={"causality_verified": 0}),
        "wrong_state_group": altered(state_group_id="f" * 64),
    }
    with pytest.raises(ec.BusinessEffectError, match="^invalid_effect_context$") as exc:
        algo.correlate_business_effects(variants[kind])
    assert exc.value.__context__ is None


def test_offline_and_private_metadata(monkeypatch):
    ctx = prepare(
        [read(1, "PRIVATE_MARKER_BEFORE"), mutation(2), read(3, "PRIVATE_MARKER_AFTER")]
    )

    def forbidden(*a, **kw):
        pytest.fail("unexpected I/O")

    monkeypatch.setattr("socket.socket", forbidden)
    monkeypatch.setattr("socket.getaddrinfo", forbidden)
    monkeypatch.setattr("builtins.open", forbidden)
    monkeypatch.setattr("subprocess.Popen", forbidden)
    report = algo.correlate_business_effects(ctx)
    assert report.different_rows == 1
    assert "PRIVATE_MARKER" not in report.model_dump_json() + repr(report)


@pytest.mark.parametrize("kind", ["partial", "excluded", "unknown", "unprojected"])
def test_global_capture_gap_has_precedence(kind):
    ctx = synthetic(("a", "m", "b"))
    changes = {"incomplete": True}
    if kind == "partial":
        changes["import_complete"] = False
    elif kind == "excluded":
        changes["excluded_exchanges"] = 1
    elif kind == "unknown":
        changes["unknown_exchanges"] = 1
    else:
        changes.update(unprojected_exchanges=1, scoped_exchanges=4)
    altered = ec.BusinessEffectContext(**(dict(ctx) | changes))
    result = algo.correlate_business_effects(altered)
    assert result.evaluations[0].reason == "capture_scope_gap"
    assert result.abstained_rows == 1 and result.incomplete


def test_overlap_elsewhere_in_same_group_is_conservative():
    ctx = prepare([read(1), mutation(2), read(3, "approved"), read(5), read(5)])
    result = algo.correlate_business_effects(ctx)
    assert result.evaluations[0].reason == "overlapping_intervals"


def test_empty_context():
    ctx = synthetic(())
    result = algo.correlate_business_effects(ctx)
    assert result.context == ctx and not result.evaluations
    assert result.mutation_rows == result.abstained_rows == 0
    assert not result.incomplete


@pytest.mark.parametrize(
    "kind",
    [
        "bad_version",
        "bad_import_complete",
        "bad_incomplete",
        "bad_method",
        "bad_snapshot",
        "missing_field",
        "oversized_bound",
        "extra_row_field",
    ],
)
def test_additional_defensive_validation(kind):
    ctx = synthetic(("a", "m", "b"))
    row = ctx.rows[0]

    def replace_row(value):
        return ctx.model_copy(update={"rows": (value,) + ctx.rows[1:]})

    if kind == "bad_version":
        altered = ctx.model_copy(update={"schema_version": "PRIVATE_MARKER"})
    elif kind == "bad_import_complete":
        altered = ctx.model_copy(update={"import_complete": 1})
    elif kind == "bad_incomplete":
        altered = ctx.model_copy(update={"incomplete": 0})
    elif kind == "missing_field":
        fields = dict(row)
        del fields["method"]
        altered = replace_row(ec.BusinessEffectRow.model_construct(**fields))
    else:
        changes = {
            "bad_method": {"method": "PRIVATE_MARKER"},
            "bad_snapshot": {"snapshot": "PRIVATE_MARKER"},
            "oversized_bound": {"exporter_bounds_us": (0, 10**30)},
            "extra_row_field": {"unexpected": "PRIVATE_MARKER"},
        }[kind]
        altered = replace_row(row.model_copy(update=changes))
    with pytest.raises(ec.BusinessEffectError, match="^invalid_effect_context$") as exc:
        algo.correlate_business_effects(altered)
    assert exc.value.__context__ is None
