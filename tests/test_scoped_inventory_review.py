"""Retained inventory evidence, scope, and explicit business review navigation."""

from dataclasses import replace
from tkinter import ttk

import pytest
from pydantic import ValidationError
from test_business_effect_context import capture, setup
from test_gui import _drain, _tk_root
from test_guided_verification import CONFLICT, IDEMPOTENCY, RELATION
from test_verification_gui import bound, configure, drain, pump

from srf.analyzers import _shared_application_analysis as shared
from srf.analyzers import (
    analyze_business_data,
    analyze_business_effects,
    analyze_research,
    build_research_review,
    reconstruct_application,
)
from srf.gui import controller as gc
from srf.gui.app import Application
from srf.gui.scoped_inventory_view import inventory_rows
from srf.gui.verification_controller import VerificationController


def entries():
    path = "/api/order?private=ONE"
    return [
        capture(path, '{"state":"PRIVATE_DRAFT","revision":1}', second=1),
        capture(path, '{"ok":true}', method="PATCH", second=2),
        capture(path, '{"state":"PRIVATE_DONE","revision":2}', second=3),
        capture("/api/order?private=TWO", '{"amount":2,"currency":"EUR"}', second=4),
        capture("/api/unknown", '{"ok":true}', method="POST", second=5),
    ]


def session_for(source, args, report):
    return gc.Session(
        source,
        analyze_research(source),
        scope_acceptance=args["acceptance"],
        inventory_review=report.inventory,
    )


def test_one_pass_exact_retained_reports_and_rows(monkeypatch):
    source, args = setup(entries())
    app = reconstruct_application(source, **args)
    business = analyze_business_data(source, **args)
    effects = analyze_business_effects(source, **args)
    native = shared.analyze_pipeline
    calls = []

    def spy(value):
        calls.append(value)
        return native(value)

    monkeypatch.setattr(shared, "analyze_pipeline", spy)
    before = source.case.model_dump()
    report = build_research_review(source, **args)
    assert calls == [source]
    assert (
        report.inventory.application,
        report.inventory.business,
        report.inventory.effects,
    ) == (app, business, effects)
    assert source.case.model_dump() == before
    assert (app.target_count, app.operation_count) == (3, 4)
    routes, data, state = inventory_rows(session_for(source, args, report))
    assert [r[0] for r in routes] == list(range(5))
    assert [r[3] for r in routes] == [2, 1, 2, 1, 1]
    assert all("private=" not in r[2] for r in routes)
    assert data == ((0, "lifecycle", 2), (2, "lifecycle", 2), (3, "monetary", 2))
    assert state == (
        (1, 0, 2, "different_snapshot_values", "ordered_adjacent_snapshots"),
        (4, None, None, "abstained", "missing_neighbor"),
    )
    output = report.model_dump_json() + repr(report)
    for marker in (
        "PRIVATE_DRAFT",
        "PRIVATE_DONE",
        "private=ONE",
        "private=TWO",
        "example.invalid",
    ):
        assert marker not in output
    assert (
        not effects.backend_effect_verified and not effects.invariant_violation_verified
    )


def test_scope_gap_preserves_abstention_and_excludes_rows():
    source, args = setup(
        entries() + [capture("/api/outside", host="outside.invalid", second=6)]
    )
    report = build_research_review(source, **args)
    routes, _, state = inventory_rows(session_for(source, args, report))
    assert len(routes) == 5 and report.incomplete
    assert all(r[1:] == (None, None, "abstained", "capture_scope_gap") for r in state)
    assert "outside.invalid" not in repr(routes)


def test_mismatched_import_and_inventory_rejected():
    source, args = setup(entries())
    report = build_research_review(source, **args)
    other, other_args = setup([capture("/api/other")])
    wrong = build_research_review(other, **other_args)
    inv = report.inventory
    with pytest.raises(ValidationError, match="invalid_inventory_binding"):
        type(inv)(**(dict(inv) | {"business": wrong.inventory.business}))
    with pytest.raises(ValidationError, match="invalid_research_review_binding"):
        type(report)(**(dict(report) | {"inventory": wrong.inventory}))
    s = session_for(source, args, report)
    with pytest.raises(ValueError, match="invalid_inventory_reference"):
        inventory_rows(replace(s, imported=other))
    with pytest.raises(ValueError, match="invalid_inventory_binding"):
        inventory_rows(replace(s, scope_acceptance=other_args["acceptance"]))


def test_replacement_failure_clears_inventory(monkeypatch):
    source, args = setup(entries())
    ctl = gc.AnalysisController()
    ctl.session = gc.Session(source, analyze_research(source))
    assert ctl.start_review(args["manifest"], analyst_accepted=True)
    assert _drain(ctl)[0].stage == "Review finished"
    assert ctl.session.inventory_review is not None
    monkeypatch.setattr(gc, "build_research_review", lambda *a, **kw: None)
    assert ctl.start_review(args["manifest"], analyst_accepted=True)
    assert _drain(ctl)[0].stage == "Review failed. Check scope and import."
    assert ctl.session.inventory_review is None


@pytest.mark.parametrize("rule", [RELATION, IDEMPOTENCY, CONFLICT])
def test_existing_business_verification_from_inventory(monkeypatch, tmp_path, rule):
    source, args, binding = bound(monkeypatch, tmp_path, rule)
    ctl = gc.AnalysisController()
    ctl.session = gc.Session(
        source, analyze_research(source), source_path=binding["source_path"]
    )
    assert ctl.start_review(binding["manifest"], analyst_accepted=True)
    assert _drain(ctl)[0].stage == "Review finished"
    routes, _, _ = inventory_rows(ctl.session)
    assert tuple(r[0] for r in routes) == args["positions"]
    c = VerificationController(source, **binding)
    configure(c, args)
    assert c.evaluate()
    assert drain(c).value.disposition == "HOLD_UNRESOLVED"
    assert c.accept_context() and c.evaluate()
    result = drain(c).value
    assert result.disposition == "HOLD_CONDITIONAL_SUPPORT"
    assert not result.confirmation_allowed and not source.case.findings
    c.close()


def test_tk_snapshot_navigation(monkeypatch):
    source, args = setup(entries())
    report = build_research_review(source, **args)
    root = _tk_root()
    app = None
    try:
        app = Application(root)
        app.controller.session = session_for(source, args, report)
        app.show("Scoped Inventory")
        tabs = next(w for w in app.body.winfo_children() if isinstance(w, ttk.Notebook))
        frame = tabs.nametowidget(tabs.tabs()[2])
        table = next(
            w
            for box in frame.winfo_children()
            if isinstance(box, ttk.Frame)
            for w in box.winfo_children()
            if isinstance(w, ttk.Treeview)
        )
        pair = next(
            w
            for w in frame.winfo_children()
            if isinstance(w, ttk.Button)
            and w.cget("text") == "Review selected snapshot pair"
        )
        table.selection_set("1")
        pair.invoke()
        assert app.section == "Scoped Inventory"
        table.selection_set("0")
        pair.invoke()
        pump(root, app.workspace)
        assert app.section == "Findings" and app.workspace.positions.get() == "0,2"
        assert app.workspace.controller.accepted is None
        assert app.workspace.controller.result is None
    finally:
        if app is not None:
            app.close()
        else:
            root.destroy()


def test_gui_manual_pair_and_selection_limit():
    from srf.gui.scoped_inventory_view import scoped_inventory_view

    source, args = setup(entries())
    report = build_research_review(source, **args)
    root = _tk_root()
    try:
        calls = []
        scoped_inventory_view(
            root, session_for(source, args, report), False, calls.append
        )
        tabs = next(w for w in root.winfo_children() if isinstance(w, ttk.Notebook))
        frame = tabs.nametowidget(tabs.tabs()[0])
        table = next(
            w
            for box in frame.winfo_children()
            if isinstance(box, ttk.Frame)
            for w in box.winfo_children()
            if isinstance(w, ttk.Treeview)
        )
        button = next(w for w in frame.winfo_children() if isinstance(w, ttk.Button))
        button.invoke()
        assert not calls
        table.selection_set("0", "1", "2")
        button.invoke()
        assert not calls
        table.selection_set("2", "0")
        button.invoke()
        assert calls == [(0, 2)]
    finally:
        root.destroy()


def test_invalid_observation_membership_and_accounting():
    source, args = setup(entries())
    inv = build_research_review(source, **args).inventory
    for changes, diagnostic in (
        ({"incomplete": not inv.incomplete}, "invalid_inventory_completeness"),
        (
            {
                "business": inv.business.model_copy(
                    update={
                        "observations": (),
                        "omitted_observations": inv.business.matched_rows,
                        "incomplete": True,
                    }
                )
            },
            "invalid_inventory_observations",
        ),
        (
            {
                "business": inv.business.model_copy(
                    update={
                        "scoped_exchanges": inv.business.scoped_exchanges + 1,
                        "unsupported_exchanges": inv.business.unsupported_exchanges + 1,
                    }
                )
            },
            "invalid_inventory_membership",
        ),
    ):
        with pytest.raises(ValidationError, match=diagnostic):
            type(inv)(**(dict(inv) | changes))
