"""Consolidated review and explicit policy verification regression."""

import json
from dataclasses import replace
from tkinter import ttk

import pytest
from pydantic import ValidationError
from test_business_effect_context import capture, setup
from test_gui import _drain, _tk_root
from test_guided_verification import FIELD, OPERATION, reencode
from test_verification_gui import bound, configure, drain, pump

from srf.analyzers import _shared_application_analysis as shared
from srf.analyzers import (
    analyze_research,
    build_extended_policy_review,
    build_research_review,
    build_review_queue,
)
from srf.gui import controller as gc
from srf.gui.app import Application
from srf.gui.policy_review_view import policy_rows
from srf.gui.verification_controller import VerificationController


def test_one_native_pass_exact_existing_reports(monkeypatch):
    source, args = setup(
        [
            capture(body='{"password":"SYNTHETIC_OFFLINE_MARKER"}'),
            capture("/api/loans?user_id=OTHER", second=1),
            capture("/api/manual", '{"summary":"fixture"}', second=2),
            capture("/api/denied", status=403, second=3),
        ]
    )
    old_queue = build_review_queue(source, **args)
    old_policy = build_extended_policy_review(source, **args)
    native = shared.analyze_pipeline
    calls = []

    def spy(value):
        calls.append(value)
        return native(value)

    monkeypatch.setattr(shared, "analyze_pipeline", spy)
    report = build_research_review(source, **args)
    assert calls == [source]
    assert report.queue == old_queue and report.policy == old_policy
    assert report.incomplete == (
        old_queue.discovery.incomplete or old_policy.incomplete
    )
    session = gc.Session(
        source,
        analyze_research(source),
        review_queue=report.queue,
        scope_acceptance=args["acceptance"],
        policy_review=report.policy,
    )
    rows = policy_rows(session)
    assert [r[0] for r in rows] == [0, 1, 2]
    assert rows[0][2] == "property_policy, sensitive_policy"
    assert rows[1][2] == "object_policy"
    assert rows[2][2] == "Manual review only"
    assert "OTHER" not in repr(rows) and "SYNTHETIC_OFFLINE_MARKER" not in repr(rows)
    with pytest.raises(ValidationError):
        type(report)(**(dict(report) | {"incomplete": not report.incomplete}))


def test_binding_rejected_for_replaced_import_and_queue():
    source, args = setup([capture(body='{"password":"SYNTHETIC_OFFLINE_MARKER"}')])
    report = build_research_review(source, **args)
    other, other_args = setup([capture("/api/other")])
    wrong = build_research_review(other, **other_args)
    with pytest.raises(ValidationError, match="invalid_research_review_binding"):
        type(report)(**(dict(report) | {"queue": wrong.queue}))
    session = gc.Session(
        source,
        analyze_research(source),
        scope_acceptance=args["acceptance"],
        policy_review=report.policy,
    )
    with pytest.raises(ValueError, match="invalid_policy_review_reference"):
        policy_rows(replace(session, imported=other))
    with pytest.raises(ValueError, match="invalid_policy_review_binding"):
        policy_rows(replace(session, scope_acceptance=other_args["acceptance"]))


def test_scope_replacement_clears_both_reports(monkeypatch):
    source, args = setup([capture()])
    ctl = gc.AnalysisController()
    ctl.session = gc.Session(source, analyze_research(source))
    assert ctl.start_review(args["manifest"], analyst_accepted=True)
    assert _drain(ctl)[0].stage == "Review finished"
    assert ctl.session.policy_review is not None
    monkeypatch.setattr(gc, "build_research_review", lambda *a, **kw: None)
    assert ctl.start_review(args["manifest"], analyst_accepted=True)
    assert _drain(ctl)[0].stage == "Review failed. Check scope and import."
    assert ctl.session.policy_review is None and ctl.session.review_queue is None
    assert ctl.session.scope_acceptance is None


@pytest.mark.parametrize("rule", [OPERATION, FIELD])
def test_explicit_native_policy_from_review_row(monkeypatch, tmp_path, rule):
    source, args, binding = bound(monkeypatch, tmp_path, rule)
    ctl = gc.AnalysisController()
    ctl.session = gc.Session(
        source, analyze_research(source), source_path=binding["source_path"]
    )
    assert ctl.start_review(binding["manifest"], analyst_accepted=True)
    assert _drain(ctl)[0].stage == "Review finished"
    rows = policy_rows(ctl.session)
    assert rows and rows[0][0] == args["positions"][0]
    c = VerificationController(source, **binding)
    configure(c, args)
    assert c.evaluate()
    assert drain(c).value.disposition == "HOLD_UNRESOLVED"
    assert c.accept_context() and c.evaluate()
    positive = drain(c).value
    assert positive.disposition == "HOLD_CONDITIONAL_SUPPORT"
    assert not positive.confirmation_allowed
    document = json.loads(args["context_bytes"])
    document["effective_role"] = document["allowed_role"]
    changed = reencode(source, args, document)
    assert c.replace_context(changed["context_bytes"])
    assert c.accept_context() and c.evaluate()
    negative = drain(c).value
    assert negative.reasoning.conclusion == "CONDITIONAL_REFUTATION"
    assert not negative.confirmation_allowed and not source.case.findings
    c.close()


def test_gui_policy_navigation_and_context_reset(monkeypatch, tmp_path):
    source, args, binding = bound(monkeypatch, tmp_path, FIELD)
    root = _tk_root()
    app = None
    try:
        app = Application(root)
        ctl = app.controller
        ctl.session = gc.Session(
            source, analyze_research(source), source_path=binding["source_path"]
        )
        assert ctl.start_review(binding["manifest"], analyst_accepted=True)
        _drain(ctl)
        app.show("Review Queue")
        tables = [
            child
            for frame in app.body.winfo_children()
            if isinstance(frame, ttk.Frame)
            for child in frame.winfo_children()
            if isinstance(child, ttk.Treeview)
        ]
        policy = tables[-1]
        assert policy.get_children() == ("0",)
        button = next(
            w
            for w in app.body.winfo_children()
            if isinstance(w, ttk.Button)
            and w.cget("text") == "Review selected policy exchange"
        )
        button.invoke()
        assert app.section == "Review Queue"
        policy.selection_set("0")
        button.invoke()
        w = app.workspace
        pump(root, w)
        assert app.section == "Findings" and w.positions.get() == "0"
        w.rule.set(FIELD)
        w.ordinals.set(",".join(map(str, args["member_ordinals"])))
        w._write(args["context_bytes"])
        w.accept()
        w.evaluate()
        pump(root, w)
        assert w.controller.result.disposition == "HOLD_CONDITIONAL_SUPPORT"
        app.show("Review Queue")
        app.open_guided((0,))
        assert w.controller.result is None and w.controller.accepted is None
        assert w.controller.raw is None and w.ordinals.get() == ""
        assert not w.editor.get("1.0", "end-1c")
    finally:
        if app is not None:
            app.close()
        else:
            root.destroy()
