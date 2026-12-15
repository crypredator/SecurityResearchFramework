"""Synthetic controller and Tk integration checks for explicit scope review."""

import socket
import threading
import tkinter as tk
from dataclasses import replace
from tkinter import ttk

import pytest
from test_gui import _drain, _tk_root
from test_passive_catalog import manifest
from test_semantic_response import entry, imported

from srf.analyzers import analyze_research
from srf.gui import controller as gc
from srf.gui.app import Application
from srf.gui.review_workspace import MAX_MANIFEST_CHARS, parse_manifest, review_rows


def session():
    source = imported(
        [
            entry('{"success":true,"error":"synthetic","password":"private-marker"}'),
        ]
    )
    return gc.Session(source, analyze_research(source))


def controller():
    ctl = gc.AnalysisController()
    ctl.session = session()
    return ctl


def test_manifest_json_roundtrip():
    m = manifest()
    assert parse_manifest(m.model_dump_json()) == m


@pytest.mark.parametrize(
    "raw",
    [
        "{}",
        '{"program":"a","program":"b"}',
        '{"nested":{"x":1,"x":2}}',
        "null",
        "[]",
        "x" * (MAX_MANIFEST_CHARS + 1),
        '{"program":"private-marker"}',
        b"{}",
    ],
)
def test_bad_manifest_fixed_diagnostic(raw):
    with pytest.raises(ValueError, match="^Invalid local scope manifest.$") as exc:
        parse_manifest(raw)
    assert exc.value.__context__ is None


def test_explicit_acceptance_and_review_rows(monkeypatch):
    ctl = controller()
    before = ctl.session.imported.case.model_dump()

    def forbidden(*args, **kwargs):
        pytest.fail("unexpected network operation")

    monkeypatch.setattr(socket, "socket", forbidden)
    assert not ctl.start_review(manifest(), analyst_accepted=False)
    assert not ctl.start_review(manifest(), analyst_accepted=1)
    assert not ctl.start_review({}, analyst_accepted=True)
    assert ctl.session.review_queue is None
    assert ctl.start_review(manifest(), analyst_accepted=True)
    events = _drain(ctl)
    assert [e.stage for e in events] == ["Review finished"]
    queue = ctl.session.review_queue
    assert len(queue.tasks) == 1
    assert len(queue.discovery.leads) == 2
    assert not queue.discovery.finding_created
    assert not queue.discovery.authorization_verified
    (row,) = review_rows(ctl.session)
    assert row[0] == "0"
    assert row[2] == 2
    assert "credential" in row[1]
    assert "private-marker" not in repr(row)
    assert "independent_policy_context" in row[5]
    assert ctl.session.imported.case.model_dump() == before


def test_no_session_no_review():
    ctl = gc.AnalysisController()
    assert not ctl.start_review(manifest(), analyst_accepted=True)


def test_failed_replacement_clears_previous_queue(monkeypatch):
    ctl = controller()
    assert ctl.start_review(manifest(), analyst_accepted=True)
    _drain(ctl)
    assert ctl.session.review_queue
    assert ctl.session.scope_manifest == manifest()
    assert ctl.session.scope_acceptance == ctl.session.review_queue.discovery.acceptance

    def failed(*args, **kwargs):
        raise ValueError("private-marker")

    monkeypatch.setattr(gc, "build_research_review", failed)
    assert ctl.start_review(manifest(), analyst_accepted=True)
    events = _drain(ctl)
    assert events[0].stage == "Review failed. Check scope and import."
    assert ctl.session.review_queue is None
    assert ctl.session.scope_manifest is None and ctl.session.scope_acceptance is None
    assert ctl.session.imported is not None
    assert "private-marker" not in repr(events)


def test_new_import_clears_review_even_when_import_fails(tmp_path):
    ctl = controller()
    assert ctl.start_review(manifest(), analyst_accepted=True)
    _drain(ctl)
    assert ctl.session.review_queue
    assert ctl.start(str(tmp_path / "missing.har"), "new", "32")
    assert ctl.session is None
    _drain(ctl)
    assert ctl.session is None


def test_second_job_and_close_discard_late_review(monkeypatch):
    ctl = controller()
    entered, release = threading.Event(), threading.Event()

    def blocked(*args, **kwargs):
        entered.set()
        assert release.wait(5)
        return None

    monkeypatch.setattr(gc, "build_research_review", blocked)
    try:
        assert ctl.start_review(manifest(), analyst_accepted=True)
        assert entered.wait(2)
        assert not ctl.start_review(manifest(), analyst_accepted=True)
        assert not ctl.start("missing", "new", "32")
        ctl.close()
        assert ctl.session is None
        assert ctl.poll() is None
    finally:
        release.set()


def test_excluded_scope_yields_empty_queue():
    ctl = controller()
    assert ctl.start_review(manifest(host="other.invalid"), analyst_accepted=True)
    _drain(ctl)
    assert ctl.session.review_queue.tasks == ()
    assert ctl.session.review_queue.discovery.incomplete


def test_review_rows_reject_foreign_occurrences():
    ctl = controller()
    assert ctl.start_review(manifest(), analyst_accepted=True)
    _drain(ctl)
    with pytest.raises(ValueError, match="invalid_review_reference"):
        review_rows(replace(ctl.session, imported=imported([entry()])))


def test_gui_review_explicit_checkbox_and_render():
    root = _tk_root()
    app = None
    try:
        app = Application(root)
        app.controller.session = session()
        app.show("Review Queue")
        root.update()
        children = app.body.winfo_children()
        editor = next(w for w in children if isinstance(w, tk.Text))
        checkbox = next(w for w in children if isinstance(w, ttk.Checkbutton))
        button = next(w for w in children if isinstance(w, ttk.Button))
        editor.insert("1.0", manifest().model_dump_json())
        root.update()
        button.invoke()
        assert not app.controller.busy
        checkbox.invoke()
        editor.insert("end", " ")
        root.update()
        button.invoke()
        assert not app.controller.busy
        checkbox.invoke()
        button.invoke()
        assert app.controller.busy
        _drain(app.controller)
        root.after_cancel(app.callback)
        app.poll()
        root.update_idletasks()
        assert app.section == "Review Queue"
        assert app.controller.session.review_queue.tasks
        assert any(
            isinstance(w, ttk.Label) and "Review tasks: 1" in w.cget("text")
            for w in app.body.winfo_children()
        )
        table_frame = next(
            w for w in app.body.winfo_children() if isinstance(w, ttk.Frame)
        )
        table = next(
            w for w in table_frame.winfo_children() if isinstance(w, ttk.Treeview)
        )
        open_button = next(
            w
            for w in app.body.winfo_children()
            if isinstance(w, ttk.Button)
            and w.cget("text") == "Review selected exchanges"
        )
        open_button.invoke()
        assert app.section == "Review Queue"
        table.selection_set("0")
        open_button.invoke()
        assert app.section == "Findings"
        assert app.workspace.positions.get() == "0"
        assert (
            app.workspace.controller.scope_acceptance
            == app.controller.session.scope_acceptance
        )
        assert app.workspace.controller.result is None
    finally:
        if app is not None:
            app.close()
        else:
            root.destroy()


def test_no_queue_projection():
    assert review_rows(session()) == ()


def test_thread_start_failure_keeps_import_without_queue(monkeypatch):
    ctl = controller()

    class Unavailable:
        def __init__(self, **kwargs):
            pass

        def start(self):
            raise RuntimeError("private-marker")

    monkeypatch.setattr(gc, "Thread", Unavailable)
    assert ctl.start_review(manifest(), analyst_accepted=True)
    events = _drain(ctl)
    assert events[0].stage == "Review failed. Unable to start."
    assert ctl.session.review_queue is None
    assert ctl.session.imported is not None


def test_review_workspace_unavailable_states():
    from types import SimpleNamespace

    from srf.gui.review_workspace import review_workspace

    root = _tk_root()
    try:
        for current, busy, expected in (
            (None, False, "Import local HAR first."),
            (session(), True, "Local analysis in progress."),
            (
                SimpleNamespace(imported=SimpleNamespace(status="failed")),
                False,
                "Import failed. Review unavailable.",
            ),
        ):
            frame = ttk.Frame(root)
            review_workspace(
                frame, current, busy, lambda _: pytest.fail("unexpected start")
            )
            assert frame.winfo_children()[0].cget("text") == expected
            frame.destroy()
    finally:
        root.destroy()
