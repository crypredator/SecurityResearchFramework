"""Tk lifecycle tests for the standalone manual ratings editor integration."""

import tkinter as tk
from tkinter import ttk

import pytest

from srf.gui import manual_review_window as ui
from srf.gui.app import Application


@pytest.fixture
def application(monkeypatch):
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("Tk display unavailable")
    root.withdraw()
    monkeypatch.setattr(ui.messagebox, "askyesno", lambda *args, **kwargs: True)
    app = Application(root)
    try:
        yield app
    finally:
        try:
            exists = root.winfo_exists()
        except tk.TclError:
            exists = False
        if exists:
            monkeypatch.setattr(ui.messagebox, "askyesno", lambda *a, **k: True)
            app.close()


def _descendants(widget):
    for child in widget.winfo_children():
        yield child
        yield from _descendants(child)


def test_launcher_and_single_window(application):
    app = application
    buttons = [
        widget
        for widget in _descendants(app.root)
        if isinstance(widget, ttk.Button)
        and widget.cget("text") == "Manual Report Ratings"
    ]
    assert len(buttons) == 1
    assert app.manual_review is None
    buttons[0].invoke()
    window = app.manual_review
    assert isinstance(window.root, tk.Toplevel)
    assert window.root.master is app.root
    window.root.withdraw()
    assert tuple(var.get() for var in window.labels) == ("", "", "")
    assert tuple(var.get() for var in window.ratings) == ("unknown",) * 8
    window.labels[0].set("synthetic-draft")
    app.open_manual_review()
    assert app.manual_review is window
    assert window.labels[0].get() == "synthetic-draft"
    app.show("Dashboard")
    assert window.root.winfo_exists()
    assert window.labels[0].get() == "synthetic-draft"


def test_child_close_and_reopen(application):
    app = application
    app.open_manual_review()
    old = app.manual_review
    old.labels[0].set("synthetic-draft")
    old.close()
    assert app.root.winfo_exists()
    assert not old.root.winfo_exists()
    app.open_manual_review()
    assert app.manual_review is not old
    assert app.manual_review.labels[0].get() == ""


def test_parent_close_decline_preserves_draft(application, monkeypatch):
    app = application
    app.open_manual_review()
    window = app.manual_review
    window.labels[0].set("synthetic-draft")
    calls = []

    def decline(*args, **kwargs):
        calls.append(kwargs["parent"])
        return False

    monkeypatch.setattr(ui.messagebox, "askyesno", decline)
    app.close()
    assert calls == [window.root]
    assert app.root.winfo_exists()
    assert window.root.winfo_exists()
    assert window.labels[0].get() == "synthetic-draft"


def test_parent_close_acceptance(application, monkeypatch):
    app = application
    app.open_manual_review()
    calls = []

    def accept(*args, **kwargs):
        calls.append(kwargs["parent"])
        return True

    monkeypatch.setattr(ui.messagebox, "askyesno", accept)
    child = app.manual_review.root
    app.close()
    assert calls == [child]
    with pytest.raises(tk.TclError):
        app.root.winfo_exists()


@pytest.mark.parametrize("opened", [False, True])
def test_parent_close_without_live_child(application, monkeypatch, opened):
    app = application
    if opened:
        app.open_manual_review()
        app.manual_review.close()

    def unexpected(*args, **kwargs):
        pytest.fail("discard confirmation for nonexistent review window")

    monkeypatch.setattr(ui.messagebox, "askyesno", unexpected)
    app.close()
    with pytest.raises(tk.TclError):
        app.root.winfo_exists()


def test_real_widgets_save_reopen(application, tmp_path, monkeypatch):
    app = application
    app.open_manual_review()
    window = app.manual_review
    widgets = list(_descendants(window.root))
    entries = [w for w in widgets if type(w) is ttk.Entry]
    selectors = [w for w in widgets if isinstance(w, ttk.Combobox)]
    assert len(entries) == 3
    assert len(selectors) == 8
    for entry, label in zip(entries, ("case-01", "reviewer-02", "v1"), strict=True):
        entry.insert(0, label)
    expected = ("pass", "fail", "unknown", "pass", "fail", "unknown", "pass", "fail")
    for selector, rating in zip(selectors, expected, strict=True):
        assert str(selector.cget("state")) == "readonly"
        selector.current(tuple(selector.cget("values")).index(rating))
    path = tmp_path / "synthetic-review.json"
    monkeypatch.setattr(ui.filedialog, "asksaveasfilename", lambda **kw: str(path))
    monkeypatch.setattr(ui.filedialog, "askopenfilename", lambda **kw: str(path))
    buttons = {w.cget("text"): w for w in widgets if isinstance(w, ttk.Button)}
    buttons["Save new..."].invoke()
    assert window.status.get() == "Local record saved to a new file."
    original_bytes = path.read_bytes()
    buttons["Save new..."].invoke()
    assert window.status.get().startswith("Save failed")
    assert path.read_bytes() == original_bytes
    buttons["Close"].invoke()
    app.open_manual_review()
    reopened = app.manual_review
    buttons = {
        w.cget("text"): w
        for w in _descendants(reopened.root)
        if isinstance(w, ttk.Button)
    }
    buttons["Open..."].invoke()
    assert reopened.status.get() == "Local record opened."
    assert tuple(v.get() for v in reopened.labels) == ("case-01", "reviewer-02", "v1")
    assert tuple(v.get() for v in reopened.ratings) == expected
