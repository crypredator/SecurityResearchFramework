"""Display preferences must remain independent of analysis and imported data."""

import tkinter as tk
from tkinter import ttk
from unittest.mock import Mock

import pytest

from srf.gui.app import Application
from srf.gui.profile_preferences import DisplayProfile


def widgets(parent):
    for child in parent.winfo_children():
        yield child
        yield from widgets(child)


def controls(app):
    combo = next(w for w in widgets(app.body) if isinstance(w, ttk.Combobox))
    button = next(
        w
        for w in widgets(app.body)
        if isinstance(w, ttk.Button) and w.cget("text") == "Apply display profile"
    )
    return combo, button


@pytest.fixture
def application():
    root = tk.Tk()
    root.withdraw()
    app = Application(root)
    try:
        yield app
    finally:
        app.close()


def test_display_profiles_apply_and_preserve_local_form(application):
    app = application
    app.case.set("synthetic-local-case")
    app.budget.set("12")
    app.path = "synthetic.har"
    app.filename.set("synthetic.har")
    controller = app.controller
    session = controller.session
    app.show("Profiles")
    combo, button = controls(app)
    assert combo.get() == DisplayProfile.STANDARD.value
    assert combo.instate(["readonly"])
    assert tuple(combo.cget("values")) == tuple(p.value for p in DisplayProfile)
    combo.set(DisplayProfile.COMPACT.value)
    assert app.display_profile is DisplayProfile.STANDARD
    button.invoke()
    app.root.deiconify()
    app.root.update_idletasks()
    app.root.update()
    assert app.display_profile is DisplayProfile.COMPACT
    assert (app.root.winfo_width(), app.root.winfo_height()) == (960, 640)
    app.show("Import HAR")
    assert app.case.get() == "synthetic-local-case"
    assert app.budget.get() == "12"
    assert app.path == "synthetic.har"
    assert app.filename.get() == "synthetic.har"
    app.show("Profiles")
    combo, button = controls(app)
    assert combo.get() == DisplayProfile.COMPACT.value
    combo.set(DisplayProfile.STANDARD.value)
    button.invoke()
    app.root.update_idletasks()
    app.root.update()
    assert (app.root.winfo_width(), app.root.winfo_height()) == (1280, 800)
    assert app.display_profile is DisplayProfile.STANDARD
    assert app.controller is controller
    assert app.controller.session is session
    assert not app.controller.busy


def test_invalid_profile_does_not_change_geometry(application):
    app = application
    app.show("Profiles")
    combo, button = controls(app)
    before = app.root.geometry()
    combo.set("invalid")
    button.invoke()
    assert app.display_profile is DisplayProfile.STANDARD
    assert app.root.geometry() == before
    assert "Select a supported display profile." in [
        w.cget("text") for w in widgets(app.body) if isinstance(w, ttk.Label)
    ]
    with pytest.raises(ValueError, match="Unsupported display profile"):
        app.apply_display_profile("960x640")
    assert app.root.geometry() == before


def test_profile_apply_does_not_invoke_controller(application, monkeypatch):
    app = application
    start = Mock(side_effect=AssertionError("unexpected analysis"))
    review = Mock(side_effect=AssertionError("unexpected review"))
    monkeypatch.setattr(app.controller, "start", start)
    monkeypatch.setattr(app.controller, "start_review", review)
    app.show("Profiles")
    combo, button = controls(app)
    combo.set(DisplayProfile.COMPACT.value)
    button.invoke()
    assert app.display_profile is DisplayProfile.COMPACT
    assert app.controller.session is None
    start.assert_not_called()
    review.assert_not_called()
