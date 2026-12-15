"""Real Tk controls with synthetic local files and mocked selection dialogs."""

import json
import tkinter as tk
from tkinter import ttk

import pytest

from srf.gui import dependency_review_window as gui


@pytest.fixture(scope="module")
def tk_root():
    root = tk.Tk()
    root.withdraw()
    try:
        yield root
    finally:
        root.destroy()


@pytest.fixture
def window(tk_root):
    root = tk.Toplevel(tk_root)
    root.withdraw()
    try:
        editor = gui.LocalReviewWindow(root)
        root.update_idletasks()
        yield editor
    finally:
        root.destroy()


@pytest.fixture
def inputs(tmp_path):
    paths = {
        "manifest": tmp_path / "synthetic-private.toml",
        "before": tmp_path / "before.json",
        "after": tmp_path / "after.json",
        "har": tmp_path / "capture.har",
    }
    paths["manifest"].write_bytes(b'[project]\ndependencies=["synthetic-private>=2"]\n')
    paths["before"].write_bytes(b'[{"name":"synthetic-private","version":"1"}]')
    paths["after"].write_bytes(b'[{"name":"synthetic-private","version":"2"}]')
    paths["har"].write_bytes(
        b'{"log":{"entries":[{"request":{"url":"synthetic-private"},'
        b'"response":{"content":{"text":"synthetic-private"}}}]}}'
    )
    return paths


def _widgets(parent):
    for child in parent.winfo_children():
        yield child
        yield from _widgets(child)


def _button(window, label):
    return next(
        widget
        for widget in _widgets(window.root)
        if isinstance(widget, ttk.Button) and widget.cget("text") == label
    )


def _output(window):
    return window.output.get("1.0", "end-1c")


def _choose(window, paths, monkeypatch):
    selected = iter(str(paths[key]) for key, _, _ in gui._INPUTS)
    monkeypatch.setattr(gui.filedialog, "askopenfilename", lambda **kw: next(selected))
    buttons = [
        widget
        for widget in _widgets(window.root)
        if isinstance(widget, ttk.Button) and widget.cget("text") == "Choose"
    ]
    assert len(buttons) == 4
    for button in buttons:
        button.invoke()


def test_real_widgets_compare_and_har(window, inputs, monkeypatch):
    _choose(window, inputs, monkeypatch)
    assert all(value.get() == "Selected" for value in window.selection.values())
    _button(window, "Compare").invoke()
    result = json.loads(_output(window))
    assert result["status_transitions"] == {
        "declared_constraint_mismatch -> declared_constraint_satisfied": 1
    }
    assert "synthetic-private" not in _output(window)
    assert window.output.cget("state") == "disabled"
    toggle = next(
        widget
        for widget in _widgets(window.root)
        if isinstance(widget, ttk.Checkbutton)
    )
    toggle.invoke()
    assert _output(window) == ""
    _button(window, "Compare").invoke()
    assert json.loads(_output(window))["local_status_changes"][0]["name"] == (
        "synthetic-private"
    )
    _button(window, "Summarize").invoke()
    result = json.loads(_output(window))
    assert result["entry_count"] == 1
    assert result["entries_with_field"]["response_text"] == 1
    assert "synthetic-private" not in _output(window)
    _button(window, "Clear all").invoke()
    assert _output(window) == ""
    assert window._paths == {}
    assert window.details.get() is False
    assert all(value.get() == "Not selected" for value in window.selection.values())


def test_missing_inputs(window):
    _button(window, "Compare").invoke()
    assert "three" in window.status.get()
    _button(window, "Summarize").invoke()
    assert "Select a local HAR" in window.status.get()
    assert _output(window) == ""


@pytest.mark.parametrize("key", ["manifest", "before", "after", "har"])
def test_failed_read_clears_previous_result(window, inputs, monkeypatch, key):
    _choose(window, inputs, monkeypatch)
    _button(window, "Compare").invoke()
    assert _output(window)
    inputs[key].write_bytes(b"synthetic-private-invalid")
    _button(window, "Summarize" if key == "har" else "Compare").invoke()
    assert _output(window) == ""
    assert window.status.get().startswith("Cannot read")
    assert "synthetic-private" not in window.status.get()


def test_cancel_and_reselection(window, inputs, monkeypatch):
    _choose(window, inputs, monkeypatch)
    window.run_dependency()
    previous = _output(window)
    monkeypatch.setattr(gui.filedialog, "askopenfilename", lambda **kw: "")
    window.choose("before", "Before", "*.json")
    assert _output(window) == previous
    assert window._paths["before"] == inputs["before"]
    monkeypatch.setattr(
        gui.filedialog, "askopenfilename", lambda **kw: str(inputs["after"])
    )
    window.choose("before", "Before", "*.json")
    assert _output(window) == ""
    assert window._paths["before"] == inputs["after"]


def test_dialog_failure_fixed_status(window, monkeypatch):
    def fail(**kw):
        raise tk.TclError("synthetic-private")

    monkeypatch.setattr(gui.filedialog, "askopenfilename", fail)
    window.choose("har", "HAR", "*.har")
    assert window.status.get() == "File selection unavailable."
    assert _output(window) == ""
