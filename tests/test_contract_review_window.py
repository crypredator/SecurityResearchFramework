"""Local product integration tests with real Tk and synthetic files only."""

import json
import tkinter as tk
from tkinter import ttk

import pytest

from srf.gui import contract_review_window as ui
from srf.gui.app import SECTIONS, Application

INPUTS = (
    b"def synthetic_private() -> int: return 1",
    b'[{"name":"synthetic_private","kind":"function","docstring":false,'
    b'"return_annotation":true}]',
    b"[local]\nquantity=13",
    b'[{"path":["local","quantity"],"equals":12}]',
)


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
        yield ui.ContractReviewWindow(root)
    finally:
        root.destroy()


@pytest.fixture
def paths(tmp_path):
    result = [tmp_path / f"synthetic-private-{i}" for i in range(4)]
    for path, data in zip(result, INPUTS, strict=True):
        path.write_bytes(data)
    return result


def _widgets(parent):
    for child in parent.winfo_children():
        yield child
        yield from _widgets(child)


def _button(parent, text):
    return next(
        child
        for child in _widgets(parent)
        if isinstance(child, ttk.Button) and child.cget("text") == text
    )


def _output(window):
    return window.output.get("1.0", "end-1c")


def _choose(window, paths, monkeypatch):
    selected = iter(map(str, paths))
    monkeypatch.setattr(ui.filedialog, "askopenfilename", lambda **kw: next(selected))
    buttons = [
        w
        for w in _widgets(window.root)
        if isinstance(w, ttk.Button) and w.cget("text") == "Choose"
    ]
    assert len(buttons) == 4
    for button in buttons:
        button.invoke()


def test_review_and_report(window, paths, monkeypatch):
    _choose(window, paths, monkeypatch)
    assert _output(window) == ""
    assert [v.get() for v in window.selection] == ["Selected"] * 4
    _button(window.root, "Review").invoke()
    result = json.loads(_output(window))
    assert result["disposition"] == "review_required"
    assert result["toml"]["counts"]["value_mismatch"] == 1
    assert "local_observations" not in result
    _button(window.root, "Draft report").invoke()
    report = json.loads(_output(window))
    assert report["replay"] == {"python": "reproduced", "toml": "reproduced"}
    assert report["report_disposition"] == "hold"
    assert report["assessment"] == "unresolved"
    assert report["privacy_review"]["sharing_approval"] == "not_established"
    assert report["observations"][1]["status"] == "value_mismatch"
    assert "synthetic-private" not in _output(window)
    assert "synthetic_private" not in _output(window)
    assert "quantity" not in _output(window)
    assert window.output.cget("state") == "disabled"
    assert [p.read_bytes() for p in paths] == list(INPUTS)
    _button(window.root, "Clear all").invoke()
    assert window._paths == {}
    assert _output(window) == ""
    assert [v.get() for v in window.selection] == ["Not selected"] * 4


def test_missing_inputs(window):
    window.review()
    assert _output(window) == ""
    window.report()
    assert "four" in window.status.get()


@pytest.mark.parametrize("index", range(4))
def test_invalid_input_clears_previous_result(window, paths, monkeypatch, index):
    _choose(window, paths, monkeypatch)
    window.review()
    assert _output(window)
    paths[index].write_bytes(b"\xff")
    window.report()
    assert _output(window) == ""
    assert window.status.get() == "Cannot read or validate the selected local inputs."


def test_cancel_reselect_and_dialog_failure(window, paths, monkeypatch):
    _choose(window, paths, monkeypatch)
    window.review()
    previous = _output(window)
    monkeypatch.setattr(ui.filedialog, "askopenfilename", lambda **kw: "")
    window.choose(0)
    assert _output(window) == previous
    assert window._paths[0] == paths[0]
    monkeypatch.setattr(ui.filedialog, "askopenfilename", lambda **kw: str(paths[0]))
    window.choose(0)
    assert _output(window) == ""
    window.review()

    def fail(**kw):
        raise tk.TclError("synthetic-private-error")

    monkeypatch.setattr(ui.filedialog, "askopenfilename", fail)
    window.choose(0)
    assert _output(window) == ""
    assert window.status.get() == "File selection unavailable."


def test_main_application_local_tools(tk_root, paths, monkeypatch):
    root = tk.Toplevel(tk_root)
    root.withdraw()
    app = Application(root)
    try:
        original_session = app.controller.session
        _button(root, "Local Material Review").invoke()
        material = app.local_material_review
        material.root.withdraw()
        _button(root, "Local Contract Review").invoke()
        contract = app.local_contract_review
        contract.root.withdraw()
        assert material.root.master is root
        assert contract.root.master is root
        assert material is not contract

        _choose(contract, paths, monkeypatch)
        _button(contract.root, "Draft report").invoke()
        assert json.loads(_output(contract))["report_disposition"] == "hold"
        app.show("Dashboard")
        app.open_local_contract_review()
        app.open_local_material_review()
        assert app.local_contract_review is contract
        assert app.local_material_review is material
        assert app.controller.session is original_session
        assert _output(contract)
        _button(contract.root, "Close").invoke()
        assert not contract.root.winfo_exists()
        app.open_local_contract_review()
        assert app.local_contract_review is not contract
        assert app.local_contract_review._paths == {}
        assert _output(app.local_contract_review) == ""
        material.root.destroy()
        app.open_local_material_review()
        assert app.local_material_review is not material
        assert app.local_material_review._paths == {}
        assert app.controller.session is original_session
        children = (
            app.local_material_review.root,
            app.local_contract_review.root,
        )
        app.close()
        assert not root.winfo_exists()
        assert all(not child.winfo_exists() for child in children)
    finally:
        if root.winfo_exists():
            app.close()


@pytest.mark.parametrize("size", ["1280x800", "960x640"])
def test_navigation_buttons_fit_supported_window(tk_root, size):
    root = tk.Toplevel(tk_root)
    root.withdraw()
    app = Application(root)
    try:
        root.geometry(size + "+0+0")
        root.deiconify()
        root.update_idletasks()
        root.update()
        assert (root.winfo_width(), root.winfo_height()) == tuple(
            map(int, size.split("x"))
        )
        for name in (
            *SECTIONS,
            "Manual Report Ratings",
            "Local Material Review",
            "Local Contract Review",
        ):
            button = _button(root, name)
            assert button.winfo_ismapped(), name
            assert button.winfo_width() >= button.winfo_reqwidth(), name
            assert button.winfo_height() >= button.winfo_reqheight(), name
    finally:
        app.close()
