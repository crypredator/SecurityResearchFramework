"""Synthetic tests of explicit local review window operations."""

import tkinter as tk

import pytest

from srf.gui import manual_review_window as ui
from srf.storage.manual_review_record import (
    ManualReviewRecord,
    ReviewRating,
    encode_local_record,
)

RECORD = ManualReviewRecord("case-01", "reviewer-01", "v1", (ReviewRating.PASS,) * 8)


class _Var:
    def __init__(self, value):
        self.value = value

    def get(self):
        return self.value

    def set(self, value):
        self.value = value


class _Root:
    destroyed = False

    def destroy(self):
        self.destroyed = True


@pytest.fixture
def form(monkeypatch):
    window = object.__new__(ui.ManualReviewWindow)
    window.root = _Root()
    window.labels = tuple(_Var(v) for v in ("draft-02", "reviewer-02", "v2"))
    window.ratings = tuple(_Var("unknown") for _ in range(8))
    window.status = _Var("Draft")
    monkeypatch.setattr(ui.messagebox, "askyesno", lambda *a, **k: True)
    monkeypatch.setattr(ui, "_checkout_root", lambda: None)
    return window


def _snapshot(form):
    return tuple(v.get() for v in (*form.labels, *form.ratings))


def _choose(monkeypatch, name, path):
    monkeypatch.setattr(ui.filedialog, name, lambda **kwargs: str(path))


def test_file_round_trip(tmp_path):
    path = tmp_path / "synthetic.json"
    ui._save_selected(str(path), RECORD)
    assert path.read_bytes() == encode_local_record(RECORD)
    assert ui._load_selected(str(path)) == RECORD


@pytest.mark.parametrize("old", [b"", b"existing"])
def test_no_overwrite(tmp_path, old):
    path = tmp_path / "synthetic.json"
    path.write_bytes(old)
    with pytest.raises(FileExistsError):
        ui._save_selected(str(path), RECORD)
    assert path.read_bytes() == old


def test_checkout_refusal(tmp_path, monkeypatch):
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    monkeypatch.setattr(ui, "_checkout_root", lambda: checkout.resolve())
    path = checkout / "review.json"
    with pytest.raises(ValueError, match="inside checkout"):
        ui._save_selected(str(path), RECORD)
    assert not path.exists()
    other = tmp_path / "review.json"
    ui._save_selected(str(other), RECORD)
    assert ui._load_selected(str(other)) == RECORD


@pytest.mark.parametrize(
    "action,dialog", [("open", "askopenfilename"), ("save", "asksaveasfilename")]
)
def test_cancel(form, monkeypatch, action, dialog):
    before = _snapshot(form)
    _choose(monkeypatch, dialog, "")
    getattr(form, action)()
    assert _snapshot(form) == before
    assert form.status.get() == "Draft"


def test_invalid_form_before_dialog(form, monkeypatch):
    form.labels[0].set("bad label")
    before = _snapshot(form)

    def unexpected(**kwargs):
        pytest.fail("dialog opened for invalid form")

    monkeypatch.setattr(ui.filedialog, "asksaveasfilename", unexpected)
    form.save()
    assert _snapshot(form) == before
    assert form.status.get().startswith("Invalid labels")


@pytest.mark.parametrize("action", ["new", "open", "close"])
def test_declined_discard(form, monkeypatch, action):
    before = _snapshot(form)
    _choose(monkeypatch, "askopenfilename", "synthetic.json")
    monkeypatch.setattr(ui.messagebox, "askyesno", lambda *a, **k: False)
    getattr(form, action)()
    assert _snapshot(form) == before
    assert form.status.get() == "Draft"
    assert not form.root.destroyed


def test_new(form):
    form.new()
    assert _snapshot(form) == ("", "", "") + ("unknown",) * 8


def test_close(form):
    form.close()
    assert form.root.destroyed


def test_successful_open(form, tmp_path, monkeypatch):
    path = tmp_path / "synthetic.json"
    path.write_bytes(encode_local_record(RECORD))
    _choose(monkeypatch, "askopenfilename", path)
    form.open()
    assert form._record() == RECORD
    assert form.status.get() == "Local record opened."


@pytest.mark.parametrize("data", [None, b"", b"invalid JSON", b"x" * 4097])
def test_failed_open_retains_form(form, tmp_path, monkeypatch, data):
    path = tmp_path / "synthetic-private-marker.json"
    if data is not None:
        path.write_bytes(data)
    before = _snapshot(form)
    _choose(monkeypatch, "askopenfilename", path)
    form.open()
    assert _snapshot(form) == before
    assert form.status.get() == "Open failed. Current entries retained."


def test_save_retains_form(form, tmp_path, monkeypatch):
    path = tmp_path / "synthetic.json"
    before = _snapshot(form)
    _choose(monkeypatch, "asksaveasfilename", path)
    form.save()
    assert ui._load_selected(str(path)) == form._record()
    assert _snapshot(form) == before
    assert form.status.get() == "Local record saved to a new file."


def test_failed_save_retains_form_and_partial_file(form, tmp_path, monkeypatch):
    path = tmp_path / "synthetic-private-marker.json"
    before = _snapshot(form)
    _choose(monkeypatch, "asksaveasfilename", path)

    def partial(handle, record):
        handle.write(b"partial")
        raise OSError("synthetic-private-marker")

    monkeypatch.setattr(ui, "save_local_review", partial)
    form.save()
    assert _snapshot(form) == before
    assert path.read_bytes() == b"partial"
    assert "partial file may remain" in form.status.get()
    assert "synthetic-private-marker" not in form.status.get()


def test_existing_save_failure(form, tmp_path, monkeypatch):
    path = tmp_path / "synthetic.json"
    path.write_bytes(b"existing")
    before = _snapshot(form)
    _choose(monkeypatch, "asksaveasfilename", path)
    form.save()
    assert path.read_bytes() == b"existing"
    assert _snapshot(form) == before
    assert form.status.get().startswith("Save failed")


def test_tk_window_smoke(monkeypatch):
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("Tk display unavailable")
    try:
        root.withdraw()
        window = ui.ManualReviewWindow(root)
        root.update_idletasks()
        assert _snapshot(window) == ("", "", "") + ("unknown",) * 8
        monkeypatch.setattr(ui.messagebox, "askyesno", lambda *a, **k: True)
        window.new()
        assert window.status.get() == "New local form."
    finally:
        root.destroy()
