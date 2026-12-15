"""Local display preferences: bounded storage and actual Tk restart."""

import tkinter as tk
from tkinter import ttk

import pytest

from srf.gui import display_profile_store as store
from srf.gui.app import Application
from srf.gui.profile_preferences import DisplayProfile


def test_default_path_is_user_setting_only(tmp_path, monkeypatch):
    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    assert store.default_settings_path() is None
    monkeypatch.setenv("LOCALAPPDATA", "relative")
    assert store.default_settings_path() is None
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    assert store.default_settings_path() == tmp_path / "SRF" / "display.json"
    assert not (tmp_path / "SRF").exists()


@pytest.mark.parametrize("profile", list(DisplayProfile))
def test_round_trip(tmp_path, profile):
    path = tmp_path / "settings" / "display.json"
    assert store.load_display_profile(path) is DisplayProfile.STANDARD
    assert not path.parent.exists()
    store.save_display_profile(path, profile)
    assert store.load_display_profile(path) is profile
    assert list(path.parent.iterdir()) == [path]
    assert path.read_bytes() == (
        b'{"schema_version":1,"profile":"'
        + profile.name.lower().encode("ascii")
        + b'"}\n'
    )


@pytest.mark.parametrize(
    "payload",
    [
        b"",
        b"invalid",
        b"x" * 129,
        b'{"schema_version":2,"profile":"compact"}\n',
        b'{"schema_version":1,"profile":"compact","profile":"standard"}\n',
        b'{"schema_version":1,"profile":"compact","case":"synthetic"}\n',
        b'{"schema_version":1,"profile":"unsupported"}\n',
    ],
)
def test_invalid_content_is_not_rewritten(tmp_path, payload):
    path = tmp_path / "display.json"
    path.write_bytes(payload)
    with pytest.raises(store.DisplaySettingsError, match="Cannot load"):
        store.load_display_profile(path)
    assert path.read_bytes() == payload


def test_failed_replace_preserves_previous_file(tmp_path, monkeypatch):
    path = tmp_path / "display.json"
    store.save_display_profile(path, DisplayProfile.STANDARD)
    before = path.read_bytes()

    def fail(*args):
        raise PermissionError("synthetic private path")

    monkeypatch.setattr(store.os, "replace", fail)
    with pytest.raises(store.DisplaySettingsError, match="Cannot save") as error:
        store.save_display_profile(path, DisplayProfile.COMPACT)
    assert error.value.__context__ is None
    assert path.read_bytes() == before
    assert list(tmp_path.iterdir()) == [path]


def test_directory_and_invalid_profile_are_rejected(tmp_path):
    path = tmp_path / "display.json"
    path.mkdir()
    with pytest.raises(store.DisplaySettingsError):
        store.load_display_profile(path)
    with pytest.raises(store.DisplaySettingsError):
        store.save_display_profile(path, DisplayProfile.COMPACT)
    with pytest.raises(ValueError):
        store.save_display_profile(path, "compact")
    assert path.is_dir()
    assert not list(path.iterdir())


def walk(widget):
    for child in widget.winfo_children():
        yield child
        yield from walk(child)


def apply_compact(app):
    app.show("Profiles")
    combo = next(w for w in walk(app.body) if isinstance(w, ttk.Combobox))
    combo.set(DisplayProfile.COMPACT.value)
    next(
        w
        for w in walk(app.body)
        if isinstance(w, ttk.Button) and w.cget("text") == "Apply display profile"
    ).invoke()


def test_restore_in_new_application(tmp_path):
    path = tmp_path / "display.json"
    root = tk.Tk()
    root.withdraw()
    app = Application(root, settings_path=path)
    try:
        assert app.display_profile is DisplayProfile.STANDARD
        assert not path.exists()
        apply_compact(app)
        assert app.display_profile is DisplayProfile.COMPACT
        assert app.controller.session is None
        assert not app.controller.busy
    finally:
        app.close()

    root = tk.Tk()
    root.withdraw()
    app = Application(root, settings_path=path)
    try:
        root.deiconify()
        root.update_idletasks()
        root.update()
        assert app.display_profile is DisplayProfile.COMPACT
        assert (root.winfo_width(), root.winfo_height()) == (960, 640)
        assert app.controller.session is None
        assert not app.controller.busy
    finally:
        app.close()


def test_corrupt_startup_and_failed_apply(tmp_path, monkeypatch):
    path = tmp_path / "display.json"
    path.write_bytes(b"corrupt")
    root = tk.Tk()
    root.withdraw()
    app = Application(root, settings_path=path)
    try:
        assert app.display_profile is DisplayProfile.STANDARD
        assert "Cannot load" in app.status.get()
        assert path.read_bytes() == b"corrupt"

        def fail(*args):
            raise PermissionError("synthetic private path")

        monkeypatch.setattr(store.os, "replace", fail)
        apply_compact(app)
        assert app.display_profile is DisplayProfile.STANDARD
        assert path.read_bytes() == b"corrupt"
        assert "Cannot save display preference. Previous profile retained." in [
            w.cget("text") for w in walk(app.body) if isinstance(w, ttk.Label)
        ]
        assert app.controller.session is None
        assert not app.controller.busy
    finally:
        app.close()
