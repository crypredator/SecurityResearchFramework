"""Independent acceptance of the bounded Research Import Profiles contract."""

import socket
import stat
import time
import tkinter as tk
from pathlib import Path
from queue import SimpleQueue
from tkinter import ttk
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from srf.gui import research_profile_store as store
from srf.gui.app import Application
from srf.gui.controller import AnalysisController
from srf.gui.profile_preferences import DisplayProfile
from srf.gui.research_profile_store import (
    SLOTS,
    ImportProfile,
    ResearchProfileError,
    ResearchProfiles,
    load_research_profiles,
    save_research_profiles,
)

HAR = Path(__file__).parent / "fixtures" / "http" / "synthetic_har_1_2.json"


@pytest.mark.parametrize(
    "budget,entries",
    [
        (0, 1),
        (65, 1),
        (True, 1),
        (1.0, 1),
        ("1", 1),
        (1, 0),
        (1, 10001),
        (1, True),
        (1, 1.0),
        (1, "1"),
    ],
)
def test_strict_limits(budget, entries):
    with pytest.raises(ValueError):
        ImportProfile(budget, entries)


def test_missing_and_roundtrip_all_slots(tmp_path):
    path = tmp_path / "research-import.json"
    initial = load_research_profiles(path)
    assert initial.current == ImportProfile(32, 10000)
    assert not path.exists()
    modified = initial.apply(1, ImportProfile(5, 2)).apply(2, ImportProfile(64, 3))
    save_research_profiles(path, modified)
    assert load_research_profiles(path) == modified
    assert modified.slots[0] == initial.slots[0]
    assert modified.slots[1] == ImportProfile(5, 2)
    assert modified.current == ImportProfile(64, 3)
    assert initial.selected == 0
    assert path.read_bytes() == (
        b'{"schema_version":1,"selected":2,"slots":[[32,10000],[5,2],[64,3]]}\n'
    )


@pytest.mark.parametrize(
    "payload",
    [
        b"{}",
        b"x" * 513,
        b"\xff",
        b"[" * 512,
        b'{"schema_version":2,"selected":0,"slots":[[32,10000],[8,1000],[64,10000]]}\n',
        b'{"schema_version":true,"selected":0,"slots":[[32,10000],[8,1000],[64,10000]]}\n',
        b'{"schema_version":1,"selected":true,"slots":[[32,10000],[8,1000],[64,10000]]}\n',
        b'{"schema_version":1,"selected":3,"slots":[[32,10000],[8,1000],[64,10000]]}\n',
        b'{"schema_version":1,"selected":0,"slots":[[32,10000],[8,1000],[64,10000]],"scope":[]}\n',
        b'{"schema_version":1,"selected":1,"selected":0,"slots":[[32,10000],[8,1000],[64,10000]]}\n',
        b'{"schema_version":1,"selected":0,"slots":[[32,10000],[8,1000],[64,10000]]}',
        b'{"schema_version":1,"selected":0,"slots":[[32,10000],[8,1000],[64,10001]]}\n',
        b'{"schema_version":1,"selected":0,"slots":[[32,10000],[8,1000]]}\n',
    ],
)
def test_invalid_settings_are_not_rewritten(tmp_path, payload):
    path = tmp_path / "research-import.json"
    path.write_bytes(payload)
    with pytest.raises(ResearchProfileError, match="Cannot load research profiles"):
        load_research_profiles(path)
    assert path.read_bytes() == payload


def test_reject_directory_and_failed_replace(tmp_path, monkeypatch):
    with pytest.raises(ResearchProfileError):
        load_research_profiles(tmp_path)
    with pytest.raises(ResearchProfileError):
        save_research_profiles(tmp_path, ResearchProfiles())
    path = tmp_path / "research-import.json"
    original = ResearchProfiles()
    save_research_profiles(path, original)

    def fail(*args):
        raise PermissionError("private path")

    monkeypatch.setattr(store.os, "replace", fail)
    with pytest.raises(ResearchProfileError, match="^Cannot save research profiles"):
        save_research_profiles(path, original.apply(1, ImportProfile(1, 1)))
    assert load_research_profiles(path) == original
    assert list(tmp_path.iterdir()) == [path]


def test_settings_paths_reject_relative_network_and_reparse(tmp_path, monkeypatch):
    with pytest.raises(ResearchProfileError):
        load_research_profiles(Path("relative.json"))
    with pytest.raises(ResearchProfileError):
        save_research_profiles(Path("relative.json"), ResearchProfiles())
    path = tmp_path / "research-import.json"
    monkeypatch.setattr(store, "_is_network_path", lambda _: True)
    with pytest.raises(ResearchProfileError):
        load_research_profiles(path)
    with pytest.raises(ResearchProfileError):
        save_research_profiles(path, ResearchProfiles())
    monkeypatch.setattr(store, "_is_network_path", lambda _: False)
    original = Path.lstat

    def marked(component):
        if component == tmp_path:
            return SimpleNamespace(
                st_mode=stat.S_IFDIR,
                st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT,
            )
        return original(component)

    monkeypatch.setattr(Path, "lstat", marked)
    with pytest.raises(ResearchProfileError):
        load_research_profiles(path)
    with pytest.raises(ResearchProfileError):
        save_research_profiles(path, ResearchProfiles())
    assert not path.exists()


def test_validate_profile_collection():
    for index in (-1, 3, True, 1.0):
        with pytest.raises(ValueError):
            ResearchProfiles().apply(index, ImportProfile(1, 1))
    with pytest.raises(ValueError):
        ResearchProfiles(0, (ImportProfile(1, 1),))
    with pytest.raises(ValueError):
        ResearchProfiles().apply(0, (1, 1))


def walk(parent):
    for child in parent.winfo_children():
        yield child
        yield from walk(child)


def panel_controls(app):
    panel = next(
        w
        for w in walk(app.body)
        if isinstance(w, ttk.LabelFrame)
        and w.cget("text") == "Research import profiles"
    )
    combo = next(w for w in walk(panel) if isinstance(w, ttk.Combobox))
    spins = [w for w in walk(panel) if isinstance(w, ttk.Spinbox)]
    apply = next(w for w in walk(panel) if isinstance(w, ttk.Button))
    return combo, spins, apply


def new_app(path=None, display=None):
    root = tk.Tk()
    root.withdraw()
    return Application(root, settings_path=display, research_settings_path=path)


def edit(app, index, budget, entries):
    combo, spins, apply = panel_controls(app)
    combo.set(SLOTS[index])
    combo.event_generate("<<ComboboxSelected>>")
    for spin, value in zip(spins, (budget, entries), strict=True):
        spin.set(str(value))
    apply.invoke()


def test_gui_explicit_apply_restore_and_isolation(tmp_path, monkeypatch):
    path = tmp_path / "research-import.json"
    display = tmp_path / "display.json"
    app = new_app(path, display)
    try:
        app.case.set("synthetic-local-case")
        app.path = "synthetic.har"
        session = object()
        app.controller.session = session
        start = Mock(side_effect=AssertionError("unexpected import"))
        review = Mock(side_effect=AssertionError("unexpected review"))
        monkeypatch.setattr(app.controller, "start", start)
        monkeypatch.setattr(app.controller, "start_review", review)
        app.show("Profiles")
        combo, _, _ = panel_controls(app)
        combo.set(SLOTS[1])
        combo.event_generate("<<ComboboxSelected>>")
        assert app.research_profiles.selected == 0
        assert not path.exists()
        edit(app, 1, 7, 42)
        assert app.research_profiles.current == ImportProfile(7, 42)
        assert app.budget.get() == "7"
        assert app.case.get() == "synthetic-local-case"
        assert app.path == "synthetic.har"
        assert app.controller.session is session
        assert app.display_profile is DisplayProfile.STANDARD
        assert not display.exists()
        start.assert_not_called()
        review.assert_not_called()
        app.show("Import HAR")
        assert any(
            "Normalized entry limit: 42" in w.cget("text")
            for w in walk(app.body)
            if isinstance(w, ttk.Label)
        )
        app.apply_display_profile(DisplayProfile.COMPACT)
        assert load_research_profiles(path).current == ImportProfile(7, 42)
    finally:
        app.close()

    app = new_app(path, display)
    try:
        assert app.research_profiles.selected == 1
        assert app.budget.get() == "7"
        assert app.display_profile is DisplayProfile.COMPACT
        assert app.controller.session is None
        assert app.path == ""
        assert app.case.get() == "local-import"
    finally:
        app.close()


def test_gui_invalid_busy_and_failed_save(tmp_path, monkeypatch):
    path = tmp_path / "research-import.json"
    path.write_bytes(b"bad")
    app = new_app(path)
    try:
        assert "Cannot load research profiles" in app.status.get()
        assert app.research_profiles == ResearchProfiles()
        app.show("Profiles")
        edit(app, 1, "65", 1)
        assert app.research_profiles == ResearchProfiles()
        assert path.read_bytes() == b"bad"
        app.controller._events = SimpleQueue()
        with pytest.raises(RuntimeError):
            app.apply_research_profile(1, ImportProfile(1, 1))
        app.show("Profiles")
        assert app.section == "Profiles"
        button = panel_controls(app)[2]
        assert button.instate(["!disabled"])
        button.invoke()
        assert app.research_profiles == ResearchProfiles()
        app.controller._events = None
        app.show("Profiles")

        def fail(*args):
            raise ResearchProfileError("Cannot save research profiles.")

        monkeypatch.setattr("srf.gui.app.save_research_profiles", fail)
        edit(app, 1, 1, 1)
        assert app.research_profiles == ResearchProfiles()
        assert app.budget.get() == "32"
        assert path.read_bytes() == b"bad"
        assert any(
            "Previous profile retained" in w.cget("text")
            for w in walk(app.body)
            if isinstance(w, ttk.Label)
        )
    finally:
        app.close()


def test_real_import_uses_selected_limit_without_authorization(monkeypatch):
    def offline(*args, **kwargs):
        pytest.fail("unexpected network operation")

    monkeypatch.setattr(socket, "socket", offline)
    monkeypatch.setattr(socket, "getaddrinfo", offline)
    app = new_app()
    try:
        app.show("Profiles")
        edit(app, 1, 8, 1)
        app.path = str(HAR.resolve())
        app.start()
        deadline = time.monotonic() + 15
        while app.controller.busy and time.monotonic() < deadline:
            app.root.update()
            time.sleep(0.01)
        assert not app.controller.busy
        session = app.controller.session
        assert session is not None
        assert session.imported.status == "partial"
        assert len(session.imported.exchanges) == 1
        assert session.scope_manifest is None
        assert session.scope_acceptance is None
        assert session.review_queue is None
        app.apply_research_profile(0, ImportProfile(32, 10000))
        assert app.controller.session is session
        assert len(session.imported.exchanges) == 1
    finally:
        app.close()


@pytest.mark.parametrize("entries", [0, 10001, True, "1", 1.0])
def test_controller_rejects_bad_entry_limit(entries):
    controller = AnalysisController()
    try:
        assert controller.start(
            str(HAR.resolve()), "synthetic", "32", max_entries=entries
        )
        deadline = time.monotonic() + 10
        result = None
        while controller.busy and time.monotonic() < deadline:
            result = controller.poll() or result
            time.sleep(0.005)
        assert not controller.busy
        assert result is not None and result.stage.startswith("Import failed")
        assert controller.session is None
    finally:
        controller.close()
