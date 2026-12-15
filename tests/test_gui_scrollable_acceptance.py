"""Acceptance tests for the main GUI overflow viewport."""

import socket
import threading
import time
import tkinter as tk
from pathlib import Path
from tkinter import ttk

import pytest

from srf.gui import controller as gui_controller
from srf.gui.app import SECTIONS, Application
from srf.gui.controller import Event
from srf.gui.display_profile_store import default_settings_path
from srf.gui.profile_preferences import DisplayProfile
from srf.gui.scrollable_viewport import ScrollableViewport
from srf.knowledge.scope_models import ScopeManifest, ScopeRule

HAR = Path(__file__).parent / "fixtures" / "http" / "synthetic_har_1_2.json"


def root_or_skip():
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        pytest.skip(f"Tk desktop session unavailable: {exc}")
    root.geometry("480x320")
    root.deiconify()
    root.update()
    return root


def root_exists(root):
    try:
        return bool(root.winfo_exists())
    except tk.TclError:
        return False


def pump(app, timeout=30):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        app.root.update()
        if (
            not app.controller.busy
            and app.callback is None
            and not (app.workspace is not None and app.workspace.busy)
        ):
            return
        time.sleep(0.01)
    raise AssertionError("GUI worker timeout")


def test_viewport_scrollbars_follow_content_size():
    root = root_or_skip()
    viewport = ScrollableViewport(root, padding=4)
    viewport.pack(fill="both", expand=True)
    try:
        ttk.Label(viewport.body, text="Small page").pack(anchor="w")
        viewport.refresh()
        root.update()
        assert not viewport.vertical.winfo_ismapped()
        assert not viewport.horizontal.winfo_ismapped()

        for index in range(20):
            ttk.Label(viewport.body, text=f"Row {index}").pack(anchor="w")
        ttk.Label(viewport.body, text="W" * 80).pack(anchor="w")
        viewport.refresh()
        root.update()
        assert viewport.vertical.winfo_ismapped()
        assert viewport.horizontal.winfo_ismapped()
        assert viewport.canvas.cget("scrollregion") != "0 0 0 0"
        viewport.canvas.yview_moveto(1)
        viewport.canvas.xview_moveto(1)
        root.update()
        assert viewport.canvas.yview()[0] > 0
        assert viewport.canvas.xview()[0] > 0

        root.geometry("960x640")
        root.update()
        assert not viewport.vertical.winfo_ismapped()
        assert not viewport.horizontal.winfo_ismapped()
        assert viewport.canvas.yview()[0] == 0
        assert viewport.canvas.xview()[0] == 0

        root.geometry("480x320")
        root.update()
        assert viewport.vertical.winfo_ismapped()
        assert viewport.horizontal.winfo_ismapped()

        for child in viewport.body.winfo_children():
            child.destroy()
        ttk.Label(viewport.body, text="Small page again").pack(anchor="w")
        viewport.refresh()
        root.update()
        assert not viewport.vertical.winfo_ismapped()
        assert not viewport.horizontal.winfo_ismapped()
        assert viewport.canvas.yview()[0] == 0
        assert viewport.canvas.xview()[0] == 0
    finally:
        root.destroy()


def test_e2e_pages_fit_or_scroll_in_both_display_profiles(monkeypatch, tmp_path):
    root = root_or_skip()
    display_path = tmp_path / "SRF" / "display.json"
    research_path = display_path.with_name("research-import.json")
    app = Application(
        root,
        settings_path=display_path,
        research_settings_path=research_path,
    )
    try:

        def offline(*args, **kwargs):
            raise AssertionError("external network forbidden")

        monkeypatch.setattr(socket, "socket", offline)
        monkeypatch.setattr(socket, "getaddrinfo", offline)
        root.update()
        assert not display_path.exists()
        assert not research_path.exists()

        app.path = str(HAR.resolve())
        app.case.set("synthetic-layout-acceptance")
        app.show("Import HAR")
        app.start()
        pump(app)
        session = app.controller.session
        assert session is not None
        assert session.imported.status == "complete"
        assert len(session.imported.exchanges) == 4

        manifest = ScopeManifest(
            program="Synthetic",
            source_reference="local fixture",
            includes=(
                ScopeRule(
                    scheme="https",
                    host="example.invalid",
                    methods=("GET", "POST"),
                ),
            ),
        )
        app.start_review(manifest)
        pump(app)
        session = app.controller.session
        assert session.scope_acceptance is not None
        assert session.review_queue is not None
        assert session.policy_review is not None
        assert session.inventory_review is not None

        for profile in DisplayProfile:
            app.apply_display_profile(profile)
            root.update()
            for section in SECTIONS:
                app.show(section)
                root.update_idletasks()
                root.update()
                if section == "Findings" and app.workspace is not None:
                    pump(app)

                assert app.body.winfo_width() >= app.body.winfo_reqwidth()
                assert app.body.winfo_height() >= app.body.winfo_reqheight()
                assert app.viewport.vertical.winfo_ismapped() == (
                    app.body.winfo_reqheight() > app.viewport.canvas.winfo_height() + 1
                )
                assert app.viewport.horizontal.winfo_ismapped() == (
                    app.body.winfo_reqwidth() > app.viewport.canvas.winfo_width() + 1
                )

        app.show("Review Queue")
        root.update()
        assert app.viewport.vertical.winfo_ismapped()
        app.viewport.canvas.yview_moveto(1)
        root.update()
        assert app.viewport.canvas.yview()[0] > 0

        app.show("Scoped Inventory")
        root.update()
        assert app.viewport.horizontal.winfo_ismapped()
        app.viewport.canvas.xview_moveto(1)
        root.update()
        assert app.viewport.canvas.xview()[0] > 0
    finally:
        app.close()


def test_normal_launcher_uses_separate_settings_without_startup_writes(
    monkeypatch, tmp_path
):
    import srf.gui.app as gui_app

    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    expected = default_settings_path()
    assert expected is not None
    research = expected.with_name("research-import.json")
    real_tk = gui_app.tk.Tk

    def scheduled_root():
        root = real_tk()
        root.after(100, root.destroy)
        return root

    monkeypatch.setattr(gui_app.tk, "Tk", scheduled_root)
    gui_app.main()
    assert not expected.exists()
    assert not research.exists()


def test_worker_starts_after_page_teardown_and_close_waits(monkeypatch):
    root = root_or_skip()
    app = Application(root)
    entered = threading.Event()
    release = threading.Event()

    def delayed(events, raw, case_id, budget, max_entries):
        entered.set()
        assert release.wait(5)
        events.put(Event("Import failed. Check the local file, case and byte budget."))

    monkeypatch.setattr(gui_controller, "_run", delayed)
    try:
        app.show("Profiles")
        app.path = str(HAR.resolve())
        app.start()
        assert entered.wait(2)
        assert app.section == "Import HAR"
        assert all(control.instate(["disabled"]) for control in app.import_controls)

        app.show("Profiles")
        assert app.section == "Import HAR"
        app.close()
        assert root_exists(root)

        release.set()
        deadline = time.monotonic() + 10
        while root_exists(root) and time.monotonic() < deadline:
            try:
                root.update()
            except tk.TclError:
                break
            time.sleep(0.01)
        assert not root_exists(root)
    finally:
        release.set()
        if root_exists(root):
            app.close()
            try:
                root.update()
            except tk.TclError:
                pass
