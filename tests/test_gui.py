import gc
import socket
import threading
import time
import tkinter as tk
from pathlib import Path
from stat import FILE_ATTRIBUTE_REPARSE_POINT
from tkinter import ttk
from types import SimpleNamespace

import pytest

from srf.gui import controller as gui_controller
from srf.gui.app import Application
from srf.gui.controller import AnalysisController, Event, Session, _local_file
from srf.gui.views import dashboard

HAR = Path(__file__).parent / "fixtures" / "http" / "synthetic_har_1_2.json"


def _drain(controller, timeout=20):
    events = []
    deadline = time.monotonic() + timeout
    while controller.busy and time.monotonic() < deadline:
        event = controller.poll()
        if event is not None:
            events.append(event)
        else:
            time.sleep(0.005)
    assert not controller.busy, "GUI analysis worker did not finish in time"
    return events


def _tk_root():
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        pytest.skip(f"Tk desktop session unavailable: {exc}")
    root.withdraw()
    return root


def test_local_file_requires_absolute_existing_local_path(tmp_path):
    with pytest.raises(ValueError):
        _local_file("relative.har")
    with pytest.raises(ValueError):
        _local_file("https://example.invalid/capture.har")
    with pytest.raises(ValueError):
        _local_file(str(tmp_path / "missing.har"))


def test_local_file_rejects_reparse_point(tmp_path, monkeypatch):
    target = tmp_path / "target.har"
    target.write_bytes(b"{}")
    original_lstat = Path.lstat

    def marked_lstat(path):
        if path == target:
            return SimpleNamespace(st_file_attributes=FILE_ATTRIBUTE_REPARSE_POINT)
        return original_lstat(path)

    monkeypatch.setattr(Path, "lstat", marked_lstat)
    with pytest.raises(ValueError):
        _local_file(str(target))


def test_controller_imports_synthetic_har_and_runs_baseline(monkeypatch):
    def offline(*args, **kwargs):
        pytest.fail("unexpected network operation")

    monkeypatch.setattr(socket, "socket", offline)
    monkeypatch.setattr(socket, "getaddrinfo", offline)
    controller = AnalysisController()
    assert controller.start(str(HAR.resolve()), "gui-smoke", "32")
    events = _drain(controller)
    assert [event.stage for event in events] == ["Analyzing", "Finished"]
    session = controller.session
    assert session is not None
    assert session.imported.status == "complete"
    summary = session.research.baseline.summary
    assert summary.exchanges == 4
    assert len(summary.stages) == 6
    assert session.research.advanced is None


def test_controller_reports_safe_import_failure(tmp_path):
    missing = tmp_path / "missing.har"
    controller = AnalysisController()
    assert controller.start(str(missing), "gui-smoke", "32")
    events = _drain(controller)
    assert len(events) == 1
    assert events[0].stage == (
        "Import failed. Check the local file, case and byte budget."
    )
    assert str(tmp_path) not in repr(events[0])
    assert controller.session is None


def test_controller_keeps_failed_har_import_as_failed_summary(tmp_path):
    malformed = tmp_path / "malformed.har"
    malformed.write_bytes(b"{")
    controller = AnalysisController()
    assert controller.start(str(malformed), "gui-smoke", "32")
    events = _drain(controller)
    assert [event.stage for event in events] == ["Analyzing", "Finished"]
    assert controller.session is not None
    assert controller.session.imported.status == "failed"
    assert controller.session.research.baseline.summary.status == "failed"


def test_controller_rejects_second_job_and_discards_late_result(tmp_path, monkeypatch):
    source = tmp_path / "synthetic.har"
    source.write_bytes(b"synthetic")
    entered = threading.Event()
    release = threading.Event()

    def fake_import(case, stream, options):
        entered.set()
        assert release.wait(5)
        return object()

    monkeypatch.setattr(gui_controller, "_local_file", lambda raw: source)
    monkeypatch.setattr(gui_controller, "import_artifact", fake_import)
    monkeypatch.setattr(gui_controller, "analyze_research", lambda imported: object())

    controller = AnalysisController()
    started = time.monotonic()
    assert controller.start(str(source), "gui-smoke", "32")
    assert time.monotonic() - started < 0.5
    assert entered.wait(2)
    assert controller.busy
    assert not controller.start(str(source), "second-case", "32")

    controller.close()
    release.set()
    time.sleep(0.05)
    assert not controller.busy
    assert controller.poll() is None
    assert controller.session is None


def test_session_and_event_repr_do_not_expose_imported_data():
    sentinel = "SENSITIVE_SYNTHETIC_BODY_MARKER"
    session = Session(imported=sentinel, research=sentinel)
    event = Event("Finished", session)
    assert sentinel not in repr(session)
    assert sentinel not in repr(event)


def test_application_window_and_dashboard_smoke():
    root = _tk_root()
    app = None
    try:
        app = Application(root)
        root.update_idletasks()
        assert root.title() == "SRF \u2014 Security Research Framework"
        assert root.minsize() == (960, 640)
        assert app.section == "Dashboard"
        app.show("Import HAR")
        root.update_idletasks()
        assert app.section == "Import HAR"
        app.show("Endpoints")
        root.update_idletasks()
        assert any(
            isinstance(widget, ttk.Label)
            and widget.cget("text") == "Import local HAR first."
            for widget in app.body.winfo_children()
        )
        app.path = str(HAR.resolve())
        app.show("Import HAR")
        app.start()
        deadline = time.monotonic() + 20
        while app.controller.busy and time.monotonic() < deadline:
            root.update()
            time.sleep(0.005)
        root.update_idletasks()
        assert not app.controller.busy
        assert app.section == "Dashboard"
        assert app.controller.session is not None
        assert "Import: complete" in app.status.get()
    finally:
        if app is not None:
            app.close()
            app = None
        else:
            root.destroy()
        gc.collect()


def test_dashboard_shows_real_pipeline_metrics():
    controller = AnalysisController()
    assert controller.start(str(HAR.resolve()), "dashboard-smoke", "32")
    _drain(controller)
    root = _tk_root()
    try:
        frame = ttk.Frame(root)
        frame.pack()
        dashboard(frame, controller.session)
        root.update_idletasks()
        labels = []

        def collect(widget):
            for child in widget.winfo_children():
                try:
                    value = child.cget("text")
                except tk.TclError:
                    value = ""
                if value:
                    labels.append(str(value))
                collect(child)

        collect(frame)
        assert "Pipeline metrics" in labels
        assert "Baseline stages" in labels
        assert "Sensitive data" in labels
        assert "HTTP Exchanges" in labels
        assert "Endpoints" in labels
        assert "inventory" not in labels
        assert any(value in {"complete", "partial", "failed"} for value in labels)
    finally:
        root.destroy()


@pytest.mark.parametrize("budget", ["0", "65", "bad"])
def test_invalid_gui_budget(budget, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("invalid budget reached importer")

    monkeypatch.setattr(gui_controller, "import_artifact", forbidden)
    c = AnalysisController()
    assert c.start(str(HAR.resolve()), "case", budget)
    assert _drain(c)[0].stage.startswith("Import failed")
    assert c.session is None


def test_new_job_clears_previous_session(tmp_path):
    c = AnalysisController()
    assert c.start(str(HAR.resolve()), "first", "32")
    _drain(c)
    assert c.session is not None
    assert c.start(str(tmp_path / "missing.har"), "second", "32")
    assert c.session is None
    _drain(c)
    assert c.session is None


def test_network_path_rejected_before_io(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("network path reached file inspection")

    monkeypatch.setattr(Path, "lstat", forbidden)
    monkeypatch.setattr(Path, "is_file", forbidden)
    with pytest.raises(ValueError):
        _local_file("//synthetic.invalid/share/capture.har")
