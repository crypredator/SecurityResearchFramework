"""Controlled synthetic guided workspace integration tests."""

import gc
import hashlib
import socket
import threading
import time

import pytest
from test_gui import _tk_root
from test_guided_verification import OWNER, RULE_IDS, fixture

from srf.analyzers.advanced_pipeline import analyze_research
from srf.gui import verification_controller as vc
from srf.gui.app import Application
from srf.gui.controller import Session
from srf.gui.verification_controller import VerificationController, local_context


def drain(controller):
    deadline = time.monotonic() + 10
    while controller.busy and time.monotonic() < deadline:
        event = controller.poll()
        if event is not None:
            assert event.ok
            return event
        time.sleep(0.005)
    pytest.fail("verification worker did not finish")


def configure(controller, args):
    assert controller.select(args["rule"], args["positions"], args["member_ordinals"])
    assert controller.set_context(args["context_bytes"])


@pytest.mark.parametrize("rule", RULE_IDS)
def test_controller_full_workflow(rule, monkeypatch):
    def offline(*args, **kwargs):
        pytest.fail("unexpected network operation")

    monkeypatch.setattr(socket, "socket", offline)
    monkeypatch.setattr(socket, "getaddrinfo", offline)
    source, args = fixture(rule)
    c = VerificationController(source)
    assert c.catalog()
    assert drain(c).value.status == "ready"
    configure(c, args)
    assert c.plan()
    assert drain(c).value.status == "context_required"
    assert c.raw is None and c.accepted is None
    configure(c, args)
    assert c.evaluate()
    assert drain(c).value.status == "context_required"
    assert c.accept_context()
    assert c.accepted == args["accepted_context"]
    assert c.evaluate()
    result = drain(c).value
    assert result.finding_count == 1 and result.confirmed_count == 0
    assert not c.assess("reviewer", "Reviewed evidence.", False)
    assert not c.assess("", "Reviewed evidence.", True)
    assert c.assess("reviewer", "Reviewed independent policy and evidence.", True)
    assert drain(c).value.confirmed_count == 1
    assert c.result.case.findings[0].id == result.case.findings[0].id
    assert result.case.findings[0].status == "Potential Finding"
    assert not c.assess("reviewer", "Reviewed evidence.", True)
    c.close()
    assert c.raw is None and c.result is None and c.source is None


@pytest.mark.parametrize(
    "mode", ["changed_bytes", "changed_selection", "reopen_same", "oversize"]
)
def test_acceptance_and_verdict_invalidation(mode):
    source, args = fixture(OWNER)
    c = VerificationController(source)
    configure(c, args)
    assert c.accept_context() and c.evaluate()
    assert drain(c).value.finding_count == 1
    if mode == "changed_bytes":
        assert c.set_context(c.raw + b" ")
    elif mode == "changed_selection":
        assert c.select(OWNER, (0,), (1, 0))
    elif mode == "reopen_same":
        assert c.replace_context(c.raw)
    else:
        assert not c.set_context(b"x" * 16385)
    assert c.accepted is None and c.result is None
    assert not c.assess("reviewer", "Reviewed evidence.", True)
    c.close()


def test_worker_exclusion_and_late_result(monkeypatch):
    source, args = fixture(OWNER)
    entered, release = threading.Event(), threading.Event()

    def delayed(*a, **kw):
        entered.set()
        assert release.wait(5)
        return object()

    monkeypatch.setattr(vc, "evaluate_guided", delayed)
    c = VerificationController(source)
    configure(c, args)
    assert c.accept_context() and c.evaluate()
    assert entered.wait(2)
    assert not c.plan() and not c.catalog()
    assert not c.select(OWNER, (0,), ())
    assert not c.set_context(None)
    assert not c.accept_context()
    c.close()
    release.set()
    assert c.poll() is None and c.result is None and not c.busy


def test_safe_worker_exception(monkeypatch):
    source, args = fixture(OWNER)
    c = VerificationController(source)
    configure(c, args)

    def broken(*a, **kw):
        raise RuntimeError("PRIVATE_MARKER")

    monkeypatch.setattr(vc, "evaluate_guided", broken)
    assert c.evaluate()
    deadline = time.monotonic() + 5
    while c.busy and time.monotonic() < deadline:
        event = c.poll()
        if event is not None:
            assert not event.ok and event.value is None
            assert "PRIVATE_MARKER" not in repr(event)
            assert c.result is None
            return
        time.sleep(0.005)
    pytest.fail("missing safe failure")


@pytest.mark.parametrize("raw", [b"", b"x" * 16385, b"\xff", b"\x00"])
def test_local_context_bounds(tmp_path, raw):
    p = tmp_path / "context.json"
    p.write_bytes(raw)
    with pytest.raises(ValueError, match="Invalid local context document"):
        local_context(str(p))


def test_local_context_preserves_original_bytes(tmp_path):
    p = tmp_path / "context.json"
    raw = b'{\r\n  "test": true\r\n}\r\n'
    p.write_bytes(raw)
    assert local_context(str(p)) == raw


def pump(root, workspace):
    deadline = time.monotonic() + 10
    while workspace.busy and time.monotonic() < deadline:
        root.update()
        time.sleep(0.005)
    root.update()
    assert not workspace.busy


def test_desktop_workspace_end_to_end_and_navigation(monkeypatch, tmp_path):
    source, args = fixture(OWNER)
    root = _tk_root()
    app = None
    try:
        app = Application(root)
        app.controller.session = Session(source, analyze_research(source))
        app.show("Findings")
        w = app.workspace
        pump(root, w)
        assert w.rule.get() == OWNER
        assert w.exchange_table.get_children() == ("0",)
        w.exchange_table.selection_set("0")
        w.choose_positions()
        w.ordinals.set("0,1")
        w.prepare()
        pump(root, w)
        assert w.controller.accepted is None
        assert '"owner": null' in w.editor.get("1.0", "end")
        p = tmp_path / "context.json"
        raw = args["context_bytes"] + b"\r\n"
        p.write_bytes(raw)
        monkeypatch.setattr(
            "srf.gui.verification_workspace.filedialog.askopenfilename",
            lambda **kw: str(p),
        )
        w.open_context()
        root.update()
        w.accept()
        assert w.controller.accepted.document_digest == hashlib.sha256(raw).hexdigest()
        w.evaluate()
        pump(root, w)
        assert w.controller.result.finding_count == 1
        assert "Potential Finding" in w.detail.get("1.0", "end")
        assert "api.invalid" not in w.detail.get("1.0", "end")
        assert "fixture-account" not in w.detail.get("1.0", "end")
        assert str(w.confirm_button.cget("state")) == "normal"
        w.analyst.set("reviewer")
        w.rationale.set("Reviewed independent fixture policy and evidence.")
        w.reviewed.set(True)
        w.assess()
        pump(root, w)
        assert w.controller.result.confirmed_count == 1
        assert "Confirmed Vulnerability" in w.detail.get("1.0", "end")
        app.show("Dashboard")
        app.show("Findings")
        assert app.workspace is w
        assert w.controller.result.confirmed_count == 1
        w.editor.insert("end", " ")
        root.update()
        assert w.controller.result is None and w.controller.accepted is None
        assert "Confirmed Vulnerability" not in w.detail.get("1.0", "end")
        assert str(w.confirm_button.cget("state")) == "disabled"
        app.show("Import HAR")
        app.path = str(tmp_path / "missing.har")
        app.start()
        assert app.workspace is None
        assert w.controller.source is None
        deadline = time.monotonic() + 10
        while app.controller.busy and time.monotonic() < deadline:
            root.update()
            time.sleep(0.005)
        assert not app.controller.busy
    finally:
        if app is not None:
            app.close()
        else:
            root.destroy()
        app = None
        gc.collect()


def test_visible_minimum_window_and_busy_navigation():
    source, args = fixture(OWNER)
    root = _tk_root()
    app = None
    try:
        app = Application(root)
        app.controller.session = Session(source, analyze_research(source))
        root.geometry("960x640")
        root.deiconify()
        app.show("Findings")
        w = app.workspace
        pump(root, w)
        w.tabs.select(w.context_tab)
        root.update()
        assert w.editor.winfo_height() > 25
        assert w.editor.winfo_ismapped()
        w.ordinals.set("0,1")
        w._write(args["context_bytes"])
        w.accept()
        w.evaluate()
        assert w.busy
        app.show("Dashboard")
        assert app.section == "Findings"
        app.start()
        assert not app.controller.busy
        pump(root, w)
        assert w.controller.result.finding_count == 1
        assert w.confirm_button.winfo_ismapped()
        assert w.confirm_button.winfo_height() > 10
        assert w.detail.winfo_height() > 25
    finally:
        if app is not None:
            app.close()
        else:
            root.destroy()
        app = None
        gc.collect()


def test_no_network_path_context_read(monkeypatch):
    from pathlib import Path

    def forbidden(*args, **kwargs):
        pytest.fail("network path reached local file inspection")

    monkeypatch.setattr(Path, "lstat", forbidden)
    monkeypatch.setattr(Path, "is_file", forbidden)
    with pytest.raises(ValueError, match="Invalid local context document"):
        local_context("//synthetic.invalid/share/context.json")


def test_real_har_import_to_guided_workspace(tmp_path):
    import json

    from test_sensitive_data import entry, raw_har

    obj = entry(
        url="https://api.invalid/tenants/1/orders/7",
        response_body=json.dumps({"id": "7", "status": "approved"}),
    )
    obj["request"]["method"] = "GET"
    capture = tmp_path / "synthetic.har"
    capture.write_bytes(raw_har([obj]))
    root = _tk_root()
    app = None
    try:
        app = Application(root)
        app.show("Import HAR")
        app.path = str(capture)
        app.case.set("synthetic-guided-ui")
        app.start()
        deadline = time.monotonic() + 10
        while app.controller.busy and time.monotonic() < deadline:
            root.update()
            time.sleep(0.005)
        assert not app.controller.busy
        assert app.controller.session.imported.status == "complete"
        app.show("Findings")
        w = app.workspace
        pump(root, w)
        assert w.rule.get() == OWNER
        w.ordinals.set("0,1")
        w.prepare()
        pump(root, w)
        draft = json.loads(w.editor.get("1.0", "end"))
        _, args = fixture(OWNER)
        independent = json.loads(args["context_bytes"])
        for key in draft:
            if draft[key] is None:
                draft[key] = independent[key]
        w._write(json.dumps(draft).encode("utf-8"))
        w.accept()
        w.evaluate()
        pump(root, w)
        assert w.controller.result.finding_count == 1
        assert w.controller.result.confirmed_count == 0
        assert "Potential Finding" in w.detail.get("1.0", "end")
    finally:
        if app is not None:
            app.close()
        else:
            root.destroy()
        app = None
        gc.collect()
