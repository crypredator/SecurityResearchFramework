"""Controlled synthetic guided workspace integration tests."""

import gc
import hashlib
import socket
import threading
import time

import pytest
from test_gui import _tk_root
from test_guided_verification import OWNER, RULE_IDS, fixture
from test_replayed_reasoning import capture

from srf.analyzers.advanced_pipeline import analyze_research
from srf.gui import verification_controller as vc
from srf.gui.app import Application
from srf.gui.controller import Session
from srf.gui.verification_controller import VerificationController, local_context
from srf.knowledge import ScopeManifest, ScopeRule


def drain(controller):
    deadline = time.monotonic() + 10
    while controller.busy and time.monotonic() < deadline:
        event = controller.poll()
        if event is not None:
            assert event.ok
            return event
        time.sleep(0.005)
    pytest.fail("verification worker did not finish")


def bound(monkeypatch, tmp_path, rule=OWNER, host="api.invalid"):
    data, raw = capture(monkeypatch, rule, host=host)
    source, args, _, manifest, acceptance = data
    path = tmp_path / "source.har"
    path.write_bytes(raw)
    binding = dict(source_path=str(path), manifest=manifest, acceptance=acceptance)
    return source, args, binding


def configure(controller, args):
    assert controller.select(args["rule"], args["positions"], args["member_ordinals"])
    assert controller.set_context(args["context_bytes"])


@pytest.mark.parametrize("rule", RULE_IDS)
def test_controller_full_workflow(rule, monkeypatch, tmp_path):
    def offline(*args, **kwargs):
        pytest.fail("unexpected network operation")

    monkeypatch.setattr(socket, "socket", offline)
    monkeypatch.setattr(socket, "getaddrinfo", offline)
    source, args, binding = bound(monkeypatch, tmp_path, rule)
    c = VerificationController(source, **binding)
    assert c.catalog()
    assert drain(c).value.status == "ready"
    configure(c, args)
    assert c.plan()
    assert drain(c).value.status == "context_required"
    assert c.raw is None and c.accepted is None
    configure(c, args)
    assert c.evaluate()
    assert drain(c).value.disposition == "HOLD_UNRESOLVED"
    assert c.accept_context()
    assert c.accepted == args["accepted_context"]
    assert c.evaluate()
    result = drain(c).value
    assert result.disposition == "HOLD_CONDITIONAL_SUPPORT"
    assert not result.confirmation_allowed
    assert not c.assess("reviewer", "Reviewed evidence.", False)
    assert not c.assess("", "Reviewed evidence.", True)
    assert c.assess("reviewer", "Reviewed independent policy and evidence.", True)
    assert c.note.result is result and c.result is result
    assert not c.result.confirmation_allowed
    assert not c.assess("reviewer", "Reviewed evidence.", True)
    c.close()
    assert c.raw is None and c.result is None and c.source is None


@pytest.mark.parametrize(
    "mode", ["changed_bytes", "changed_selection", "reopen_same", "oversize"]
)
def test_acceptance_and_verdict_invalidation(mode, monkeypatch, tmp_path):
    source, args, binding = bound(monkeypatch, tmp_path)
    c = VerificationController(source, **binding)
    configure(c, args)
    assert c.accept_context() and c.evaluate()
    assert drain(c).value.disposition == "HOLD_CONDITIONAL_SUPPORT"
    assert c.assess("reviewer", "Reviewed evidence.", True)
    assert c.note is not None
    if mode == "changed_bytes":
        assert c.set_context(c.raw + b" ")
    elif mode == "changed_selection":
        assert c.select(OWNER, (0,), (1, 0))
    elif mode == "reopen_same":
        assert c.replace_context(c.raw)
    else:
        assert not c.set_context(b"x" * 16385)
    assert c.accepted is None and c.result is None and c.note is None
    assert not c.assess("reviewer", "Reviewed evidence.", True)
    c.close()


def test_worker_exclusion_and_late_result(monkeypatch, tmp_path):
    source, args, binding = bound(monkeypatch, tmp_path)
    entered, release = threading.Event(), threading.Event()

    def delayed(*a, **kw):
        entered.set()
        assert release.wait(5)
        return object()

    monkeypatch.setattr(vc, "review_false_positives", delayed)
    c = VerificationController(source, **binding)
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


def test_safe_worker_exception(monkeypatch, tmp_path):
    source, args, binding = bound(monkeypatch, tmp_path)
    c = VerificationController(source, **binding)
    configure(c, args)

    def broken(*a, **kw):
        raise RuntimeError("PRIVATE_MARKER")

    monkeypatch.setattr(vc, "review_false_positives", broken)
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
    source, args, binding = bound(monkeypatch, tmp_path)
    root = _tk_root()
    app = None
    try:
        app = Application(root)
        app.controller.session = Session(
            source,
            analyze_research(source),
            source_path=binding["source_path"],
            scope_manifest=binding["manifest"],
            scope_acceptance=binding["acceptance"],
        )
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
        assert w.controller.result.disposition == "HOLD_CONDITIONAL_SUPPORT"
        assert "HOLD_CONDITIONAL_SUPPORT" in w.detail.get("1.0", "end")
        assert "api.invalid" not in w.detail.get("1.0", "end")
        assert "fixture-account" not in w.detail.get("1.0", "end")
        assert str(w.confirm_button.cget("state")) == "normal"
        w.analyst.set("reviewer")
        w.rationale.set("Reviewed independent fixture policy and evidence.")
        w.reviewed.set(True)
        w.assess()
        assert w.controller.note is not None
        assert "Local analyst note recorded" in w.detail.get("1.0", "end")
        assert "Local selectors" in w.detail.get("1.0", "end")
        assert "Selector: " in w.detail.get("1.0", "end")
        assert "Transformations: " in w.detail.get("1.0", "end")
        assert str(w.copy_button.cget("state")) == "normal"
        w.copy_button.invoke()
        import json

        copied = json.loads(root.clipboard_get())
        assert copied["disposition"] == "HOLD_CONDITIONAL_SUPPORT"
        assert copied["confirmation_allowed"] is False
        assert "local_evidence" not in root.clipboard_get()
        assert "Reviewed independent fixture policy" not in root.clipboard_get()
        assert "fixture-account" not in root.clipboard_get()
        root.clipboard_clear()
        app.show("Dashboard")
        app.show("Findings")
        assert app.workspace is w
        assert w.controller.note is not None
        w.editor.insert("end", " ")
        root.update()
        assert w.controller.result is None and w.controller.accepted is None
        assert "Confirmed Vulnerability" not in w.detail.get("1.0", "end")
        assert w.controller.review_json() is None
        assert str(w.copy_button.cget("state")) == "disabled"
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


def test_visible_minimum_window_and_busy_navigation(monkeypatch, tmp_path):
    source, args, binding = bound(monkeypatch, tmp_path)
    root = _tk_root()
    app = None
    try:
        app = Application(root)
        app.controller.session = Session(
            source,
            analyze_research(source),
            source_path=binding["source_path"],
            scope_manifest=binding["manifest"],
            scope_acceptance=binding["acceptance"],
        )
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
        assert w.controller.result.disposition == "HOLD_CONDITIONAL_SUPPORT"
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
        app.show("Review Queue")
        app.start_review(
            ScopeManifest(
                program="Synthetic",
                source_reference="local fixture",
                includes=(
                    ScopeRule(scheme="https", host="api.invalid", methods=("GET",)),
                ),
            )
        )
        deadline = time.monotonic() + 10
        while app.controller.busy and time.monotonic() < deadline:
            root.update()
            time.sleep(0.005)
        assert not app.controller.busy
        assert app.controller.session.scope_acceptance is not None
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
        assert w.controller.result.disposition == "HOLD_CONDITIONAL_SUPPORT"
        assert not w.controller.result.confirmation_allowed
        assert "HOLD_CONDITIONAL_SUPPORT" in w.detail.get("1.0", "end")
    finally:
        if app is not None:
            app.close()
        else:
            root.destroy()
        app = None
        gc.collect()


def failed(controller):
    deadline = time.monotonic() + 10
    while controller.busy and time.monotonic() < deadline:
        event = controller.poll()
        if event is not None:
            assert not event.ok and event.value is None
            assert controller.result is None and controller.note is None
            return event
        time.sleep(0.005)
    pytest.fail("missing failed evaluation")


def test_no_scope_never_runs_evaluation(monkeypatch):
    source, args = fixture(OWNER)
    c = VerificationController(source)
    configure(c, args)
    assert c.accept_context()

    def forbidden(*args, **kwargs):
        pytest.fail("unscoped evaluation dispatched")

    monkeypatch.setattr(vc, "review_false_positives", forbidden)
    assert not c.evaluate()
    assert not c.assess("reviewer", "reviewed", True)
    assert c.result is None


@pytest.mark.parametrize(
    "kind,diagnostic",
    [
        ("changed", "source_replay_failed"),
        ("deleted", "original_har_unavailable"),
        ("over_limit", "source_limit"),
        ("stale_scope", "scope_binding_failed"),
    ],
)
def test_failure_clears_previous_result_and_note(
    monkeypatch, tmp_path, kind, diagnostic
):
    from pathlib import Path

    source, args, binding = bound(monkeypatch, tmp_path)
    c = VerificationController(source, **binding)
    configure(c, args)
    assert c.accept_context() and c.evaluate()
    assert drain(c).value.disposition == "HOLD_CONDITIONAL_SUPPORT"
    assert c.assess("reviewer", "reviewed", True)
    path = Path(binding["source_path"])
    if kind == "changed":
        path.write_bytes(path.read_bytes() + b" ")
    elif kind == "deleted":
        path.unlink()
    elif kind == "over_limit":
        monkeypatch.setattr(vc, "MAX_SOURCE_BYTES", 1)
    else:
        c.scope_acceptance = c.scope_acceptance.model_copy(
            update={"scope_digest": "0" * 64}
        )
    assert c.evaluate()
    assert failed(c).diagnostic == diagnostic
    assert not c.assess("reviewer", "reviewed", True)


def test_outside_scope_is_blocked_and_cannot_record_support(monkeypatch, tmp_path):
    source, args, binding = bound(monkeypatch, tmp_path, host="other.invalid")
    c = VerificationController(source, **binding)
    configure(c, args)
    assert c.accept_context() and c.evaluate()
    result = drain(c).value
    assert result.disposition == "BLOCKED"
    assert not c.can_note and not c.assess("reviewer", "reviewed", True)


def test_refuted_result_cannot_be_promoted_by_note(monkeypatch, tmp_path):
    import json

    source, args, binding = bound(monkeypatch, tmp_path)
    c = VerificationController(source, **binding)
    configure(c, args)
    doc = json.loads(c.raw)
    doc["effective_subject"] = doc["owner"]
    assert c.set_context(json.dumps(doc).encode())
    assert c.accept_context() and c.evaluate()
    assert drain(c).value.disposition == "CONDITIONAL_REFUTATION_ONLY"
    assert not c.can_note and not c.assess("reviewer", "reviewed", True)


def test_wrong_worker_type_cannot_restore_previous_verdict(monkeypatch, tmp_path):
    source, args, binding = bound(monkeypatch, tmp_path)
    c = VerificationController(source, **binding)
    configure(c, args)
    assert c.accept_context() and c.evaluate()
    assert drain(c).value.disposition == "HOLD_CONDITIONAL_SUPPORT"
    monkeypatch.setattr(vc, "review_false_positives", lambda *a, **kw: object())
    assert c.evaluate()
    failed(c)
    assert not c.can_note


def test_scope_replacement_invalidates_hidden_workspace(monkeypatch, tmp_path):
    source, args, binding = bound(monkeypatch, tmp_path)
    root = _tk_root()
    app = None
    try:
        app = Application(root)
        app.controller.session = Session(
            source,
            analyze_research(source),
            source_path=binding["source_path"],
            scope_manifest=binding["manifest"],
            scope_acceptance=binding["acceptance"],
        )
        app.show("Findings")
        w = app.workspace
        pump(root, w)
        w.ordinals.set("0,1")
        w._write(args["context_bytes"])
        w.accept()
        w.evaluate()
        pump(root, w)
        assert w.controller.result.disposition == "HOLD_CONDITIONAL_SUPPORT"
        app.show("Review Queue")
        app.start_review(
            ScopeManifest(
                program="Synthetic replacement",
                source_reference="local fixture",
                includes=(
                    ScopeRule(scheme="https", host="other.invalid", methods=("GET",)),
                ),
            )
        )
        assert app.workspace is None and w.controller.result is None
        assert w.controller.scope_acceptance is None
        deadline = time.monotonic() + 10
        while app.controller.busy and time.monotonic() < deadline:
            root.update()
            time.sleep(0.005)
        assert not app.controller.busy
        app.show("Findings")
        new = app.workspace
        pump(root, new)
        assert new is not w
        assert new.controller.scope_acceptance != binding["acceptance"]
        assert new.controller.result is None
    finally:
        if app is not None:
            app.close()
        else:
            root.destroy()
        app = None
        gc.collect()


def test_metadata_export_excludes_local_data_and_invalidates(monkeypatch, tmp_path):
    import json

    source, args, binding = bound(monkeypatch, tmp_path)
    c = VerificationController(source, **binding)
    assert c.review_json() is None
    configure(c, args)
    assert c.accept_context() and c.evaluate()
    assert c.review_json() is None
    result = drain(c).value
    assert c.assess("private-analyst", "private-rationale", True)
    exported = c.review_json()
    assert json.loads(exported) == result.model_dump(mode="json")
    for marker in (
        "local_evidence",
        "private-analyst",
        "private-rationale",
        "api.invalid",
        "fixture-account",
    ):
        assert marker not in exported
    assert c.set_context(c.raw + b" ")
    assert c.review_json() is None
    c.close()
    assert c.review_json() is None
