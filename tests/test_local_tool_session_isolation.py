"""Local GUI state isolation using a synthetic imported case, not discovery."""

import io
import json
import socket
import tkinter as tk
from pathlib import Path
from unittest.mock import Mock

from srf.core.validation import ResearchCase
from srf.gui import (
    contract_review_window,
    dependency_review_window,
    manual_review_window,
)
from srf.gui.app import Application
from srf.gui.controller import Session
from srf.integrations.http.har import import_artifact
from srf.integrations.http.models import ImportOptions


def test_local_tools_preserve_nonempty_imported_case(tmp_path, monkeypatch):
    def offline(*args, **kwargs):
        raise AssertionError("Unexpected network operation")

    monkeypatch.setattr(socket, "socket", offline)
    monkeypatch.setattr(socket, "getaddrinfo", offline)
    raw = (Path(__file__).parent / "fixtures/http/synthetic_har_1_2.json").read_bytes()
    imported = import_artifact(
        ResearchCase(case="synthetic-isolation"), io.BytesIO(raw), ImportOptions()
    )
    assert imported.status == "complete"
    assert imported.exchanges and imported.case.messages
    original = imported.model_copy(deep=True)
    source_path = tmp_path / "synthetic-import.har"
    source_path.write_bytes(raw)

    # No analysis invocation: the research field is a test double.
    research = Mock()
    session = Session(imported, research, source_path=str(source_path))
    root = tk.Tk()
    root.withdraw()
    app = Application(root)
    monkeypatch.setattr(
        manual_review_window.messagebox, "askyesno", lambda *args, **kw: True
    )
    try:
        app.controller.session = session
        app.open_local_contract_review()
        contract = app.local_contract_review
        contract.root.withdraw()
        inputs = (
            b"def sample() -> int: return 1",
            b'[{"name":"sample","kind":"function","docstring":false,'
            b'"return_annotation":true}]',
            b"[local]\nquantity=13",
            b'[{"path":["local","quantity"],"equals":12}]',
        )
        paths = []
        for i, payload in enumerate(inputs):
            path = tmp_path / f"synthetic-contract-{i}"
            path.write_bytes(payload)
            paths.append(path)
        selections = iter(map(str, paths))
        monkeypatch.setattr(
            contract_review_window.filedialog,
            "askopenfilename",
            lambda **kw: next(selections),
        )
        for i in range(4):
            contract.choose(i)
        contract.report()
        report = json.loads(contract.output.get("1.0", "end-1c"))
        assert report["report_disposition"] == "hold"
        assert "synthetic-isolation" not in json.dumps(report)

        app.open_local_material_review()
        material = app.local_material_review
        material.root.withdraw()
        monkeypatch.setattr(
            dependency_review_window.filedialog,
            "askopenfilename",
            lambda **kw: str(source_path),
        )
        material.choose("har", "HAR capture", "*.har")
        material.run_har()
        assert json.loads(material.output.get("1.0", "end-1c"))
        app.open_manual_review()
        manual = app.manual_review
        manual.root.withdraw()
        assert all(not label.get() for label in manual.labels)
        assert all(rating.get() == "unknown" for rating in manual.ratings)
        contract.clear()
        material.clear()
        assert app.controller.session is session
        assert session.imported is imported
        assert imported == original
        assert source_path.read_bytes() == raw
        assert research.mock_calls == []
        assert [path.read_bytes() for path in paths] == list(inputs)
        assert not app.controller.busy
    finally:
        app.close()
