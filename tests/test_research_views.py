"""Local metadata projection and desktop theme regression tests."""

import gc

import pytest
from test_gui import _tk_root
from test_guided_verification import OWNER, SECRET, fixture
from test_verification_gui import pump

from srf.analyzers.advanced_pipeline import analyze_research
from srf.gui import research_views as views
from srf.gui.app import Application
from srf.gui.controller import Session


def session():
    source, _ = fixture(OWNER)
    return Session(source, analyze_research(source))


@pytest.mark.parametrize("section", views.SECTIONS)
def test_native_projection(section):
    s = session()
    v = views.project(s, section)
    assert not v.truncated and not v.unavailable
    assert all(r.state in ("complete", "partial") for r in v.rows)
    assert all(r.positions == (0,) for r in v.rows)
    assert all("Confirmed Vulnerability" not in r.detail for r in v.rows)
    if section in (
        "Endpoints",
        "Responses",
        "Identity",
        "Business Logic",
        "Candidates",
    ):
        assert v.rows
    if section == "Candidates":
        assert any("ownership not established" in r.detail for r in v.rows)


@pytest.mark.parametrize(
    "url, expected",
    [
        (
            "https://api.invalid/orders/7?secret=PRIVATE#PRIVATE",
            "https://api.invalid/orders/7",
        ),
        ("https://user:PRIVATE@api.invalid/orders", "(userinfo excluded)"),
        ("file:///private", "(route unavailable)"),
        ("https://api.invalid:bad/path", "(route unavailable)"),
        ("https://[::1]:8080/path", "https://[::1]:8080/path"),
        (None, "(route unavailable)"),
    ],
)
def test_local_route(url, expected):
    assert views.local_route(url) == expected
    assert "PRIVATE" not in views.local_route(url)


def test_partial_stage_is_visible():
    s = session()
    baseline = s.research.baseline
    stages = tuple(
        stage.model_copy(update={"status": "partial"})
        if stage.name == "business"
        else stage.model_copy(update={"status": "failed", "native": None})
        if stage.name == "identity"
        else stage
        for stage in baseline.stages
    )
    s = Session(
        s.imported,
        s.research.model_copy(
            update={"baseline": baseline.model_copy(update={"stages": stages})}
        ),
    )
    v = views.project(s, "Candidates")
    assert "identity" in v.unavailable
    assert any(r.source == "business" and r.state == "partial" for r in v.rows)


def test_display_cap(monkeypatch):
    s = session()
    monkeypatch.setattr(views, "LIMIT", 1)
    v = views.project(s, "Identity")
    assert len(v.rows) == 1 and v.truncated


def test_desktop_theme_and_native_navigation():
    from tkinter import ttk

    root = _tk_root()
    app = None
    try:
        app = Application(root)
        app.controller.session = session()
        style = ttk.Style(root)
        assert style.lookup("Treeview", "fieldbackground") == "#253342"
        assert style.lookup("Treeview", "foreground") == "#e4edf3"
        assert style.lookup("TCombobox", "fieldbackground", ("readonly",)) == "#253342"
        assert style.lookup("TNotebook.Tab", "foreground", ("selected",)) == "#ffffff"
        app.show("Candidates")
        root.update()

        def descendants(widget):
            for child in widget.winfo_children():
                yield child
                yield from descendants(child)

        widgets = list(descendants(app.body))
        table = next(w for w in widgets if isinstance(w, ttk.Treeview))
        assert table.get_children()
        table.selection_set(table.get_children()[0])
        button = next(
            w
            for w in widgets
            if isinstance(w, ttk.Button)
            and w.cget("text") == "Inspect selected exchanges in Findings"
        )
        button.invoke()
        assert app.section == "Findings"
        w = app.workspace
        pump(root, w)
        assert w.positions.get() == "0"
        assert "https://api.invalid/tenants/1/orders/7" in (
            w.exchange_table.item("0", "values")
        )
    finally:
        if app:
            app.close()
        else:
            root.destroy()
        app = None
        gc.collect()


def test_sensitive_response_metadata_is_not_a_leak_verdict():
    source, _ = fixture(SECRET)
    s = Session(source, analyze_research(source))
    for section in ("Sensitive Data", "Candidates"):
        rows = [
            r
            for r in views.project(s, section).rows
            if r.kind == "Sensitive pattern evidence"
        ]
        assert rows
        assert all("[REDACTED]" in r.detail for r in rows)
        assert all("audience policy unknown" in r.detail for r in rows)
        assert all(r.positions == (0,) for r in rows)
