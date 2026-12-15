"""Independent tests for literal captured JSON link references."""

import json
from tkinter import ttk

import pytest
from pydantic import ValidationError
from test_business_effect_context import capture, setup
from test_gui import _tk_root
from test_scoped_inventory_review import session_for

from srf.analyzers import _shared_application_analysis as shared
from srf.analyzers import build_research_review
from srf.analyzers import captured_link_inventory as ci
from srf.gui.scoped_inventory_view import scoped_inventory_view
from srf.knowledge import ScopeManifest, ScopeRule, accept_import_scope


def link(href, method="GET"):
    return {"href": href, "method": method}


def body(*items):
    return json.dumps({"links": items})


def build(entries, **kwargs):
    source, args = setup(entries)
    if kwargs:
        manifest = ScopeManifest(**(dict(args["manifest"]) | kwargs))
        args = dict(
            manifest=manifest,
            acceptance=accept_import_scope(manifest, source, analyst_accepted=True),
        )
    return source, args, build_research_review(source, **args)


def test_literal_references_and_observed_binding(monkeypatch):
    entries = [
        capture(
            "/api/root",
            body(
                link("/api/items"),
                link("/api/details"),
                link("https://example.invalid/api/details", "HEAD"),
                link("/api/details"),
            ),
        ),
        capture("/api/items", second=1),
        capture("/api/details?private=ONE", second=2),
        capture("/api/details", method="POST", second=3),
    ]
    native = shared.analyze_pipeline
    calls = []

    def spy(value):
        calls.append(value)
        return native(value)

    monkeypatch.setattr(shared, "analyze_pipeline", spy)
    source, args, report = build(entries)
    assert calls == [source]
    inv = report.inventory.references
    assert len(inv.links) == 4 and inv.inspected_links == 4
    a, b, c, d = inv.links
    assert all(r.occurrence_id == source.exchanges[0].occurrence_id for r in inv.links)
    assert all(
        r.response_message_id == source.exchanges[0].messages[1].core.id
        for r in inv.links
    )
    assert a.observed_operation_id == source.exchanges[1].occurrence_id
    assert all(r.observed_operation_id is None for r in (b, c, d))
    assert b.target_id == d.target_id and b.id != d.id
    assert b.target_id != c.target_id
    assert all(r.state == "REFERENCE_ONLY" for r in inv.links)
    assert not inv.endpoint_existence_verified and not inv.authorization_verified
    assert not inv.evidence_provenance_verified and not inv.dispatch_enabled
    output = report.model_dump_json() + repr(report)
    for marker in ("/api/details", "/api/items", "example.invalid", "private=ONE"):
        assert marker not in output
    assert report == build_research_review(source, **args)


@pytest.mark.parametrize(
    "href,method",
    [
        ("//other.invalid/path", "GET"),
        ("https://other.invalid/path", "GET"),
        ("https://user:pass@example.invalid/path", "GET"),
        ("/api/../path", "GET"),
        ("/api/%2e%2e/path", "GET"),
        ("/api/path?token=PRIVATE", "GET"),
        ("/api/path#fragment", "GET"),
        ("/api/{id}", "GET"),
        ("relative", "GET"),
        ("/api/path", "POST"),
        ("/api/path", None),
        ("/api/path", ["GET"]),
        (None, "GET"),
        ("/api/with space", "GET"),
        ("javascript:demo", "GET"),
    ],
)
def test_rejected_literal(href, method):
    _, _, report = build([capture(body=body(link(href, method)))])
    inv = report.inventory.references
    assert not inv.links and inv.rejected_links == inv.inspected_links == 1


def test_scope_exclusion_and_source_scope():
    _, _, report = build(
        [
            capture(body=body(link("/api/public"), link("/api/excluded"))),
            capture(
                "/api/elsewhere",
                body(link("/api/public")),
                host="other.invalid",
                second=1,
            ),
        ],
        excludes=(
            ScopeRule(
                scheme="https",
                host="example.invalid",
                path_prefix="/api/excluded",
                methods=("GET",),
            ),
        ),
    )
    inv = report.inventory.references
    assert inv.scope_gap and inv.incomplete and inv.scoped_rows == 1
    assert inv.rejected_links == 1 and len(inv.links) == 1
    assert inv.links[0].local_target.endswith("/api/public")


def test_transport_and_parse_accounting():
    missing = capture(second=5)
    del missing["response"]
    _, _, report = build(
        [
            capture(body=body(link("/api/path")), status=403),
            capture(body=body(link("/api/path")), method="POST", second=1),
            capture(
                body=body(link("/api/path")),
                redirect="https://example.invalid/api/next",
                second=2,
            ),
            capture(body='{"links":[],"links":[]}', second=3),
            capture(body='{"text":"/api/path"}', second=4),
            missing,
        ]
    )
    inv = report.inventory.references
    assert (inv.assessed_rows, inv.unsupported_rows, inv.unassessed_rows) == (1, 3, 2)
    assert not inv.links and inv.incomplete


def test_limits_and_offline(monkeypatch):
    monkeypatch.setattr(ci, "MAX_LINKS", 3)

    def forbidden(*a, **kw):
        pytest.fail("unexpected I/O")

    monkeypatch.setattr("socket.socket", forbidden)
    monkeypatch.setattr("socket.getaddrinfo", forbidden)
    _, _, report = build([capture(body=body(*[link("/api/path") for _ in range(66)]))])
    inv = report.inventory.references
    assert len(inv.links) == inv.inspected_links == 3
    assert inv.omitted_links == 63 and inv.incomplete


def test_cross_report_response_and_authority_guards():
    source, args, report = build([capture(body=body(link("/api/path")))])
    inv = report.inventory.references
    original = inv.links[0]
    for changes in (
        {"dispatch_enabled": 0},
        {"inspected_links": 0},
        {"links": (original.model_copy(update={"target_id": "f" * 64}),)},
    ):
        with pytest.raises(ValidationError):
            type(inv)(**(dict(inv) | changes))
    altered = original.model_copy(
        update={
            "response_message_id": "f" * 64,
            "id": ci.identity(
                "captured-link.h5.v1",
                original.target_id,
                original.occurrence_id,
                "f" * 64,
                original.ordinal,
            ),
        }
    )
    changed = type(inv)(**(dict(inv) | {"links": (altered,)}))
    replacement = type(report.inventory)(
        **(dict(report.inventory) | {"references": changed})
    )
    with pytest.raises(ValidationError, match="invalid_research_review_membership"):
        type(report)(**(dict(report) | {"inventory": replacement}))


def test_tk_source_navigation():
    source, args, report = build([capture(body=body(link("/api/path")))])
    root = _tk_root()
    try:
        calls = []
        scoped_inventory_view(
            root, session_for(source, args, report), False, calls.append
        )
        tabs = next(w for w in root.winfo_children() if isinstance(w, ttk.Notebook))
        frame = tabs.nametowidget(tabs.tabs()[-1])
        table = next(w for w in frame.winfo_children() if isinstance(w, ttk.Treeview))
        button = next(w for w in frame.winfo_children() if isinstance(w, ttk.Button))
        assert table.get_children() == ("0",)
        assert table.item("0", "values")[-1] == "Reference only"
        button.invoke()
        assert not calls
        table.selection_set("0")
        button.invoke()
        assert calls == [(0,)]
    finally:
        root.destroy()
