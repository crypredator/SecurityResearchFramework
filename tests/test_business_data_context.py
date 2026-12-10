"""Independent tests for local field-shape context preparation."""

import json
import socket

import pytest
from pydantic import ValidationError
from test_resource_shape_context import capture_entry
from test_semantic_response import imported

from srf.analyzers import business_data_context as bc
from srf.knowledge import ScopeError, ScopeManifest, ScopeRule, accept_import_scope


def setup(entries):
    source = imported(entries)
    manifest = ScopeManifest(
        program="Synthetic business context",
        source_reference="local",
        includes=(
            ScopeRule(scheme="https", host="example.invalid", methods=("GET", "PATCH")),
        ),
    )
    acceptance = accept_import_scope(manifest, source, analyst_accepted=True)
    return source, dict(manifest=manifest, acceptance=acceptance)


def prepare(entries):
    source, args = setup(entries)
    return bc.prepare_business_data_context(source, **args)


def test_field_types_presence_and_source_order():
    body = {
        "z": 0,
        "a": False,
        "n": None,
        "num": 1.25,
        "empty": "",
        "text": "PRIVATE_MARKER",
        "obj": {},
        "list": [1],
        "UPPER": 4,
    }
    context = prepare([capture_entry(body=json.dumps(body))])
    (row,) = context.rows
    assert [(f.key, f.kind, f.nonempty, f.ordinal) for f in row.fields] == [
        ("z", "integer", True, 0),
        ("a", "boolean", True, 1),
        ("n", "null", False, 2),
        ("num", "number", True, 3),
        ("empty", "string", False, 4),
        ("text", "string", True, 5),
        ("obj", "object", False, 6),
        ("list", "array", True, 7),
    ]
    assert row.ignored_keys == 1
    assert context.incomplete
    output = context.model_dump_json() + repr(context)
    assert "PRIVATE_MARKER" not in output and '"key"' not in output
    assert "UPPER" not in output


def test_scope_and_read_contract():
    report = prepare(
        [
            capture_entry(),
            capture_entry(method="PATCH"),
            capture_entry(status=403),
            capture_entry(host="other.invalid"),
            capture_entry("/api/widgets/7%2f8"),
            capture_entry(include_text=False),
        ]
    )
    assert len(report.rows) == 1
    assert report.scoped_exchanges == 4
    assert report.unsupported_exchanges == 2
    assert report.unassessed_exchanges == 1
    assert report.excluded_exchanges == report.unknown_exchanges == 1
    assert report.incomplete


@pytest.mark.parametrize(
    "body,kwargs",
    [
        ('{"a":1,"a":2}', {}),
        ('{"a":NaN}', {}),
        ("[1]", {}),
        ('{"a":1}', {"mime": "text/plain"}),
        (json.dumps({f"k{i}": i for i in range(129)}), {}),
        (json.dumps({"a": "x" * (65 << 10)}), {}),
    ],
)
def test_unassessed_body_not_negative(body, kwargs):
    report = prepare([capture_entry(body=body, **kwargs)])
    assert report.unassessed_exchanges == 1
    assert not report.rows and report.incomplete


def test_nested_data_not_traversed_and_no_values():
    report = prepare(
        [capture_entry(body='{"items":[{"private_key":"PRIVATE_MARKER"}]}')]
    )
    (field,) = report.rows[0].fields
    assert (field.key, field.kind, field.nonempty) == ("items", "array", True)
    assert "PRIVATE_MARKER" not in report.model_dump_json()
    assert "private_key" not in report.model_dump_json()


def test_budget_exhaustion_visible(monkeypatch):
    monkeypatch.setattr(
        bc, "_OPTIONS", bc._OPTIONS.model_copy(update={"max_total_json_bytes": 10})
    )
    report = prepare([capture_entry(), capture_entry("/api/widgets/38")])
    assert len(report.rows) == report.unassessed_exchanges == 1
    assert report.incomplete


def test_scope_mismatch_prevents_parsing(monkeypatch):
    source, args = setup([capture_entry()])
    args["manifest"] = args["manifest"].model_copy(update={"program": "different"})

    def forbidden(*a, **kw):
        pytest.fail("unexpected parsing")

    monkeypatch.setattr(bc, "_json_body", forbidden)
    with pytest.raises(ScopeError, match="scope_not_accepted"):
        bc.prepare_business_data_context(source, **args)


def test_models_counts_and_ordinals():
    ctx = prepare([capture_entry()])
    row = ctx.rows[0]
    for changes in (
        {"rows": (row, row)},
        {"scoped_exchanges": 2},
        {"incomplete": True},
    ):
        with pytest.raises(ValidationError):
            bc.BusinessDataContext(**(dict(ctx) | changes))
    for changes in (
        {"fields": (row.fields[0], row.fields[0])},
        {"ignored_keys": 128},
        {"response_message_id": row.request_message_id},
    ):
        with pytest.raises(ValidationError):
            bc.BusinessDataRow(**(dict(row) | changes))
    with pytest.raises(ValidationError):
        bc.BusinessFieldShape(key="a", kind="null", ordinal=0, nonempty=True)


def test_offline_repeatability_and_exact_membership(monkeypatch):
    source, args = setup([capture_entry()])
    before = source.case.model_dump()

    def forbidden(*a, **kw):
        pytest.fail("unexpected network")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    report = bc.prepare_business_data_context(source, **args)
    assert report == bc.prepare_business_data_context(source, **args)
    row = report.rows[0]
    assert row.occurrence_id == source.exchanges[0].occurrence_id
    assert (row.request_message_id, row.response_message_id) == tuple(
        m.core.id for m in source.exchanges[0].messages
    )
    assert source.case.model_dump() == before
    assert not report.incomplete
