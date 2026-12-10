"""Independent tests of bounded structural context preparation and models."""

import json
import socket

import pytest
from pydantic import ValidationError
from test_semantic_response import entry, imported

from srf.analyzers import resource_shape_context as sc
from srf.analyzers import resource_shape_models as sm
from srf.knowledge import ScopeError, ScopeManifest, ScopeRule, accept_import_scope


def capture_entry(
    path="/api/widgets/37",
    body='{"id":37}',
    *,
    method="GET",
    status=200,
    host="example.invalid",
    **kwargs,
):
    row = entry(body, status=status, **kwargs)
    row["request"]["method"] = method
    row["request"]["url"] = "https://" + host + path
    return row


def prepare(entries):
    source = imported(entries)
    manifest = ScopeManifest(
        program="Synthetic shape test",
        source_reference="local fixture",
        includes=(
            ScopeRule(
                scheme="https", host="example.invalid", methods=("GET", "POST", "PATCH")
            ),
        ),
    )
    acceptance = accept_import_scope(manifest, source, analyst_accepted=True)
    return sc.prepare_resource_shape_context(
        source, manifest=manifest, acceptance=acceptance
    )


def test_private_input_and_public_metadata():
    context = prepare(
        [
            capture_entry(
                "/api/widget_box/987654321012345678",
                '{"id":987654321012345678,"widget_box":"PRIVATE_MARKER",'
                '"private_field":"private-value","Ignored":true,"nested":{"id":7}}',
            )
        ]
    )
    (row,) = context.rows
    assert row.path == "/api/widget_box/987654321012345678"
    assert {f.key: f.value for f in row.fields} == {
        "id": 987654321012345678,
        "widget_box": "PRIVATE_MARKER",
        "private_field": "private-value",
        "nested": None,
    }
    output = context.model_dump_json() + repr(context)
    for marker in (
        "PRIVATE_MARKER",
        "widget_box",
        "private_field",
        "private-value",
        "987654321012345678",
    ):
        assert marker not in output
    assert not context.incomplete


def test_only_scoped_get_200_with_json_body():
    context = prepare(
        [
            capture_entry(),
            capture_entry(method="PATCH"),
            capture_entry(status=403),
            capture_entry(host="other.invalid"),
            capture_entry("/api/widgets/7%2f8"),
            capture_entry("/api/widgets/%37"),
            capture_entry(include_text=False),
        ]
    )
    assert len(context.rows) == 1
    assert context.scoped_exchanges == 5
    assert context.non_read_exchanges == 2
    assert context.unassessed_exchanges == 2
    assert context.excluded_exchanges == context.unknown_exchanges == 1
    assert context.incomplete


@pytest.mark.parametrize(
    "body,kwargs",
    [
        ('{"id":7,"id":7}', {}),
        ('{"id":NaN}', {}),
        ('[{"id":7}]', {}),
        ('{"id":7}', {"mime": "text/plain"}),
        ('{"id":7}', {"headers": [{"name": "Content-Type", "value": "text/plain"}]}),
        (json.dumps({f"k{i}": i for i in range(129)}), {}),
        (json.dumps({"payload": "x" * (65 << 10)}), {}),
    ],
)
def test_unassessed_invalid_or_unsupported_body(body, kwargs):
    context = prepare([capture_entry(body=body, **kwargs)])
    assert not context.rows
    assert context.unassessed_exchanges == 1
    assert context.incomplete


def test_present_unsupported_scalars_not_silently_removed():
    context = prepare(
        [
            capture_entry(
                body=json.dumps(
                    {
                        "id": True,
                        "thing": "x" * 65,
                        "thing_id": 10**19,
                        "empty": None,
                        "small": 3,
                        "float": 3.0,
                    }
                )
            )
        ]
    )
    assert {f.key: f.value for f in context.rows[0].fields} == {
        "id": None,
        "thing": None,
        "thing_id": None,
        "empty": None,
        "small": 3,
        "float": None,
    }


def test_total_json_budget_visible(monkeypatch):
    monkeypatch.setattr(
        sc, "_OPTIONS", sc._OPTIONS.model_copy(update={"max_total_json_bytes": 10})
    )
    context = prepare([capture_entry(), capture_entry("/api/widgets/38")])
    assert len(context.rows) == 1
    assert context.unassessed_exchanges == 1
    assert context.incomplete


def test_scope_mismatch_stops_body_processing(monkeypatch):
    source = imported([capture_entry()])
    original = ScopeManifest(
        program="synthetic",
        source_reference="local",
        includes=(ScopeRule(scheme="https", host="example.invalid", methods=("GET",)),),
    )
    altered = original.model_copy(update={"program": "different"})
    acceptance = accept_import_scope(original, source, analyst_accepted=True)

    def forbidden(*args, **kwargs):
        pytest.fail("unaccepted scope reached JSON parsing")

    monkeypatch.setattr(sc, "_json_body", forbidden)
    with pytest.raises(ScopeError, match="scope_not_accepted"):
        sc.prepare_resource_shape_context(
            source, manifest=altered, acceptance=acceptance
        )


def test_model_rejects_bad_nested_shapes():
    context = prepare([capture_entry()])
    row = context.rows[0]
    for changes in (
        {"rows": (row, row)},
        {"scoped_exchanges": 2},
        {"unknown_exchanges": 2048},
    ):
        with pytest.raises(ValidationError):
            sm.ResourceShapeContext(**(dict(context) | changes))
    for changes in (
        {"fields": (row.fields[0], row.fields[0])},
        {"path": "/api/widgets/%37"},
        {"response_message_id": row.request_message_id},
    ):
        with pytest.raises(ValidationError):
            sm.ResourceShapeRow(**(dict(row) | changes))
    for value in (True, 1.0, "x" * 65, 10**19):
        with pytest.raises(ValidationError):
            sm.ResourceShapeField(key="id", value=value)


def test_report_counts_authority_and_identity():
    context = prepare([capture_entry()])
    row = context.rows[0]
    kinds = ("generic_id",)
    obs = sm.ResourceShapeObservation(
        id=sm.resource_shape_id(
            context.acceptance,
            row.occurrence_id,
            row.request_message_id,
            row.response_message_id,
            "decimal",
            kinds,
        ),
        occurrence_id=row.occurrence_id,
        request_message_id=row.request_message_id,
        response_message_id=row.response_message_id,
        token_shape="decimal",
        field_kinds=kinds,
    )
    report = sm.ResourceShapeReport(
        acceptance=context.acceptance,
        import_complete=True,
        scoped_exchanges=1,
        excluded_exchanges=0,
        unknown_exchanges=0,
        non_read_exchanges=0,
        unassessed_exchanges=0,
        assessed_rows=1,
        no_match_rows=0,
        ambiguous_rows=0,
        omitted_observations=0,
        observations=(obs,),
        incomplete=False,
    )
    for changes in (
        {"ownership_verified": True},
        {"dispatch_enabled": 0},
        {"observations": ()},
        {"incomplete": True},
        {"observations": (obs.model_copy(update={"id": "a" * 64}),)},
    ):
        with pytest.raises(ValidationError):
            sm.ResourceShapeReport(**(dict(report) | changes))


def test_offline_preparation(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("unexpected network operation")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    assert prepare([capture_entry()]).rows
