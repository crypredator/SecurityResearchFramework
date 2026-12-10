"""Pending independent acceptance suite; run explicitly after Codex delivery."""

import json

import pytest
from test_resource_shape_context import capture_entry, prepare

from srf.analyzers import resource_shape_detection as detector
from srf.analyzers import resource_shape_models as sm
from srf.core.models import identity


@pytest.mark.parametrize(
    "path,body,shape,kinds",
    [
        ("/api/gadgets/37", {"id": 37}, "decimal", ("generic_id",)),
        (
            "/api/gadgets/37",
            {"gadget_id": "37", "gadget": 37, "id": 37},
            "decimal",
            ("collection_id", "collection_name", "generic_id"),
        ),
        ("/api/batch/0", {"batch": 0}, "decimal", ("collection_name",)),
        ("/api/glass/17", {"glass_id": 17}, "decimal", ("collection_id",)),
        (
            "/api/widgets/987654321012345678",
            {"id": 987654321012345678},
            "decimal",
            ("generic_id",),
        ),
        (
            "/api/devices/123e4567-e89b-12d3-a456-426614174000",
            {"device_id": "123e4567-e89b-12d3-a456-426614174000"},
            "uuid_like",
            ("collection_id",),
        ),
    ],
)
def test_exact_structural_echo(path, body, shape, kinds):
    context = prepare([capture_entry(path, json.dumps(body))])
    result = detector.discover_resource_shapes(context)
    (row,) = result.observations
    item = context.rows[0]
    assert row.occurrence_id == item.occurrence_id
    assert row.request_message_id == item.request_message_id
    assert row.response_message_id == item.response_message_id
    assert row.token_shape == shape
    assert row.field_kinds == kinds
    assert row.id == sm.resource_shape_id(
        context.acceptance,
        item.occurrence_id,
        item.request_message_id,
        item.response_message_id,
        shape,
        kinds,
    )
    assert row.basis == "path_response_scalar_echo_only"
    assert row.state == "REVIEW_ONLY"
    assert result.assessed_rows == 1
    assert not result.incomplete
    assert result.no_match_rows == result.ambiguous_rows == 0
    assert result == detector.discover_resource_shapes(context)
    assert not result.authorization_verified
    assert not result.ownership_verified
    assert not result.resource_identity_verified
    assert not result.finding_created
    assert not result.dispatch_enabled
    assert not result.evidence_provenance_verified
    assert not result.source_scope_isolated
    assert path not in result.model_dump_json()


@pytest.mark.parametrize(
    "path,body",
    [
        ("/37", {"id": 37}),
        ("/api/37", {"id": 37}),
        ("/api/v2/37", {"id": 37}),
        ("/api/versions/37", {"id": 37}),
        ("/api/ids/37", {"id": 37}),
        ("/api/gadgets/037", {"id": "037"}),
        ("/api/gadgets/37/", {"id": 37}),
        ("/api/gadgets/37/detail", {"id": 37}),
        ("/api/gadgets/1000000000000000000", {"id": "1000000000000000000"}),
        ("/api/Gadgets/37", {"id": 37}),
        ("/api/gadgets/slug-37", {"id": "slug-37"}),
        ("/api/gadgets/37", {"id": "037"}),
        ("/api/gadgets/37", {"id": " 37"}),
        ("/api/gadgets/37", {"id": 37.0}),
        ("/api/gadgets/1", {"id": True}),
        ("/api/gadgets/37", {"id": 38}),
        ("/api/gadgets/37", {"Id": 37}),
        ("/api/gadgets/37", {"unrelated_id": 37}),
        ("/api/gadgets/37", {"nested": {"id": 37}}),
        ("/api/gadgets/37", {"other": 37}),
        (
            "/api/devices/123e4567-e89b-12d3-a456-426614174000",
            {"id": "123E4567-E89B-12D3-A456-426614174000"},
        ),
    ],
)
def test_no_coercion_or_generic_path_inference(path, body):
    result = detector.discover_resource_shapes(
        prepare([capture_entry(path, json.dumps(body))])
    )
    assert not result.observations
    assert result.no_match_rows == 1
    assert result.ambiguous_rows == 0
    assert not result.incomplete


@pytest.mark.parametrize(
    "body",
    [
        {"id": 37, "gadget_id": 38},
        {"id": 37, "gadget": None},
        {"id": 37, "gadget_id": [37]},
        {"id": 37, "gadget_id": "x" * 65},
    ],
)
def test_conflicting_eligible_fields_abstain(body):
    result = detector.discover_resource_shapes(
        prepare([capture_entry("/api/gadgets/37", json.dumps(body))])
    )
    assert not result.observations
    assert result.ambiguous_rows == 1
    assert result.no_match_rows == 0
    assert result.incomplete


def test_unassessed_and_nonread_are_not_negative():
    context = prepare(
        [
            capture_entry(),
            capture_entry(method="PATCH"),
            capture_entry(host="other.invalid"),
            capture_entry(include_text=False),
        ]
    )
    result = detector.discover_resource_shapes(context)
    assert result.assessed_rows == 1
    assert len(result.observations) == 1
    assert result.non_read_exchanges == 1
    assert result.excluded_exchanges == result.unassessed_exchanges == 1
    assert result.no_match_rows == 0
    assert result.incomplete


def test_bounded_output_exact_count_and_order():
    seed = prepare([capture_entry()])
    rows = tuple(
        sorted(
            (
                sm.ResourceShapeRow(
                    occurrence_id=identity("shape-fixture-occ", i),
                    request_message_id=identity("shape-fixture-req", i),
                    response_message_id=identity("shape-fixture-res", i),
                    path="/api/widgets/37",
                    fields=(sm.ResourceShapeField(key="id", value=37),),
                )
                for i in range(sm.MAX_SHAPES + 2)
            ),
            key=lambda row: row.occurrence_id,
        )
    )
    context = sm.ResourceShapeContext(
        acceptance=seed.acceptance,
        rows=rows,
        import_complete=True,
        scoped_exchanges=len(rows),
        excluded_exchanges=0,
        unknown_exchanges=0,
        non_read_exchanges=0,
        unassessed_exchanges=0,
    )
    result = detector.discover_resource_shapes(context)
    assert len(result.observations) == sm.MAX_SHAPES
    assert result.omitted_observations == 2
    assert result.assessed_rows == len(rows)
    assert result.incomplete
    assert tuple(o.occurrence_id for o in result.observations) == tuple(
        r.occurrence_id for r in rows[: sm.MAX_SHAPES]
    )


@pytest.mark.parametrize(
    "kind",
    [
        "wrong_type",
        "rows_list",
        "duplicate_row",
        "unknown_extra",
        "bool_count",
        "invalid_acceptance",
        "unsafe_path",
        "long_path",
        "fields_list",
        "oversize_fields",
        "invalid_key",
        "bool_value",
        "long_value",
        "duplicate_fields",
        "bad_digest",
        "wrong_row_type",
        "wrong_field_type",
    ],
)
def test_unchecked_context_rejected(kind):
    ctx = prepare([capture_entry()])
    row = ctx.rows[0]
    field = row.fields[0]

    def modified_row(**changes):
        return ctx.model_copy(update={"rows": (row.model_copy(update=changes),)})

    def modified_field(**changes):
        return modified_row(fields=(field.model_copy(update=changes),))

    variants = {
        "wrong_type": {},
        "rows_list": ctx.model_copy(update={"rows": [row]}),
        "duplicate_row": ctx.model_copy(update={"rows": (row, row)}),
        "unknown_extra": ctx.model_copy(update={"extra": "PRIVATE_MARKER"}),
        "bool_count": ctx.model_copy(update={"scoped_exchanges": True}),
        "invalid_acceptance": ctx.model_copy(
            update={
                "acceptance": ctx.acceptance.model_copy(
                    update={"authorization_verified": 0}
                )
            }
        ),
        "unsafe_path": modified_row(path="/api/../widgets/37"),
        "long_path": modified_row(path="/" + "a" * 2048),
        "fields_list": modified_row(fields=[field]),
        "oversize_fields": modified_row(fields=(field,) * 129),
        "invalid_key": modified_field(key="PRIVATE_MARKER"),
        "bool_value": modified_field(value=True),
        "long_value": modified_field(value="x" * 65),
        "duplicate_fields": modified_row(fields=(field, field)),
        "bad_digest": modified_row(response_message_id="bad"),
        "wrong_row_type": ctx.model_copy(update={"rows": ({},)}),
        "wrong_field_type": modified_row(fields=({},)),
    }
    with pytest.raises(sm.ResourceShapeError, match="^invalid_shape_context$") as exc:
        detector.discover_resource_shapes(variants[kind])
    assert exc.value.__context__ is None


def test_no_io_and_no_private_output(monkeypatch):
    context = prepare(
        [
            capture_entry(
                "/api/privateitems/987654321012345678",
                '{"id":987654321012345678,"secret":"PRIVATE_MARKER"}',
            )
        ]
    )

    def forbidden(*args, **kwargs):
        pytest.fail("unexpected I/O")

    monkeypatch.setattr("socket.socket", forbidden)
    monkeypatch.setattr("socket.getaddrinfo", forbidden)
    monkeypatch.setattr("builtins.open", forbidden)
    monkeypatch.setattr("subprocess.Popen", forbidden)
    result = detector.discover_resource_shapes(context)
    assert len(result.observations) == 1
    output = result.model_dump_json() + repr(result)
    for marker in ("privateitems", "PRIVATE_MARKER", "987654321012345678"):
        assert marker not in output


@pytest.mark.parametrize(
    "changes",
    [
        {"key": "x" * 65},
        {"key": 12},
        {"value": 10**19},
        {"value": -(10**19)},
        {"value": []},
    ],
)
def test_constructed_invalid_field_rejected(changes):
    context = prepare([capture_entry()])
    row = context.rows[0]
    field = sm.ResourceShapeField.model_construct(**(dict(row.fields[0]) | changes))
    invalid = context.model_copy(
        update={"rows": (row.model_copy(update={"fields": (field,)}),)}
    )
    with pytest.raises(sm.ResourceShapeError, match="^invalid_shape_context$"):
        detector.discover_resource_shapes(invalid)


@pytest.mark.parametrize("count", [-1, sm.MAX_ROWS + 1, "1"])
def test_invalid_counts_rejected(count):
    context = prepare([capture_entry()])
    invalid = context.model_copy(update={"scoped_exchanges": count})
    with pytest.raises(sm.ResourceShapeError, match="^invalid_shape_context$"):
        detector.discover_resource_shapes(invalid)


def test_same_shape_does_not_distinguish_public_and_private_policy():
    context = prepare(
        [
            capture_entry("/api/publicwidgets/37", '{"id":37}'),
            capture_entry("/api/privatewidgets/38", '{"id":38}'),
        ]
    )
    report = detector.discover_resource_shapes(context)
    assert len(report.observations) == 2
    assert all(o.state == "REVIEW_ONLY" for o in report.observations)
    assert not report.authorization_verified and not report.finding_created
