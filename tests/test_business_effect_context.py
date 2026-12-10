"""Independent tests for local effect context projection."""

import socket

import pytest
from pydantic import ValidationError
from test_resource_shape_context import capture_entry
from test_semantic_response import imported

from srf.analyzers import business_effect_context as ec
from srf.knowledge import ScopeError, ScopeManifest, ScopeRule, accept_import_scope


def capture(path="/api/example", body='{"state":"draft"}', *, second=0, **kwargs):
    row = capture_entry(path, body, **kwargs)
    row["startedDateTime"] = f"2026-01-01T00:00:{second:02d}.000Z"
    row["time"] = 10
    return row


def setup(entries):
    source = imported(entries)
    manifest = ScopeManifest(
        program="Synthetic effect context",
        source_reference="local fixture",
        includes=(
            ScopeRule(
                scheme="https",
                host="example.invalid",
                methods=("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"),
            ),
        ),
    )
    acceptance = accept_import_scope(manifest, source, analyst_accepted=True)
    return source, dict(manifest=manifest, acceptance=acceptance)


def prepare(entries):
    source, args = setup(entries)
    return ec.prepare_business_effect_context(source, **args)


def test_state_and_target_equality_not_identity():
    source, args = setup(
        [
            capture("/api/example?private=ONE", '{"state":"PRIVATE_DRAFT"}', second=1),
            capture(
                "/api/example?private=ONE", '{"success":true}', method="PATCH", second=2
            ),
            capture("/api/example?private=ONE", '{"state":"PRIVATE_DONE"}', second=3),
            capture("/api/example?private=ONE", '{"state":"PRIVATE_DRAFT"}', second=4),
            capture("/api/example?private=TWO", '{"state":"PRIVATE_DRAFT"}', second=5),
        ]
    )
    report = ec.prepare_business_effect_context(source, **args)
    by_id = {r.occurrence_id: r for r in report.rows}
    a, b, c, d, e = (by_id[x.occurrence_id] for x in source.exchanges)
    assert (
        a.target_group_id == b.target_group_id == c.target_group_id == d.target_group_id
    )
    assert a.target_group_id == min(r.occurrence_id for r in (a, b, c, d))
    assert a.state_group_id == d.state_group_id == min(a.occurrence_id, d.occurrence_id)
    assert a.state_group_id != c.state_group_id != e.state_group_id
    assert a.state_group_id != e.state_group_id
    assert e.target_group_id == e.occurrence_id
    assert b.role == "mutation_response" and b.state_group_id is None
    assert a.exporter_bounds_us[1] < b.exporter_bounds_us[0]
    assert b.exporter_bounds_us[1] < c.exporter_bounds_us[0]
    assert not report.incomplete
    output = report.model_dump_json() + repr(report)
    for marker in ("PRIVATE_DRAFT", "PRIVATE_DONE", "private=ONE", "private=TWO"):
        assert marker not in output
    assert not report.backend_effect_verified and not report.resource_identity_verified
    assert not report.causality_verified and not report.authorization_verified
    assert not report.evidence_provenance_verified
    assert not report.finding_created and not report.dispatch_enabled
    assert report == ec.prepare_business_effect_context(source, **args)


@pytest.mark.parametrize(
    "method,status,role",
    [
        ("GET", 200, "read_snapshot"),
        ("GET", 403, "barrier"),
        ("POST", 200, "mutation_response"),
        ("PUT", 201, "mutation_response"),
        ("PATCH", 204, "mutation_response"),
        ("DELETE", 200, "mutation_response"),
        ("POST", 202, "barrier"),
        ("PATCH", 403, "barrier"),
        ("DELETE", 500, "barrier"),
        ("HEAD", 200, "barrier"),
    ],
)
def test_transport_roles_do_not_prove_effect(method, status, role):
    report = prepare([capture(method=method, status=status)])
    row = report.rows[0]
    assert row.role == role
    assert row.response_status == status
    assert not report.backend_effect_verified
    if role != "read_snapshot":
        assert row.snapshot == "not_applicable" and row.state_group_id is None


@pytest.mark.parametrize(
    "body,kwargs",
    [
        ('{"status":"active"}', {}),
        ('{"state":true}', {}),
        ('{"state":""}', {}),
        ('{"state":null}', {}),
        ('{"state":"a","state":"b"}', {}),
        ('[{"state":"a"}]', {}),
        ('{"state":"a"}', {"include_text": False}),
        ('{"state":"a"}', {"mime": "text/plain"}),
        ('{"data":{"state":"a"}}', {}),
        ('{"state":"' + "x" * 65 + '"}', {}),
    ],
)
def test_unavailable_state_is_visible(body, kwargs):
    report = prepare([capture(body=body, **kwargs)])
    row = report.rows[0]
    assert row.role == "read_snapshot" and row.snapshot == "unavailable"
    assert row.state_group_id is None
    assert report.unavailable_snapshots == 1 and report.incomplete


def test_exact_case_and_whitespace_not_normalized():
    report = prepare(
        [
            capture(body='{"state":"draft"}', second=1),
            capture(body='{"state":"Draft"}', second=2),
            capture(body='{"state":"draft "}', second=3),
        ]
    )
    assert len({r.state_group_id for r in report.rows}) == 3


def test_unknown_intervals_and_scope_visible():
    untimed = capture()
    untimed["startedDateTime"] = "2026-01-01T00:00:00Z"
    report = prepare([untimed, capture(host="outside.invalid")])
    assert len(report.rows) == 1
    assert report.unknown_intervals == report.excluded_exchanges == 1
    assert report.rows[0].exporter_bounds_us is None
    assert report.incomplete


def test_overlapping_intervals_preserved_not_ordered_by_position():
    report = prepare([capture(second=1), capture(second=1)])
    assert report.rows[0].exporter_bounds_us == report.rows[1].exporter_bounds_us


def test_scope_mismatch_precedes_body_parsing(monkeypatch):
    source, args = setup([capture()])
    args["manifest"] = args["manifest"].model_copy(update={"program": "different"})

    def forbidden(*a, **kw):
        pytest.fail("unexpected body parsing")

    monkeypatch.setattr(ec, "_json_body", forbidden)
    with pytest.raises(ScopeError):
        ec.prepare_business_effect_context(source, **args)


def test_budget_exhaustion(monkeypatch):
    monkeypatch.setattr(
        ec, "_OPTIONS", ec._OPTIONS.model_copy(update={"max_total_json_bytes": 17})
    )
    report = prepare([capture(body='{"state":"a"}'), capture(body='{"state":"b"}')])
    assert report.unavailable_snapshots == 1
    assert report.incomplete


def test_validation_and_no_io(monkeypatch):
    source, args = setup([capture()])

    def forbidden(*a, **kw):
        pytest.fail("unexpected network")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    before = source.case.model_dump()
    report = ec.prepare_business_effect_context(source, **args)
    assert source.case.model_dump() == before
    row = report.rows[0]
    assert (row.request_message_id, row.response_message_id) == tuple(
        m.core.id for m in source.exchanges[0].messages
    )
    for changes in (
        {"backend_effect_verified": True},
        {"dispatch_enabled": 0},
        {"rows": (row, row)},
        {"incomplete": True},
        {"unknown_intervals": 1},
        {"scoped_exchanges": 2},
    ):
        with pytest.raises(ValidationError):
            ec.BusinessEffectContext(**(dict(report) | changes))
    for changes in (
        {"state_group_id": None},
        {"role": "mutation_response"},
        {"exporter_bounds_us": (2, 1)},
    ):
        with pytest.raises(ValidationError):
            ec.BusinessEffectRow(**(dict(row) | changes))


def test_redirect_is_barrier_even_with_success_status():
    report = prepare([capture(redirect="https://example.invalid/api/next")])
    row = report.rows[0]
    assert row.redirect_observed
    assert row.role == "barrier" and row.snapshot == "not_applicable"
    assert row.state_group_id is None


def test_role_cannot_be_relabelled_in_validated_model():
    row = prepare([capture()]).rows[0]
    with pytest.raises(ValidationError):
        ec.BusinessEffectRow(
            **(
                dict(row)
                | {
                    "role": "barrier",
                    "snapshot": "not_applicable",
                    "state_group_id": None,
                }
            )
        )


def test_public_export():
    from srf.analyzers import BusinessEffectContext, prepare_business_effect_context

    assert BusinessEffectContext is ec.BusinessEffectContext
    assert prepare_business_effect_context is ec.prepare_business_effect_context


@pytest.mark.parametrize(
    "kind,code",
    [("invalid_input", "invalid_effect_input"), ("input_limit", "effect_input_limit")],
)
def test_preflight_fixed_diagnostics(monkeypatch, kind, code):
    source, args = setup([capture()])

    def fail(*a, **kw):
        raise ec.FoundationError(kind)

    monkeypatch.setattr(ec, "preflight_input", fail)
    with pytest.raises(ec.BusinessEffectError, match=f"^{code}$") as exc:
        ec.prepare_business_effect_context(source, **args)
    assert exc.value.__context__ is None


@pytest.mark.parametrize("kind", ["missing", "missing_status", "invalid_status"])
def test_missing_response_counts_and_barrier(kind):
    entry = capture(method="PATCH")
    if kind == "missing":
        del entry["response"]
    elif kind == "missing_status":
        del entry["response"]["status"]
    else:
        entry["response"]["status"] = 0
    result = prepare([entry])
    (row,) = result.rows
    assert row.role == "barrier"
    assert (row.response_message_id is None) == (kind == "missing")
    assert row.response_status is None and result.unknown_responses == 1
    assert result.import_complete == (kind == "invalid_status")
    assert result.incomplete
