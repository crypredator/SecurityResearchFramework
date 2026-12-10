"""Independent tests for the fresh-source C2 API."""

import socket

import pytest
from test_business_effect_context import capture, setup

from srf.analyzers import analyze_business_effects
from srf.analyzers import business_effect_review as er
from srf.knowledge import ScopeError


def fixture():
    return setup(
        [
            capture(second=1, body='{"state":"PRIVATE_BEFORE"}'),
            capture(second=2, method="PATCH", body='{"success":false}'),
            capture(second=3, body='{"state":"PRIVATE_AFTER"}'),
        ]
    )


def test_fresh_context_once_and_exact_membership(monkeypatch):
    source, args = fixture()
    original = er.prepare_business_effect_context
    calls = []

    def spy(*a, **kw):
        calls.append(a[0])
        return original(*a, **kw)

    monkeypatch.setattr(er, "prepare_business_effect_context", spy)
    before = source.case.model_dump()
    report = analyze_business_effects(source, **args)
    assert calls == [source]
    assert report.different_rows == 1
    item = report.evaluations[0]
    assert (item.before_id, item.operation_id, item.after_id) == tuple(
        e.occurrence_id for e in source.exchanges
    )
    for row in report.context.rows:
        exchange = next(
            e for e in source.exchanges if e.occurrence_id == row.occurrence_id
        )
        assert (row.request_message_id, row.response_message_id) == tuple(
            m.core.id for m in exchange.messages
        )
    assert report.context.acceptance == args["acceptance"]
    assert source.case.model_dump() == before
    assert "PRIVATE_BEFORE" not in report.model_dump_json()
    assert "PRIVATE_AFTER" not in repr(report)
    assert not report.backend_effect_verified and not report.finding_created
    assert not report.causality_verified and not report.authorization_verified


def test_scope_rejection_precedes_correlation(monkeypatch):
    source, args = fixture()
    args["manifest"] = args["manifest"].model_copy(update={"program": "different"})

    def forbidden(*a, **kw):
        pytest.fail("unaccepted scope reached correlation")

    monkeypatch.setattr(er, "correlate_business_effects", forbidden)
    with pytest.raises(ScopeError):
        analyze_business_effects(source, **args)


def test_cross_import_binding_rejected(monkeypatch):
    source, args = fixture()
    other, other_args = setup([capture(second=1)])
    report = analyze_business_effects(other, **other_args)
    monkeypatch.setattr(er, "correlate_business_effects", lambda ctx: report)
    with pytest.raises(er.BusinessEffectError, match="^invalid_effect_report_binding$"):
        analyze_business_effects(source, **args)


def test_partial_capture_never_resolves():
    source, args = fixture()
    entries = [
        capture(second=1),
        capture(second=2, method="PATCH"),
        capture(second=3, body='{"state":"done"}'),
        capture(second=4),
    ]
    del entries[-1]["response"]
    source, args = setup(entries)
    report = analyze_business_effects(source, **args)
    assert report.abstained_rows == 1 and report.incomplete
    assert report.evaluations[0].reason == "capture_scope_gap"


def test_offline_repeatability(monkeypatch):
    source, args = fixture()

    def forbidden(*a, **kw):
        pytest.fail("unexpected network")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    assert analyze_business_effects(source, **args) == analyze_business_effects(
        source, **args
    )
