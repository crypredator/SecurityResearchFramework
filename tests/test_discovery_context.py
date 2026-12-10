"""Independent acceptance of the bounded single-pass discovery context."""

import socket
import subprocess

import pytest
from pydantic import ValidationError
from test_business_logic import entry as business_entry
from test_identity_authorization import jwt
from test_passive_catalog import collect, manifest
from test_semantic_response import entry, imported

from srf.analyzers import discovery_context as dc
from srf.knowledge import ScopeError, accept_import_scope


def prepare(source, scope=None):
    scope = scope or manifest()
    return dc.prepare_discovery_context(
        source,
        manifest=scope,
        acceptance=accept_import_scope(scope, source, analyst_accepted=True),
    )


def test_catalog_is_preserved_and_baseline_runs_once(monkeypatch):
    item = entry('{"success":false,"password":"synthetic-private-value"}')
    item["request"]["method"] = "GET"
    source = imported([item])
    expected = collect(source)
    original = dc.analyze_pipeline
    calls = []

    def spy(arg):
        calls.append(arg)
        return original(arg)

    monkeypatch.setattr(dc, "analyze_pipeline", spy)
    context = prepare(source)
    assert len(calls) == 1 and calls[0] is source
    assert context.catalog == expected
    assert len(context.occurrences) == 1
    assert context.occurrences[0].method == "GET"
    assert context.occurrences[0].response_class == "2xx"
    labels = {row.detail for row in context.details}
    assert labels == {"credential", "not_available"}
    assert "synthetic-private-value" not in context.model_dump_json()
    assert "example.invalid" not in context.model_dump_json()
    assert not context.finding_created
    assert not context.semantic_applicability_verified
    assert not context.source_scope_isolated


def test_empty_catalog_has_no_implicit_hypothesis():
    context = prepare(imported([entry()]))
    assert context.catalog.items == context.details == context.occurrences == ()


def test_out_of_manifest_data_not_projected():
    good = entry('{"success":false}')
    other = entry('{"password":"synthetic-private-value"}')
    other["request"]["url"] = "https://other.invalid/private"
    context = prepare(imported([good, other]))
    assert len(context.occurrences) == 1
    assert len(context.details) == 1
    assert context.details[0].detail == "not_available"
    assert context.catalog.excluded_exchanges == 1


def test_identity_relation_stays_equality_only():
    item = entry()
    item["request"]["url"] = "https://example.invalid/api/users/99999999999999999999"
    token = jwt({"sub": "99999999999999999999"})
    item["request"]["headers"] = [{"name": "Authorization", "value": "Bearer " + token}]
    context = prepare(imported([item]))
    assert any(x.detail == "subject_equals_user_reference" for x in context.details)
    assert token not in context.model_dump_json()
    assert "99999999999999999999" not in context.model_dump_json()


def test_business_transition_remains_untrusted_temporal_hint():
    a = business_entry(0, "pending", "https://example.invalid/tenants/1/orders/7")
    b = business_entry(3, "approved", "https://example.invalid/tenants/1/orders/7")
    a["request"]["method"] = "PATCH"
    b["request"]["method"] = "GET"
    context = prepare(imported([a, b]))
    assert any(
        x.detail == "exporter_interval_ordering_candidate" for x in context.details
    )
    assert {x.method for x in context.occurrences} == {"PATCH", "GET"}


@pytest.mark.parametrize("status,expected", [(200, "2xx"), (403, "4xx"), (500, "5xx")])
def test_response_class_not_success_proof(status, expected):
    item = entry('{"success":false}')
    item["response"]["status"] = status
    context = prepare(imported([item]))
    assert context.occurrences[0].response_class == expected
    assert context.occurrences[0].method == "OTHER"


def test_invalid_acceptance_stops_before_analysis(monkeypatch):
    source = imported([entry()])
    acceptance = accept_import_scope(manifest(), source, analyst_accepted=True)

    def forbidden(*args, **kwargs):
        pytest.fail("unexpected analysis")

    monkeypatch.setattr(dc, "analyze_pipeline", forbidden)
    with pytest.raises(ScopeError, match="scope_not_accepted"):
        dc.prepare_discovery_context(
            source, manifest=manifest(host="other.invalid"), acceptance=acceptance
        )


def test_partial_stage_visible_and_deterministic():
    context = prepare(imported([entry('{"success":false}'), None]))
    assert not context.catalog.import_complete
    assert context.catalog.pipeline_status == "partial"


def test_context_models_reject_inconsistent_projections():
    context = prepare(imported([entry('{"success":false}')]))
    values = dict(context)
    detail = context.details[0]
    for updates in (
        {"details": ()},
        {"details": (detail, detail)},
        {
            "details": (
                dc.DiscoverySignalDetail(signal_id="a" * 64, detail="not_available"),
            )
        },
        {
            "details": (
                dc.DiscoverySignalDetail(
                    signal_id=detail.signal_id, detail="credential"
                ),
            )
        },
        {"occurrences": ()},
        {"occurrences": (*context.occurrences, *context.occurrences)},
        {"finding_created": True},
        {"source_scope_isolated": 0},
    ):
        with pytest.raises(ValidationError):
            dc.DiscoveryContext(**(values | updates))


def test_reference_limit(monkeypatch):
    monkeypatch.setattr(dc, "MAX_CONTEXT_OCCURRENCES", 0)
    with pytest.raises(dc.HypothesisError, match="reference_limit"):
        prepare(imported([entry('{"success":false}')]))


def test_no_io_no_mutation_and_exports(monkeypatch):
    from srf.analyzers import prepare_discovery_context

    source = imported([entry('{"success":false}')])
    before = source.case.model_dump()

    def forbidden(*args, **kwargs):
        pytest.fail("unexpected I/O")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr("builtins.open", forbidden)
    assert prepare(source) == prepare(source)
    assert source.case.model_dump() == before
    assert prepare_discovery_context is dc.prepare_discovery_context


def test_missing_or_invalid_response_status_is_unknown():
    from types import SimpleNamespace

    assert dc._response_class(()) == "UNKNOWN"
    for status in (None, True, 99, 600, "200"):
        response = SimpleNamespace(
            core=SimpleNamespace(direction="response"), status=status
        )
        assert dc._response_class((response,)) == "UNKNOWN"


def test_failed_native_stage_has_no_label(monkeypatch):
    from srf.analyzers import pipeline

    def unavailable(_):
        raise ValueError("synthetic-private-error")

    monkeypatch.setattr(pipeline, "analyze_sensitive_data", unavailable)
    context = prepare(imported([entry('{"success":false,"password":"synthetic"}')]))
    assert context.catalog.pipeline_status == "partial"
    assert all(x.detail != "credential" for x in context.details)
    assert "synthetic-private-error" not in context.model_dump_json()


def test_duplicate_native_detail_fails_closed(monkeypatch):
    source = imported([entry('{"password":"synthetic-private-value"}')])
    original = dc.analyze_pipeline(source)
    stages = []
    for stage in original.stages:
        if stage.name == "sensitive":
            native = stage.native
            assert native.evidence
            native = native.model_copy(
                update={"evidence": (*native.evidence, native.evidence[0])}
            )
            stage = stage.model_copy(update={"native": native})
        stages.append(stage)
    monkeypatch.setattr(
        dc,
        "analyze_pipeline",
        lambda _: original.model_copy(update={"stages": tuple(stages)}),
    )
    with pytest.raises(dc.HypothesisError, match="^ambiguous_native_detail$"):
        prepare(source)


def test_missing_projected_exchange_fails_closed(monkeypatch):
    source = imported([entry('{"success":false}')])
    catalog = collect(source)
    forged_item = catalog.items[0].model_copy(update={"occurrence_ids": ("a" * 64,)})
    monkeypatch.setattr(
        dc,
        "_project_catalog",
        lambda *_: catalog.model_copy(update={"items": (forged_item,)}),
    )
    with pytest.raises(dc.HypothesisError, match="^invalid_discovery_reference$"):
        prepare(source)
