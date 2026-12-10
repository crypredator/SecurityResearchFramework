"""Independent tests for scoped reference observation projection."""

import socket
import subprocess

import pytest
from pydantic import ValidationError
from test_identity_authorization import entry, imported, jwt

from srf.analyzers import resource_observations as ro
from srf.knowledge import ScopeError, ScopeManifest, ScopeRule, accept_import_scope


def manifest(host="api.invalid"):
    return ScopeManifest(
        program="Synthetic",
        source_reference="local fixture",
        includes=(ScopeRule(scheme="https", host=host, methods=("GET",)),),
    )


def collect(source, m=None):
    m = m or manifest()
    return ro.collect_resource_observations(
        source,
        manifest=m,
        acceptance=accept_import_scope(m, source, analyst_accepted=True),
    )


def test_standalone_reference_without_equality_is_retained():
    source = imported([entry(url="https://api.invalid/api/orders/9876543210123456789")])
    result = collect(source)
    (item,) = result.observations
    assert item.role == "resource_reference"
    assert item.source_field == "url.path_segment"
    assert item.trust_label == "path_shape_heuristic"
    assert item.occurrence_id == source.exchanges[0].occurrence_id
    assert item.request_message_id == source.exchanges[0].messages[0].core.id
    assert item.state == "REVIEW_ONLY"
    assert not result.incomplete
    assert "9876543210123456789" not in result.model_dump_json()
    assert collect(source) == result


def test_reference_roles_and_source_trust_without_values():
    token = jwt({"sub": "private-subject", "tenant": "private-tenant"})
    source = imported(
        [
            entry(
                url="https://api.invalid/tenants/54321/users/12345?document_id=PRIVATE-DOC",
                headers=[
                    {"name": "Authorization", "value": "Bearer " + token},
                    {"name": "X-Resource-Owner-ID", "value": "PRIVATE-OWNER"},
                    {"name": "X-Role", "value": "PRIVATE-ROLE"},
                ],
                params=[{"name": "customer_id", "value": "PRIVATE-CUSTOMER"}],
            )
        ]
    )
    result = collect(source)
    assert {(x.role, x.source_field) for x in result.observations} == {
        ("tenant_reference", "url.path_segment"),
        ("user_reference", "url.path_segment"),
        ("resource_reference", "url.query"),
        ("resource_owner_hint", "request.header"),
        ("user_reference", "postData.params"),
    }
    output = result.model_dump_json() + repr(result)
    for marker in (
        token,
        "PRIVATE-",
        "private-subject",
        "private-tenant",
        "api.invalid",
    ):
        assert marker not in output
    assert not result.ownership_verified and not result.authorization_verified
    assert not result.finding_created and not result.dispatch_enabled
    assert not result.evidence_provenance_verified and not result.source_scope_isolated


@pytest.mark.parametrize("status", [200, 401, 403, 404, 500])
def test_http_status_is_not_an_authorization_decision(status):
    source = imported([entry(url="https://api.invalid/users/987", status=status)])
    result = collect(source)
    assert len(result.observations) == 1
    assert not result.authorization_verified


def test_unknown_collection_and_generic_id_not_inferred():
    source = imported([entry(url="https://api.invalid/v2/loans/782?id=abc")])
    assert not collect(source).observations


def test_scope_filters_only_exact_occurrences():
    source = imported(
        [
            entry(url="https://api.invalid/orders/7"),
            entry(url="https://other.invalid/orders/8"),
            entry(url="https://api.invalid/orders/9%2f10?order_id=11"),
        ]
    )
    report = collect(source)
    assert len(report.observations) == 1
    assert (
        report.scoped_exchanges
        == report.excluded_exchanges
        == report.unknown_exchanges
        == 1
    )
    assert report.excluded_signals >= 1
    assert report.incomplete


def test_scope_mismatch_stops_pipeline(monkeypatch):
    source = imported([entry()])
    acceptance = accept_import_scope(manifest(), source, analyst_accepted=True)

    def forbidden(*args, **kwargs):
        pytest.fail("unaccepted scope reached pipeline")

    monkeypatch.setattr(ro, "analyze_pipeline", forbidden)
    with pytest.raises(ScopeError, match="scope_not_accepted"):
        ro.collect_resource_observations(
            source, manifest=manifest("other.invalid"), acceptance=acceptance
        )


def test_cap_and_partial_input_visible(monkeypatch):
    source = imported(
        [
            entry(url="https://api.invalid/orders/7"),
            entry(url="https://api.invalid/orders/8"),
            None,
        ]
    )
    monkeypatch.setattr(ro, "MAX_OBSERVATIONS", 1)
    report = collect(source)
    assert len(report.observations) == report.omitted_signals == 1
    assert not report.import_complete
    assert report.incomplete
    assert report == collect(source)


def test_native_mismatched_message_and_duplicate_are_not_silent(monkeypatch):
    source = imported([entry(url="https://api.invalid/orders/7")])
    pipeline = ro.analyze_pipeline(source)
    stage = next(s for s in pipeline.stages if s.name == "identity")
    (signal,) = stage.native.signals
    malformed = signal.model_copy(update={"message_id": "a" * 64})
    native = stage.native.model_copy(update={"signals": (malformed, signal, signal)})
    stages = tuple(
        s.model_copy(update={"native": native}) if s is stage else s
        for s in pipeline.stages
    )
    monkeypatch.setattr(
        ro, "analyze_pipeline", lambda _: pipeline.model_copy(update={"stages": stages})
    )
    report = collect(source)
    assert len(report.observations) == 1
    assert report.unresolved_signals == 2
    assert report.incomplete


def test_report_validation_and_binding():
    source = imported([entry(url="https://api.invalid/orders/7")])
    result = collect(source)
    item = result.observations[0]
    for changes in (
        {"ownership_verified": True},
        {"dispatch_enabled": 0},
        {"incomplete": True},
        {"observations": (item, item)},
        {"observations": (item.model_copy(update={"id": "a" * 64}),)},
    ):
        with pytest.raises(ValidationError):
            ro.ResourceObservationReport(**(dict(result) | changes))
    with pytest.raises(ValidationError):
        ro.ResourceObservation(
            **(dict(item) | {"trust_label": "request_header_assertion"})
        )


def test_no_io_no_mutation_and_public_exports(monkeypatch):
    from srf.analyzers import ResourceObservationReport, collect_resource_observations

    source = imported([entry(url="https://api.invalid/orders/7")])
    before = source.case.model_dump()

    def forbidden(*args, **kwargs):
        pytest.fail("unexpected I/O")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr("builtins.open", forbidden)
    assert isinstance(collect(source), ResourceObservationReport)
    assert source.case.model_dump() == before
    assert collect_resource_observations is ro.collect_resource_observations
