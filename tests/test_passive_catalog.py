"""Independent acceptance of the scoped native-signal projection."""

import socket
import subprocess
from collections import Counter

import pytest
from pydantic import ValidationError
from test_business_logic import entry as business_entry
from test_identity_authorization import jwt
from test_semantic_response import entry, imported
from test_workflow_correlation import entry as workflow_entry
from test_workflow_correlation import header, header_profile, load

from srf.analyzers import passive_catalog as pc
from srf.knowledge import ScopeError, ScopeManifest, ScopeRule, accept_import_scope


def manifest(*, host="example.invalid", excludes=(), methods=("GET", "POST", "PATCH")):
    return ScopeManifest(
        program="Synthetic",
        source_reference="local",
        includes=(ScopeRule(scheme="https", host=host, methods=methods),),
        excludes=excludes,
    )


def collect(source, m=None):
    m = m or manifest()
    acceptance = accept_import_scope(m, source, analyst_accepted=True)
    return pc.collect_passive_signals(source, manifest=m, acceptance=acceptance)


def test_native_semantic_and_sensitive_signals_are_review_only():
    source = imported(
        [
            entry('{"success":false}'),
            entry('{"success":true,"error":"private-error-marker"}'),
            entry('{"password":"private-value-marker"}'),
            entry('{"success":true}'),
        ]
    )
    report = collect(source)
    counts = Counter(item.kind for item in report.items)
    assert counts["response_failure_signal"] == 1
    assert counts["response_conflict"] == 1
    assert counts["sensitive_response_pattern"] >= 1
    assert report.scoped_exchanges == 4
    assert report.import_complete
    assert report.scope_excluded_signals == report.unresolved_signals == 0
    assert all(item.state == "REVIEW_ONLY" for item in report.items)
    assert not report.finding_created
    assert not report.authorization_verified
    assert not report.evidence_provenance_verified
    assert not report.dispatch_enabled
    assert not report.source_scope_isolated
    assert all(not stage.metrics for stage in report.stages)
    output = report.model_dump_json()
    for marker in ("private-error-marker", "private-value-marker", "example.invalid"):
        assert marker not in output
    assert collect(source) == report


def test_plain_success_does_not_create_signal():
    report = collect(imported([entry()]))
    assert report.items == ()
    assert not report.finding_created


def test_mixed_scope_filters_single_occurrence_signals():
    good = entry('{"success":false}')
    bad = entry('{"success":false}')
    bad["request"]["url"] = "https://other.invalid/private"
    report = collect(imported([good, bad]))
    assert report.scoped_exchanges == report.excluded_exchanges == 1
    assert report.scope_excluded_signals == 1
    assert len(report.items) == 1


def test_unknown_request_scope_does_not_admit_signal():
    item = entry('{"success":false}')
    item["request"]["url"] = "https://example.invalid/a%2fb"
    report = collect(imported([item]))
    assert report.unknown_exchanges == 1
    assert not report.items
    assert report.scope_excluded_signals == 1


def test_exclusion_overrides_include():
    source = imported([entry('{"success":false}')])
    m = manifest(
        excludes=(
            ScopeRule(
                scheme="https",
                host="example.invalid",
                path_prefix="/api",
                methods=("POST",),
            ),
        )
    )
    report = collect(source, m)
    assert report.excluded_exchanges == 1
    assert not report.items


def test_identity_relation_is_projected_without_claiming_ownership():
    item = entry()
    item["request"]["url"] = "https://example.invalid/api/users/99999999999999999999"
    token = jwt({"sub": "99999999999999999999"})
    item["request"]["headers"] = [{"name": "Authorization", "value": "Bearer " + token}]
    report = collect(imported([item]))
    assert any(x.kind == "identity_relation" for x in report.items)
    assert "99999999999999999999" not in report.model_dump_json()
    assert token not in report.model_dump_json()


def test_business_projection_requires_all_transition_occurrences_in_scope():
    a = business_entry(0, "pending", "https://example.invalid/tenants/1/orders/7")
    b = business_entry(3, "approved", "https://example.invalid/tenants/1/orders/7")
    a["request"]["method"] = "PATCH"
    b["request"]["method"] = "GET"
    source = imported([a, b])
    full = collect(source)
    transitions = [x for x in full.items if x.kind == "state_transition_hint"]
    assert len(transitions) == 1
    assert len(transitions[0].occurrence_ids) == 2
    partial = collect(source, manifest(methods=("PATCH",)))
    assert not any(x.kind == "state_transition_hint" for x in partial.items)
    assert partial.scope_excluded_signals >= 1


def test_cap_is_visible_and_deterministic(monkeypatch):
    source = imported([entry('{"success":false}'), entry('{"success":false}')])
    monkeypatch.setattr(pc, "MAX_ITEMS", 1)
    report = collect(source)
    assert len(report.items) == report.omitted_signals == 1
    assert report == collect(source)


def test_invalid_scope_acceptance_stops_before_pipeline(monkeypatch):
    source = imported([entry()])
    other = manifest(host="other.invalid")
    acceptance = accept_import_scope(other, source, analyst_accepted=True)

    def forbidden(*args, **kwargs):
        pytest.fail("invalid scope dispatched")

    monkeypatch.setattr(pc, "analyze_pipeline", forbidden)
    with pytest.raises(ScopeError, match="scope_not_accepted"):
        pc.collect_passive_signals(source, manifest=manifest(), acceptance=acceptance)


def test_partial_capture_is_visible():
    source = imported([entry('{"success":false}'), None])
    report = collect(source)
    assert not report.import_complete
    assert report.pipeline_status == "partial"


def test_invalid_projection_reference_is_not_admitted(monkeypatch):
    source = imported([entry()])
    monkeypatch.setattr(
        pc,
        "_signals",
        lambda stages: iter(
            (
                ("semantic", "response_conflict", "a" * 64, (None,)),
                ("semantic", "response_conflict", "b" * 64, ("b" * 64,)),
                ("semantic", "response_conflict", "c" * 64, ()),
            )
        ),
    )
    report = collect(source)
    assert report.unresolved_signals == 3
    assert not report.items


def test_no_io_or_case_mutation(monkeypatch):
    source = imported([entry('{"success":false}')])
    before = source.case.model_dump()

    def forbidden(*args, **kwargs):
        pytest.fail("unexpected I/O")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr("builtins.open", forbidden)
    assert collect(source).items
    assert source.case.model_dump() == before


def test_async_native_projection_does_not_claim_poll_outcome():
    source = load(
        [
            workflow_entry(
                0,
                url="https://example.invalid/orders/7",
                response_status=202,
                response_headers=[header("Location", "/operations/42")],
            ),
            workflow_entry(
                3, url="https://example.invalid/operations/42", method="GET"
            ),
        ]
    )
    report = collect(source)
    rows = [item for item in report.items if item.kind == "async_operation_candidate"]
    assert len(rows) == 1
    assert rows[0].state == "REVIEW_ONLY"
    assert not report.finding_created


def test_workflow_native_projection_and_truncation(monkeypatch):
    from srf.analyzers import analyze_workflows, pipeline

    source = load(
        [
            workflow_entry(
                0,
                url="https://example.invalid/orders/7",
                request_headers=[header("X-Workflow-ID", "synthetic-wf")],
            ),
            workflow_entry(
                3,
                url="https://example.invalid/orders/8",
                method="GET",
                request_headers=[header("X-Workflow-ID", "synthetic-wf")],
            ),
        ]
    )
    result = analyze_workflows(source, profile=header_profile())
    assert len(result.workflows) == 1
    monkeypatch.setattr(pipeline, "analyze_workflows", lambda _: result)
    report = collect(source)
    assert len([r for r in report.items if r.kind == "workflow_candidate"]) == 1
    partial = collect(source, manifest(methods=("POST",)))
    assert not any(r.kind == "workflow_candidate" for r in partial.items)
    truncated = result.model_copy(
        update={
            "workflows": (result.workflows[0].model_copy(update={"truncated": True}),)
        }
    )
    monkeypatch.setattr(pipeline, "analyze_workflows", lambda _: truncated)
    report = collect(source)
    assert not any(r.kind == "workflow_candidate" for r in report.items)
    assert report.unresolved_signals >= 1


def test_reference_cap_and_exact_duplicates(monkeypatch):
    source = imported([entry()])
    occ = source.exchanges[0].occurrence_id
    row = ("semantic", "response_conflict", "a" * 64, (occ,))
    oversize = ("semantic", "response_conflict", "b" * 64, (occ,) * 257)
    monkeypatch.setattr(pc, "_signals", lambda stages: iter((row, row, oversize)))
    report = collect(source)
    assert len(report.items) == 1
    assert report.unresolved_signals == 1


def test_model_requires_kind_stage_and_canonical_references():
    fields = dict(
        id="a" * 64,
        native_id="b" * 64,
        kind="response_conflict",
        stage="semantic",
        occurrence_ids=("c" * 64,),
    )
    assert pc.PassiveSignal(**fields).state == "REVIEW_ONLY"
    for updates in (
        {"stage": "workflow"},
        {"occurrence_ids": ("c" * 64, "c" * 64)},
        {"occurrence_ids": ("d" * 64, "c" * 64)},
        {"state": "CONFIRMED"},
    ):
        with pytest.raises(ValidationError):
            pc.PassiveSignal(**(fields | updates))


def test_public_api():
    from srf.analyzers import PassiveCatalog, PassiveSignal, collect_passive_signals

    assert PassiveCatalog is pc.PassiveCatalog
    assert PassiveSignal is pc.PassiveSignal
    assert collect_passive_signals is pc.collect_passive_signals


def test_failed_native_stage_has_no_admitted_signals(monkeypatch):
    from srf.analyzers import pipeline

    source = imported([entry('{"success":false}')])

    def unavailable(_):
        raise ValueError("private-native-error")

    monkeypatch.setattr(pipeline, "analyze_semantic_responses", unavailable)
    report = collect(source)
    (stage,) = (s for s in report.stages if s.name == "semantic")
    assert stage.status == "failed"
    assert stage.code == "stage_exception"
    assert report.pipeline_status == "partial"
    assert not any(item.stage == "semantic" for item in report.items)
    assert "private-native-error" not in report.model_dump_json()
