"""Independent tests for the opt-in structural review integration."""

import pytest
from pydantic import ValidationError
from test_passive_catalog import manifest
from test_resource_shape_context import capture_entry
from test_semantic_response import imported

from srf.analyzers import build_structural_review
from srf.analyzers import structural_review as sr
from srf.knowledge import ScopeError, accept_import_scope


def setup(entries):
    source = imported(entries)
    scope = manifest()
    acceptance = accept_import_scope(scope, source, analyst_accepted=True)
    return source, dict(manifest=scope, acceptance=acceptance)


def test_combines_coverage_without_promoting_shapes():
    source, args = setup(
        [
            capture_entry("/api/widgets/37", '{"id":37}'),
            capture_entry(
                "/api/widgets/38", '{"id":38,"password":"synthetic-private-marker"}'
            ),
            capture_entry("/api/widgets/39", '{"id":40}'),
        ]
    )
    report = build_structural_review(source, **args)
    assert report.baseline_occurrences == 1
    assert report.structural_occurrences == 2
    assert report.additional_occurrences == 1
    assert report.queue == sr.build_review_queue(source, **args)
    assert report.shapes == sr.discover_resource_shapes(
        sr.prepare_resource_shape_context(source, **args)
    )
    assert all(o.state == "REVIEW_ONLY" for o in report.shapes.observations)
    assert not report.shapes.finding_created
    assert not report.queue.discovery.finding_created
    assert not source.case.findings
    assert "synthetic-private-marker" not in report.model_dump_json()
    assert report == build_structural_review(source, **args)


def test_scope_and_missing_body_visible():
    source, args = setup(
        [
            capture_entry("/api/widgets/37", '{"id":37}'),
            capture_entry("/api/widgets/38", '{"id":38}', host="outside.invalid"),
            capture_entry("/api/widgets/39", include_text=False),
        ]
    )
    report = build_structural_review(source, **args)
    assert report.structural_occurrences == 1
    assert report.shapes.excluded_exchanges == 1
    assert report.shapes.unassessed_exchanges == 1
    assert report.incomplete


def test_binding_and_accounting_invariants():
    source, args = setup([capture_entry()])
    report = build_structural_review(source, **args)
    other, other_args = setup([capture_entry("/api/widgets/38", '{"id":38}')])
    other_report = build_structural_review(other, **other_args)
    for changes in (
        {"shapes": other_report.shapes},
        {"baseline_occurrences": report.baseline_occurrences + 1},
        {"additional_occurrences": report.additional_occurrences + 1},
        {"incomplete": not report.incomplete},
    ):
        with pytest.raises(ValidationError):
            sr.StructuralReview(**(dict(report) | changes))


def test_unaccepted_scope_never_runs_pipeline(monkeypatch):
    source, args = setup([capture_entry()])
    args["manifest"] = manifest(host="other.invalid")

    def forbidden(*args, **kwargs):
        pytest.fail("unaccepted scope reached review queue")

    monkeypatch.setattr(sr, "build_review_queue", forbidden)
    with pytest.raises(ScopeError):
        build_structural_review(source, **args)


def test_single_baseline_pipeline_pass(monkeypatch):
    from srf.analyzers import discovery_context as dc

    source, args = setup([capture_entry()])
    original = dc.analyze_pipeline
    calls = []

    def spy(arg):
        calls.append(arg)
        return original(arg)

    monkeypatch.setattr(dc, "analyze_pipeline", spy)
    report = build_structural_review(source, **args)
    assert report.structural_occurrences == 1
    assert calls == [source]
