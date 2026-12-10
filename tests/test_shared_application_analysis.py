"""Verify per-call reuse without changing independent analyzer semantics."""

import pytest
from test_business_effect_context import capture, setup
from test_evidence_dependency_review import fixture

from srf.analyzers import _shared_application_analysis as shared
from srf.analyzers import build_evidence_dependency_review, reconstruct_application
from srf.analyzers.resource_observations import collect_resource_observations


@pytest.mark.parametrize("kind", ["normal", "partial", "scope_gap", "reference"])
def test_shared_results_equal_independent_results(monkeypatch, kind):
    if kind == "normal":
        source, args = fixture()
    elif kind == "partial":
        incomplete = capture(second=2)
        del incomplete["response"]
        source, args = setup([capture(second=1), incomplete])
    elif kind == "scope_gap":
        source, args = setup(
            [capture(second=1), capture(second=2, host="outside.invalid")]
        )
    else:
        source, args = setup([capture("/api/data?tenant_id=ONE&user_id=TWO", second=1)])
    expected_graph = build_evidence_dependency_review(source, **args)
    expected_refs = collect_resource_observations(source, **args)
    original = shared.analyze_pipeline
    calls = []

    def spy(value):
        calls.append(value)
        return original(value)

    monkeypatch.setattr(shared, "analyze_pipeline", spy)
    report = reconstruct_application(source, **args)
    assert len(calls) == 1 and calls[0] is source
    assert report.graph == expected_graph
    assert report.references == expected_refs
    assert report == reconstruct_application(source, **args)
    assert len(calls) == 2


def test_no_cross_import_cache(monkeypatch):
    first, a = fixture()
    second, b = setup([capture("/api/other?user_id=X", second=1)])
    original = shared.analyze_pipeline
    calls = []

    def spy(value):
        calls.append(value)
        return original(value)

    monkeypatch.setattr(shared, "analyze_pipeline", spy)
    one = reconstruct_application(first, **a)
    two = reconstruct_application(second, **b)
    assert len(calls) == 2 and calls[0] is first and calls[1] is second
    assert one.graph.context.acceptance != two.graph.context.acceptance
    assert not set(one.graph.context.occurrence_ids) & set(
        two.graph.context.occurrence_ids
    )


def test_legacy_native_entrypoints_not_called(monkeypatch):
    from srf.analyzers import discovery_context, resource_observations

    source, args = fixture()

    def forbidden(*a, **kw):
        pytest.fail("duplicated native pass")

    monkeypatch.setattr(discovery_context, "analyze_pipeline", forbidden)
    monkeypatch.setattr(resource_observations, "analyze_pipeline", forbidden)
    assert reconstruct_application(source, **args).rows
