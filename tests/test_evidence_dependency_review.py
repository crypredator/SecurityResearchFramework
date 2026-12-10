"""Exact source membership integration for the dependency graph."""

import pytest
from test_business_effect_context import capture, setup

from srf.analyzers import (
    analyze_business_effects,
    build_contextual_review,
    build_evidence_dependency_review,
)
from srf.analyzers import evidence_dependency_review as gr
from srf.knowledge import ScopeError


def fixture():
    path = "/api/widgets/37"
    return setup(
        [
            capture(
                path, '{"id":37,"state":"draft","amount":2,"currency":"EUR"}', second=1
            ),
            capture(path, '{"success":true}', second=2, method="PATCH"),
            capture(
                path,
                '{"id":37,"state":"done","password":"SYNTHETIC_PRIVATE"}',
                second=3,
            ),
            capture("/api/help", '{"state":"public"}', second=4),
        ]
    )


def test_all_four_kinds_and_exact_membership():
    source, args = fixture()
    before = source.case.model_dump()
    inventory = build_contextual_review(source, **args)
    effects = analyze_business_effects(source, **args)
    graph = build_evidence_dependency_review(source, **args)
    expected = {
        o.id: ("native_task", o.occurrence_ids) for o in inventory.prior.queue.tasks
    }
    for items, kind in (
        (inventory.prior.shapes.observations, "structural"),
        (inventory.business.observations, "business_data"),
    ):
        expected.update({o.id: (kind, (o.occurrence_id,)) for o in items})
    item = effects.evaluations[0]
    assert item.outcome == "different_snapshot_values"
    expected[item.id] = (
        "effect_evaluation",
        tuple(sorted((item.before_id, item.operation_id, item.after_id))),
    )
    assert {
        o.id: (o.kind, o.occurrence_ids) for o in graph.context.observations
    } == expected
    assert {kind for kind, _ in expected.values()} == {
        "native_task",
        "structural",
        "business_data",
        "effect_evaluation",
    }
    assert len(graph.components) == 2
    assert any(
        c.occurrence_ids == (source.exchanges[3].occurrence_id,)
        and not c.observation_ids
        for c in graph.components
    )
    assert graph == build_evidence_dependency_review(source, **args)
    assert source.case.model_dump() == before
    assert "SYNTHETIC_PRIVATE" not in graph.model_dump_json()
    assert "/api/widgets" not in graph.model_dump_json()
    assert not graph.finding_created and not graph.independent_corroboration_verified


def test_scope_and_abstained_membership():
    source, args = setup(
        [
            capture(second=1),
            capture(second=2, method="PATCH"),
            capture(second=3, host="outside.invalid"),
        ]
    )
    graph = build_evidence_dependency_review(source, **args)
    assert graph.incomplete
    assert source.exchanges[2].occurrence_id not in graph.context.occurrence_ids
    (effect,) = tuple(
        o for o in graph.context.observations if o.kind == "effect_evaluation"
    )
    assert effect.occurrence_ids == (source.exchanges[1].occurrence_id,)


def test_reject_cross_import_and_invalid_scope(monkeypatch):
    source, args = fixture()
    other, other_args = setup([capture()])
    wrong = analyze_business_effects(other, **other_args)
    monkeypatch.setattr(gr, "analyze_business_effects", lambda *a, **kw: wrong)
    with pytest.raises(gr.EvidenceDependencyError, match="invalid_dependency_binding"):
        build_evidence_dependency_review(source, **args)
    args["manifest"] = args["manifest"].model_copy(update={"program": "different"})
    with pytest.raises(ScopeError):
        build_evidence_dependency_review(source, **args)


def test_offline(monkeypatch):
    source, args = fixture()

    def forbidden(*a, **kw):
        pytest.fail("unexpected network")

    monkeypatch.setattr("socket.socket", forbidden)
    monkeypatch.setattr("socket.getaddrinfo", forbidden)
    assert build_evidence_dependency_review(source, **args).components


def test_wrong_graph_binding(monkeypatch):
    source, args = fixture()
    other, other_args = setup([capture()])
    wrong = build_evidence_dependency_review(other, **other_args)
    monkeypatch.setattr(gr, "analyze_evidence_dependencies", lambda ctx: wrong)
    with pytest.raises(
        gr.EvidenceDependencyError, match="invalid_dependency_report_binding"
    ):
        build_evidence_dependency_review(source, **args)
