"""Independent typed relation projection checks."""

import pytest
from pydantic import ValidationError
from test_business_effect_context import capture, setup
from test_evidence_dependency_review import fixture

from srf.analyzers import _shared_application_analysis as shared
from srf.analyzers import application_relations as rel


def test_exact_typed_incidence_and_single_native_pass(monkeypatch):
    source, args = fixture()
    original = shared.analyze_pipeline
    calls = []

    def spy(value):
        calls.append(value)
        return original(value)

    monkeypatch.setattr(shared, "analyze_pipeline", spy)
    report = rel.build_application_relations(source, **args)
    assert len(calls) == 1
    app = report.application
    actual = {(e.predicate, e.source_id, e.target_id) for e in report.relations}
    expected = set()
    for row in app.rows:
        expected.add(("occurrence_target", row.occurrence_id, row.target_group_id))
        expected.add(
            ("occurrence_operation", row.occurrence_id, row.operation_group_id)
        )
        expected.add(("operation_target", row.operation_group_id, row.target_group_id))
    for observation in app.graph.context.observations:
        for ref in observation.occurrence_ids:
            expected.add((observation.kind + "_occurrence", observation.id, ref))
    for hint in app.references.observations:
        expected.add(("reference_occurrence", hint.id, hint.occurrence_id))
    assert actual == expected
    assert len(actual) == len(report.relations)
    assert tuple(sorted(actual)) == tuple(
        (e.predicate, e.source_id, e.target_id) for e in report.relations
    )
    assert any(e.source_id == e.target_id for e in report.relations)
    assert report.incomplete == app.incomplete
    assert not report.semantic_relationship_verified
    assert not report.independent_corroboration_verified
    assert not report.policy_verified and not report.authorization_verified
    assert not report.evidence_provenance_verified
    assert not report.finding_created and not report.dispatch_enabled
    assert "/api/widgets" not in report.model_dump_json()


def test_reference_relations_and_scope():
    source, args = setup(
        [
            capture("/api/data?tenant_id=PRIVATE", second=1),
            capture(second=2, host="outside.invalid"),
        ]
    )
    report = rel.build_application_relations(source, **args)
    ref = source.exchanges[0].occurrence_id
    hints = report.application.references.observations
    assert hints
    assert {
        e.source_id for e in report.relations if e.predicate == "reference_occurrence"
    } == {h.id for h in hints}
    assert all(
        e.target_id == ref
        for e in report.relations
        if e.predicate == "reference_occurrence"
    )
    assert report.incomplete
    assert source.exchanges[1].occurrence_id not in report.model_dump_json()
    assert "PRIVATE" not in report.model_dump_json()


def test_wrong_missing_duplicate_relations_rejected():
    source, args = fixture()
    report = rel.build_application_relations(source, **args)
    first = report.relations[0]
    for changes in (
        {"relations": report.relations[1:]},
        {"relations": (first,) + report.relations},
        {
            "relations": (first.model_copy(update={"target_id": "f" * 64}),)
            + report.relations[1:]
        },
        {"incomplete": not report.incomplete},
        {"policy_verified": True},
        {"dispatch_enabled": 0},
    ):
        with pytest.raises(ValidationError):
            rel.ApplicationRelationReport(**(dict(report) | changes))
