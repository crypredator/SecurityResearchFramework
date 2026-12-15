"""Independent tests for the H1b reduced input and model boundaries."""

import pytest
from pydantic import ValidationError
from test_business_effect_context import capture, setup
from test_identity_authorization import entry
from test_subject_resource_review import setup as identity_setup

from srf.analyzers import hypothesis_question_context as qc
from srf.analyzers import hypothesis_question_models as qm
from srf.analyzers.hypothesis_feature_context import prepare_hypothesis_features


def test_reduced_projection_preserves_every_row_and_exact_membership(monkeypatch):
    source, args = identity_setup(
        [
            entry(
                url="https://api.invalid/api/data?user_id=SAME",
                headers=[{"name": "X-User-ID", "value": "SAME"}],
            ),
            entry(url="https://api.invalid/api/data?tenant_id=OTHER"),
            entry(url="https://api.invalid/api/help"),
        ]
    )
    expected = prepare_hypothesis_features(source, **args)
    calls = []

    def spy(value, **kwargs):
        calls.append(value)
        return expected

    monkeypatch.setattr(qc, "prepare_hypothesis_features", spy)
    actual = qc.prepare_question_context(source, **args)
    assert calls == [source]
    assert tuple(r.transport for r in actual.rows) == expected.rows
    app = expected.review.review.application
    for row in actual.rows:
        occurrence = row.transport.occurrence_id
        assert {(g.id, g.kind) for g in row.graph} == {
            (g.id, g.kind)
            for g in app.graph.context.observations
            if occurrence in g.occurrence_ids
        }
        assert row.references == tuple(
            r for r in app.references.observations if r.occurrence_id == occurrence
        )
    assert actual.upstream_incomplete == expected.incomplete
    output = actual.model_dump_json() + repr(actual)
    assert all(x not in output for x in ("SAME", "OTHER", "api.invalid", "/api/data"))


def test_cross_import_binding_rejected(monkeypatch):
    source, args = setup([capture()])
    other, other_args = setup([capture("/api/other")])
    wrong = prepare_hypothesis_features(other, **other_args)
    monkeypatch.setattr(qc, "prepare_hypothesis_features", lambda *a, **kw: wrong)
    with pytest.raises(qm.HypothesisQuestionError, match="^invalid_question_binding$"):
        qc.prepare_question_context(source, **args)


def test_missing_membership_and_duplicate_occurrence_rejected():
    source, args = setup([capture("/api/data?user_id=ONE")])
    context = qc.prepare_question_context(source, **args)
    (row,) = context.rows
    assert row.references
    with pytest.raises(ValidationError):
        qm.QuestionFeatureRow(**(dict(row) | {"references": ()}))
    with pytest.raises(ValidationError):
        qm.QuestionContext(**(dict(context) | {"rows": (row, row)}))


def test_fixed_review_contract_and_id():
    source, args = setup([capture("/api/data?user_id=ONE")])
    context = qc.prepare_question_context(source, **args)
    (row,) = context.rows
    kind = "object_policy"
    premises, alternatives, gap = qm.question_contract(kind)
    q = qm.ReviewQuestion(
        id=qm.question_id(context.acceptance, row.transport.occurrence_id, kind),
        kind=kind,
        reference_ids=tuple(r.id for r in row.references),
        structural_ids=(),
        unverified_premises=premises,
        unassessed_alternatives=alternatives,
        evidence_gap=gap,
    )
    evaluation = qm.QuestionEvaluation(
        occurrence_id=row.transport.occurrence_id,
        disposition="review_questions",
        questions=(q,),
    )
    report = qm.QuestionReport(
        context=context,
        evaluations=(evaluation,),
        incomplete=context.upstream_incomplete,
    )
    assert q.rule_applicability == "UNKNOWN" and q.state == "REVIEW_ONLY"
    assert not report.authorization_verified and not report.finding_created
    with pytest.raises(ValidationError):
        qm.QuestionReport(**(dict(report) | {"authorization_verified": 0}))
    with pytest.raises(ValidationError):
        qm.ReviewQuestion(**(dict(q) | {"unverified_premises": ()}))
    with pytest.raises(ValidationError):
        qm.QuestionReport(**(dict(report) | {"evaluations": ()}))
