"""Fresh H1a projection to the bounded H1b question input."""

from srf.integrations.http.models import ImportResult
from srf.knowledge.scope_import import AcceptedScope
from srf.knowledge.scope_models import ScopeManifest

from .hypothesis_feature_context import prepare_hypothesis_features
from .hypothesis_question_models import (
    GraphMembership,
    HypothesisQuestionError,
    QuestionContext,
    QuestionFeatureRow,
)


def prepare_question_context(
    source: ImportResult, *, manifest: ScopeManifest, acceptance: AcceptedScope
) -> QuestionContext:
    features = prepare_hypothesis_features(
        source, manifest=manifest, acceptance=acceptance
    )
    return _project_question_context(features, acceptance)


def _project_question_context(features, acceptance):
    app = features.review.review.application
    if app.graph.context.acceptance != acceptance:
        raise HypothesisQuestionError("invalid_question_binding")
    graph = {o.id: o for o in app.graph.context.observations}
    references = {r.id: r for r in app.references.observations}
    return QuestionContext(
        acceptance=acceptance,
        rows=tuple(
            QuestionFeatureRow(
                transport=row,
                graph=tuple(
                    GraphMembership(id=ref, kind=graph[ref].kind)
                    for ref in row.graph_observation_ids
                ),
                references=tuple(references[ref] for ref in row.reference_ids),
            )
            for row in features.rows
        ),
        upstream_incomplete=features.incomplete,
    )
