"""Fresh-source entry point for bounded review questions."""

from srf.integrations.http.models import ImportResult
from srf.knowledge.scope_import import AcceptedScope
from srf.knowledge.scope_models import ScopeManifest

from .hypothesis_question_context import prepare_question_context
from .hypothesis_question_discovery import discover_policy_questions
from .hypothesis_question_models import HypothesisQuestionError, QuestionReport


def build_policy_question_review(
    source: ImportResult, *, manifest: ScopeManifest, acceptance: AcceptedScope
) -> QuestionReport:
    """One fresh native pass, without changing the existing review queue."""
    context = prepare_question_context(source, manifest=manifest, acceptance=acceptance)
    report = discover_policy_questions(context)
    if type(report) is not QuestionReport or report.context != context:
        raise HypothesisQuestionError("invalid_question_binding")
    return report
