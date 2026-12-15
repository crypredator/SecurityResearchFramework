"""Replay-bound, conditional marker observations, not premise truth."""

from dataclasses import dataclass
from typing import Literal

from srf.integrations.http.models import ImportResult
from srf.knowledge.scope_import import AcceptedScope, classify_import_scope
from srf.knowledge.scope_models import ScopeManifest
from srf.knowledge.source_replay import SourceReplayReport, _replay_verified

from .hypothesis_feature_context import _OPTIONS
from .question_obligations import QuestionObligationReport, project_question_obligations
from .research_review import build_research_review
from .semantic_response import _json_body

Marker = Literal["ok", "success"]
Status = Literal[
    "UNKNOWN", "CONDITIONALLY_SUPPORTED", "CONDITIONALLY_REFUTED", "CONTRADICTORY"
]


@dataclass(frozen=True, repr=False)
class RootMarker:
    name: Marker
    ordinal: int
    value: bool


@dataclass(frozen=True, repr=False)
class MarkerAssessment:
    occurrence_id: str
    response_message_id: str
    markers: tuple[RootMarker, ...]
    status: Status
    diagnostic: str


@dataclass(frozen=True, repr=False)
class QuestionMarkerReport:
    replay: SourceReplayReport
    obligations: QuestionObligationReport
    responses: tuple[MarkerAssessment, ...]
    proposition: Literal["positive_root_application_markers"] = (
        "positive_root_application_markers"
    )
    interpretation: Literal["conditional_shared_success_meaning"] = (
        "conditional_shared_success_meaning"
    )
    premise_truth_verified: Literal[False] = False
    suppression_allowed: Literal[False] = False


def _marker_state(root):
    if type(root) is not dict:
        return (), "UNKNOWN", "non_object"
    markers = tuple(
        RootMarker(key, ordinal, value)
        for ordinal, (key, value) in enumerate(root.items())
        if key in ("ok", "success") and type(value) is bool
    )
    if any(key in root and type(root[key]) is not bool for key in ("ok", "success")):
        return markers, "UNKNOWN", "non_boolean_marker"
    if not markers:
        return (), "UNKNOWN", "no_root_marker"
    values = {m.value for m in markers}
    if values == {True, False}:
        return markers, "CONTRADICTORY", "mixed_marker_polarity"
    if values == {True}:
        return markers, "CONDITIONALLY_SUPPORTED", "positive_markers"
    return markers, "CONDITIONALLY_REFUTED", "negative_markers"


def review_question_response_markers(
    source: ImportResult,
    *,
    raw: bytes,
    manifest: ScopeManifest,
    acceptance: AcceptedScope,
) -> QuestionMarkerReport:
    """Conditional marker interpretation only; all original premises remain unverified.

    Each assessment addresses the conventional root ok/success assertion
    under a shared meaning assumption. It never proves that meaning, backend
    execution, delivery, authorization, or absence of vulnerability.
    """
    fresh, replay = _replay_verified(source, raw=raw)
    scope = classify_import_scope(manifest, fresh, acceptance)
    if not scope.import_complete or not scope.all_observed_requests_match:
        raise ValueError("marker_scope_not_fully_matched")
    review = build_research_review(
        fresh, manifest=manifest, acceptance=scope.acceptance
    )
    obligations = project_question_obligations(review)
    selected = {}
    for question in obligations.rows:
        for ref, _, response_id in question.messages:
            if (
                response_id is None
                or selected.setdefault(ref, response_id) != response_id
            ):
                raise ValueError("invalid_marker_membership")

    responses = {
        e.occurrence_id: tuple(m for m in e.messages if m.core.direction == "response")
        for e in fresh.exchanges
        if e.occurrence_id in selected
    }
    remaining = _OPTIONS.max_total_json_bytes
    assessments = []
    for ref, response_id in sorted(selected.items()):
        members = responses.get(ref, ())
        if len(members) != 1 or members[0].core.id != response_id:
            raise ValueError("invalid_marker_membership")
        root, parsed, used = _json_body(members[0], _OPTIONS, remaining)
        remaining = max(0, remaining - used)
        if parsed == "parsed":
            markers, status, diagnostic = _marker_state(root)
        else:
            markers, status, diagnostic = (), "UNKNOWN", parsed
        assessments.append(
            MarkerAssessment(ref, response_id, markers, status, diagnostic)
        )
    return QuestionMarkerReport(replay, obligations, tuple(assessments))
