"""Run existing scoped evaluation on a freshly verified local HAR replay."""

from typing import Literal

from pydantic import model_validator

from srf.core.models import DomainModel
from srf.integrations.http.models import ImportResult
from srf.knowledge.scope_import import AcceptedScope
from srf.knowledge.scope_models import ScopeManifest
from srf.knowledge.source_replay import SourceReplayReport, _replay_verified

from ._decision_models import AcceptedContext
from .scoped_reasoning import ReasoningSelection, ScopedEvaluation, evaluate_scoped


class ReplayedScopedEvaluation(DomainModel):
    schema_version: Literal["replayed-scoped-evaluation.v1"] = (
        "replayed-scoped-evaluation.v1"
    )
    replay: SourceReplayReport
    evaluation: ScopedEvaluation

    @model_validator(mode="after")
    def exact_binding(self):
        acceptance = self.evaluation.acceptance
        if (
            self.replay.case_digest != acceptance.case_digest
            or self.replay.receipt_id != acceptance.receipt_id
            or self.replay.blob_id != acceptance.blob_id
        ):
            raise ValueError("replay_binding_mismatch")
        return self


def evaluate_replayed_scoped(
    source: ImportResult,
    *,
    raw: bytes,
    manifest: ScopeManifest,
    acceptance: AcceptedScope,
    selection: ReasoningSelection,
    context_bytes: bytes | None = None,
    accepted_context: AcceptedContext | None = None,
) -> ReplayedScopedEvaluation:
    """Verify source projection, then evaluate the fresh import, not caller data.

    The nested evaluation retains its original trust flags: it does not
    itself verify bytes. Replay metadata does not establish semantic truth,
    policy authority, or wire authenticity.
    """
    fresh, replay = _replay_verified(source, raw=raw)
    result = evaluate_scoped(
        fresh,
        manifest=manifest,
        acceptance=acceptance,
        selection=selection,
        context_bytes=context_bytes,
        accepted_context=accepted_context,
    )
    return ReplayedScopedEvaluation(replay=replay, evaluation=result)
