"""Scoped projection of existing offline signals; not a new detector."""

from typing import Annotated, Literal

from pydantic import Field, model_validator

from srf.core.models import Digest, DomainModel, identity
from srf.integrations.http.models import ImportResult
from srf.knowledge.scope_import import (
    AcceptedScope,
    ImportScopeReport,
    classify_import_scope,
)
from srf.knowledge.scope_models import ScopeManifest

from .pipeline import PipelineAnalysis, StageSummary, analyze_pipeline

MAX_ITEMS = 2000
MAX_REFERENCES = 256
Kind = Literal[
    "response_failure_signal",
    "response_conflict",
    "identity_relation",
    "sensitive_response_pattern",
    "resource_identity_hint",
    "state_transition_hint",
    "workflow_candidate",
    "async_operation_candidate",
]
Stage = Literal["semantic", "identity", "sensitive", "business", "workflow"]


class PassiveSignal(DomainModel):
    id: Digest
    kind: Kind
    stage: Stage
    native_id: Digest
    occurrence_ids: Annotated[
        tuple[Digest, ...], Field(min_length=1, max_length=MAX_REFERENCES)
    ]
    state: Literal["REVIEW_ONLY"] = "REVIEW_ONLY"

    @model_validator(mode="after")
    def consistent_kind(self):
        expected_stage = {
            "response_failure_signal": "semantic",
            "response_conflict": "semantic",
            "identity_relation": "identity",
            "sensitive_response_pattern": "sensitive",
            "resource_identity_hint": "business",
            "state_transition_hint": "business",
            "workflow_candidate": "workflow",
            "async_operation_candidate": "workflow",
        }
        if self.stage != expected_stage[self.kind]:
            raise ValueError("invalid_signal_stage")
        if self.occurrence_ids != tuple(sorted(set(self.occurrence_ids))):
            raise ValueError("noncanonical_occurrences")
        return self


class PassiveCatalog(DomainModel):
    schema_version: Literal["passive-catalog.v1"] = "passive-catalog.v1"
    acceptance: AcceptedScope
    stages: tuple[StageSummary, ...]
    pipeline_status: Literal["complete", "partial", "failed"]
    import_complete: bool
    scoped_exchanges: Annotated[int, Field(ge=0)]
    excluded_exchanges: Annotated[int, Field(ge=0)]
    unknown_exchanges: Annotated[int, Field(ge=0)]
    items: Annotated[tuple[PassiveSignal, ...], Field(max_length=MAX_ITEMS)]
    scope_excluded_signals: Annotated[int, Field(ge=0)]
    unresolved_signals: Annotated[int, Field(ge=0)]
    omitted_signals: Annotated[int, Field(ge=0)]
    finding_created: Literal[False] = False
    authorization_verified: Literal[False] = False
    evidence_provenance_verified: Literal[False] = False
    dispatch_enabled: Literal[False] = False
    source_scope_isolated: Literal[False] = False


def _member(index, key):
    value = index.get(key)
    return value.occurrence_id if value is not None else None


def _signals(stages):
    """Fixed projection of native records, without interpreting field values."""
    for stage in stages:
        a = stage.native
        if stage.status not in ("complete", "partial") or a is None:
            continue
        if stage.name == "semantic":
            for row in a.responses:
                if row.application_status in (
                    "explicit_failure_signal",
                    "conflicting_signals",
                ):
                    kind = (
                        "response_conflict"
                        if row.application_status == "conflicting_signals"
                        else "response_failure_signal"
                    )
                    yield stage.name, kind, row.id, (row.occurrence_id,)
        elif stage.name == "identity":
            index = {x.id: x for x in a.signals}
            for row in a.candidate_relations:
                yield (
                    stage.name,
                    "identity_relation",
                    row.id,
                    tuple(_member(index, key) for key in row.member_signal_ids),
                )
        elif stage.name == "sensitive":
            for row in a.evidence:
                if row.direction == "response":
                    yield (
                        stage.name,
                        "sensitive_response_pattern",
                        row.id,
                        (row.occurrence_id,),
                    )
        elif stage.name == "business":
            for row in a.resources:
                yield (
                    stage.name,
                    "resource_identity_hint",
                    row.id,
                    (row.occurrence_id, *(ref.occurrence_id for ref in row.inputs)),
                )
            index = {x.id: x for x in a.observed}
            for row in a.transitions:
                yield (
                    stage.name,
                    "state_transition_hint",
                    row.id,
                    (
                        _member(index, row.earlier_field),
                        _member(index, row.later_field),
                    ),
                )
        elif stage.name == "workflow":
            index = {x.id: x for x in a.events}
            for row in a.workflows:
                yield (
                    stage.name,
                    "workflow_candidate",
                    row.id,
                    tuple(_member(index, key) for key in row.event_ids)
                    if not row.truncated
                    else (),
                )
            for row in a.async_operations:
                yield (
                    stage.name,
                    "async_operation_candidate",
                    row.id,
                    (
                        row.handoff_occurrence_id,
                        _member(index, row.initiating_event_id),
                        *(_member(index, key) for key in row.followup_event_ids),
                    ),
                )


def collect_passive_signals(
    source: ImportResult, *, manifest: ScopeManifest, acceptance: AcceptedScope
) -> PassiveCatalog:
    """Recompute local scope decisions and project native results for review.

    The baseline still processes the supplied capture locally. Only signals
    with all projected occurrence references in the manifest are returned.
    This is not upstream analyzer isolation, semantic proof or authorization.
    """
    scope = classify_import_scope(manifest, source, acceptance)
    return _project_catalog(scope, analyze_pipeline(source))


def _project_catalog(
    scope: ImportScopeReport, pipeline: PipelineAnalysis
) -> PassiveCatalog:
    """Internal projection shared by offline preparation adapters."""
    decisions = {row.occurrence_id: row.request.status for row in scope.exchanges}
    items = []
    excluded = unresolved = omitted = 0
    seen = set()
    for stage, kind, native_id, refs in _signals(pipeline.stages):
        if (
            not refs
            or len(refs) > MAX_REFERENCES
            or any(ref not in decisions for ref in refs)
        ):
            unresolved += 1
            continue
        if any(decisions[ref] != "IN_SCOPE" for ref in refs):
            excluded += 1
            continue
        ids = tuple(sorted(set(refs)))
        signal_id = identity(
            "passive-signal",
            scope.acceptance.receipt_id,
            scope.acceptance.snapshot_digest,
            scope.acceptance.scope_digest,
            stage,
            kind,
            native_id,
            *ids,
        )
        if signal_id in seen:
            continue
        seen.add(signal_id)
        if len(items) >= MAX_ITEMS:
            omitted += 1
            continue
        items.append(
            PassiveSignal(
                id=signal_id,
                kind=kind,
                stage=stage,
                native_id=native_id,
                occurrence_ids=ids,
            )
        )
    return PassiveCatalog(
        acceptance=scope.acceptance,
        stages=tuple(
            StageSummary(name=s.name, status=s.status, code=s.code)
            for s in pipeline.summary.stages
        ),
        pipeline_status=pipeline.summary.status,
        import_complete=scope.import_complete,
        scoped_exchanges=sum(x == "IN_SCOPE" for x in decisions.values()),
        excluded_exchanges=sum(x == "OUT_OF_SCOPE" for x in decisions.values()),
        unknown_exchanges=sum(x == "UNKNOWN" for x in decisions.values()),
        items=tuple(items),
        scope_excluded_signals=excluded,
        unresolved_signals=unresolved,
        omitted_signals=omitted,
    )
