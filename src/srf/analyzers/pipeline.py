"""Sequential offline baseline analysis. Only summary is intended for display."""

from typing import Annotated, Literal

from pydantic import Field

from srf.core.models import DomainModel
from srf.integrations.http.models import ImportResult, Status

from ._foundation_config import FoundationError, FoundationOptions, preflight_input
from .business_logic import BusinessLogicAnalysis, analyze_business_logic
from .http_inventory import HttpInventory, analyze_http_inventory
from .identity_authorization import (
    IdentityAuthorizationAnalysis,
    analyze_identity_authorization,
)
from .semantic_response import SemanticResponseAnalysis, analyze_semantic_responses
from .sensitive_data import SensitiveDataAnalysis, analyze_sensitive_data
from .workflow_correlation import WorkflowAnalysis, analyze_workflows

Stage = Literal[
    "inventory", "semantic", "identity", "sensitive", "business", "workflow"
]
Code = Literal[
    "import_failed",
    "invalid_import",
    "invalid_options",
    "input_limit",
    "exchange_limit",
    "stage_exception",
    "provenance_mismatch",
    "stage_failed",
    "stage_partial",
]
Native = (
    HttpInventory
    | SemanticResponseAnalysis
    | IdentityAuthorizationAnalysis
    | SensitiveDataAnalysis
    | BusinessLogicAnalysis
    | WorkflowAnalysis
)


class PipelineOptions(DomainModel):
    max_exchanges: Annotated[int, Field(ge=0, le=1000)] = 1000
    max_normalized_bytes: Annotated[int, Field(ge=0, le=64 << 20)] = 64 << 20


class StageMetric(DomainModel):
    name: Literal[
        "endpoints",
        "operations",
        "parameter_occurrences",
        "assessed_responses",
        "explicit_failure_signals",
        "explicit_success_flags",
        "conflicting_signals",
        "identity_signals",
        "identity_relations",
        "sensitive_evidence",
        "credential_evidence",
        "personal_data_evidence",
        "financial_data_evidence",
        "cryptographic_material_evidence",
        "events",
        "resources",
        "snapshots",
        "transitions",
        "workflow_candidates",
        "correlation_groups",
        "directed_links",
        "async_candidates",
        "trace_groups",
    ]
    count: Annotated[int, Field(ge=0)]


class StageSummary(DomainModel):
    name: Stage
    status: Literal["complete", "partial", "failed", "skipped"]
    code: Code | None = None
    metrics: tuple[StageMetric, ...] = ()


class PipelineStageResult(StageSummary):
    native: Native | None = Field(default=None, exclude=True)


class PipelineSummary(DomainModel):
    schema_version: Literal["baseline-pipeline.v1"] = "baseline-pipeline.v1"
    import_status: Status
    status: Status
    exchanges: int
    stages: tuple[StageSummary, ...]


class PipelineAnalysis(DomainModel):
    summary: PipelineSummary
    stages: tuple[PipelineStageResult, ...]


def _metrics(name, result):
    """Fixed numeric projection; never traverse arbitrary native strings."""
    s = result.summary
    values = {
        "inventory": lambda: (
            ("endpoints", s.endpoint_count),
            ("operations", s.operation_count),
            ("parameter_occurrences", s.parameter_occurrences),
        ),
        "semantic": lambda: (
            ("assessed_responses", s.assessed_responses),
            ("explicit_failure_signals", s.explicit_failure_signals),
            ("explicit_success_flags", s.explicit_success_flags),
            ("conflicting_signals", s.conflicting_signals),
        ),
        "identity": lambda: (
            ("identity_signals", s.signals),
            ("identity_relations", s.candidate_relations),
        ),
        "sensitive": lambda: (
            ("sensitive_evidence", s.evidence_count),
            ("credential_evidence", s.credential_count),
            ("personal_data_evidence", s.personal_data_count),
            ("financial_data_evidence", s.financial_data_count),
            ("cryptographic_material_evidence", s.cryptographic_material_count),
        ),
        "business": lambda: (
            ("events", len(result.events)),
            ("resources", len(result.resources)),
            ("snapshots", len(result.snapshots)),
            ("transitions", len(result.transitions)),
        ),
        "workflow": lambda: (
            ("workflow_candidates", s.workflow_candidates),
            ("correlation_groups", s.correlation_groups),
            ("directed_links", s.directed_links),
            ("async_candidates", s.async_candidates),
            ("trace_groups", s.trace_groups),
        ),
    }
    return tuple(StageMetric(name=k, count=v) for k, v in values[name]())


def _preflight(source, options):
    """Reuse the bounded Foundation source inspection, not its owning run."""
    if type(source) is not ImportResult or type(source.exchanges) is not tuple:
        return "invalid_import"
    if source.status not in ("complete", "partial", "failed"):
        return "invalid_import"
    if source.status == "failed":
        return "import_failed"
    if source.receipt is None or getattr(source.run, "status", None) != source.status:
        return "invalid_import"
    if len(source.exchanges) > options.max_exchanges:
        return "exchange_limit"
    try:
        # Normalized input may exceed the original HAR byte count. Use a
        # separate bounded baseline preflight; do not change Foundation's
        # own defaults or any native analyzer ceiling.
        preflight_input(
            source,
            FoundationOptions(
                max_input_exchanges=options.max_exchanges,
                max_input_bytes=options.max_normalized_bytes,
            ),
        )
        if (
            source.receipt.case != source.case.case
            or source.receipt not in source.case.receipts
            or not any(b.id == source.receipt.blob_id for b in source.case.blobs)
        ):
            return "invalid_import"
    except FoundationError as exc:
        return "input_limit" if exc.args == ("input_limit",) else "invalid_import"
    except (
        ValueError,
        TypeError,
        AttributeError,
        KeyError,
        IndexError,
        OverflowError,
        RecursionError,
    ):
        return "invalid_import"
    return None


def analyze_pipeline(
    import_result: ImportResult, *, options: PipelineOptions | None = None
) -> PipelineAnalysis:
    source = import_result
    status = "failed"
    try:
        if options is not None and type(options) is not PipelineOptions:
            raise ValueError("invalid_options")
        limits = (
            PipelineOptions() if options is None else PipelineOptions(**dict(options))
        )
        skip = _preflight(source, limits)
    except (
        ValueError,
        TypeError,
        AttributeError,
        KeyError,
        OverflowError,
        RecursionError,
    ):
        skip = "invalid_options"
    if skip in ("exchange_limit", "input_limit"):
        status = "partial"
    source_status = (
        getattr(source, "status", None) if type(source) is ImportResult else None
    )
    import_status = (
        source_status
        if source_status in ("complete", "partial", "failed")
        and skip != "invalid_import"
        else "failed"
    )
    exchanges = (
        len(source.exchanges)
        if type(source) is ImportResult
        and type(getattr(source, "exchanges", None)) is tuple
        else 0
    )
    rows = {r.occurrence_id: r for r in source.exchanges} if skip is None else {}

    stages = []
    for name, analyzer, expected in (
        ("inventory", analyze_http_inventory, HttpInventory),
        ("semantic", analyze_semantic_responses, SemanticResponseAnalysis),
        ("identity", analyze_identity_authorization, IdentityAuthorizationAnalysis),
        ("sensitive", analyze_sensitive_data, SensitiveDataAnalysis),
        ("business", analyze_business_logic, BusinessLogicAnalysis),
        ("workflow", analyze_workflows, WorkflowAnalysis),
    ):
        native = None
        metrics = ()
        if skip:
            execution, code = "skipped", skip
        else:
            try:
                result = analyzer(source)
                if type(result) is not expected or result.status not in (
                    "complete",
                    "partial",
                    "failed",
                ):
                    execution, code = "failed", "stage_failed"
                elif expected is not BusinessLogicAnalysis and (
                    result.case != source.case.case
                    or result.source_blob_id != source.receipt.blob_id
                    or result.source_receipt_id != source.receipt.id
                    or result.import_status != source.status
                ):
                    execution, code = "failed", "provenance_mismatch"
                elif expected is BusinessLogicAnalysis and any(
                    e.receipt_id != source.receipt.id
                    or e.blob_id != source.receipt.blob_id
                    or e.occurrence_id not in rows
                    or e.position != rows[e.occurrence_id].position
                    or e.message_ids
                    != tuple(m.core.id for m in rows[e.occurrence_id].messages)
                    for e in result.events
                ):
                    execution, code = "failed", "provenance_mismatch"
                else:
                    if result.status != "failed":
                        metrics = _metrics(name, result)
                    native = result
                    execution = result.status
                    code = {
                        "complete": None,
                        "partial": "stage_partial",
                        "failed": "stage_failed",
                    }[execution]
            except Exception:
                native, metrics = None, ()
                execution, code = "failed", "stage_exception"
        stages.append(
            PipelineStageResult(
                name=name, status=execution, code=code, native=native, metrics=metrics
            )
        )
    if not skip:
        if source.status == "complete" and all(s.status == "complete" for s in stages):
            status = "complete"
        elif any(s.status in ("complete", "partial") for s in stages):
            status = "partial"
    summary = PipelineSummary(
        import_status=import_status,
        status=status,
        exchanges=exchanges,
        stages=tuple(
            StageSummary(name=s.name, status=s.status, code=s.code, metrics=s.metrics)
            for s in stages
        ),
    )
    return PipelineAnalysis(summary=summary, stages=tuple(stages))
