"""Opt-in orchestration of existing offline advanced analysis stages."""

from typing import Annotated, Literal

from pydantic import Field

from srf.core.models import Digest, DomainModel
from srf.integrations.http.models import ImportResult, Status

from . import concurrency
from ._foundation_config import FoundationOptions, SafeModel, validate_configuration
from ._idempotency_profiles import IdempotencyProfile, prepare_profile
from ._invariant_profiles import InvariantProfile, _prepare_snapshot
from .analysis_foundation import FoundationAnalysis, analyze_foundation
from .business_invariants import (
    InvariantLimits,
    StatefulSecurityAnalysis,
    analyze_business_invariants,
)
from .concurrency import ConcurrencyAnalysis, ConflictProfile, analyze_concurrency
from .idempotency import IdempotencyAnalysis, analyze_idempotency
from .pipeline import PipelineAnalysis, PipelineOptions, _preflight, analyze_pipeline
from .source_coverage import CoverageRequest, PrivacyPolicyV1
from .workflow_correlation import WorkflowCorrelationProfile

Native = (
    FoundationAnalysis
    | StatefulSecurityAnalysis
    | IdempotencyAnalysis
    | ConcurrencyAnalysis
)
Name = Literal["foundation", "business_invariants", "idempotency", "concurrency"]
Code = Literal[
    "not_configured",
    "invalid_options",
    "request_limit",
    "config_limit",
    "invalid_import",
    "import_failed",
    "exchange_limit",
    "input_limit",
    "source_binding_mismatch",
    "provenance_mismatch",
    "stage_exception",
    "stage_failed",
    "stage_partial",
    "budget_exhausted",
    "dependency_failure",
]
_NAMES = ("foundation", "business_invariants", "idempotency", "concurrency")
_METRICS = (
    ("requested", "resolved", "blocked", "unknown", "unserved"),
    ("evaluations", "candidates", "consistent", "indeterminate"),
    ("evaluations", "candidates", "groups", "indeterminate"),
    ("candidates", "consistent", "indeterminate", "comparisons"),
)


class AdvancedPipelineOptions(SafeModel):
    source_blob_id: Digest
    source_receipt_id: Digest
    workflow_profile: WorkflowCorrelationProfile = Field(exclude=True)
    privacy_policy: PrivacyPolicyV1 = Field(exclude=True)
    requests: Annotated[tuple[CoverageRequest, ...], Field(max_length=1024)] = Field(
        default=(), exclude=True
    )
    foundation_options: FoundationOptions = Field(default_factory=FoundationOptions)
    run_foundation: bool = False
    invariant_profiles: Annotated[tuple[InvariantProfile, ...], Field(max_length=1)] = (
        Field(default=(), exclude=True)
    )
    idempotency_profiles: Annotated[
        tuple[IdempotencyProfile, ...], Field(max_length=1)
    ] = Field(default=(), exclude=True)
    conflict_profile: ConflictProfile | None = Field(default=None, exclude=True)


class AdvancedMetric(DomainModel):
    name: Literal[
        "requested",
        "resolved",
        "blocked",
        "unknown",
        "unserved",
        "evaluations",
        "candidates",
        "consistent",
        "indeterminate",
        "groups",
        "comparisons",
    ]
    count: Annotated[int, Field(ge=0)]


class AdvancedStageSummary(DomainModel):
    name: Name
    status: Literal["complete", "partial", "failed", "skipped"]
    code: Code | None = None
    metrics: tuple[AdvancedMetric, ...] = ()


class AdvancedStageResult(AdvancedStageSummary):
    native: Native | None = Field(default=None, exclude=True)


class AdvancedPipelineSummary(DomainModel):
    schema_version: Literal["advanced-pipeline.v1"] = "advanced-pipeline.v1"
    import_status: Status
    status: Status
    stages: tuple[AdvancedStageSummary, ...]


class AdvancedPipelineAnalysis(DomainModel):
    summary: AdvancedPipelineSummary
    stages: tuple[AdvancedStageResult, ...]


class ResearchAnalysis(DomainModel):
    schema_version: Literal["research-analysis.v1"] = "research-analysis.v1"
    status: Status
    baseline: PipelineAnalysis
    advanced: AdvancedPipelineAnalysis | None = None


def _validated(options):
    if type(options) is not AdvancedPipelineOptions:
        raise ValueError("invalid_options")
    # Revalidate the actual objects, including policy fields excluded from dumps.
    options = AdvancedPipelineOptions(**dict(options))
    if not any(
        (
            options.run_foundation,
            options.invariant_profiles,
            options.idempotency_profiles,
            options.conflict_profile,
        )
    ):
        raise ValueError("invalid_options")
    config = validate_configuration(
        options.foundation_options,
        options.workflow_profile,
        options.privacy_policy,
        options.requests,
    )
    foundation, workflow, policy, _ = config
    for item in options.invariant_profiles:
        if (
            type(item.rules) is not tuple
            or len(item.rules) > InvariantLimits().max_rules_per_profile
        ):
            raise ValueError("invalid_options")
        _prepare_snapshot(
            item, workflow, policy, max_profile_bytes=foundation.max_config_bytes
        )
    for item in options.idempotency_profiles:
        prepare_profile(
            item, workflow, policy, max_profile_bytes=foundation.max_config_bytes
        )
    if options.conflict_profile is not None:
        concurrency._prepare(options.conflict_profile, workflow, policy, foundation)
    return options, config


def _manifest_matches(result, source, foundation, profile):
    receipt = source.receipt
    if isinstance(
        result, StatefulSecurityAnalysis
    ) and result.source_receipt_id not in (None, receipt.id):
        return False
    manifest = result.manifest
    if manifest is not None:
        return (
            manifest.source_receipt_id == receipt.id
            and manifest.source_blob_id == receipt.blob_id
            and manifest.import_status == source.status
            and manifest.import_limits == source.run.options
            and manifest.foundation_options == foundation
            and manifest.tenant_policy == profile.tenant_policy
        )
    return (
        result.status in ("partial", "failed")
        and not getattr(result, "candidates", ())
        and not getattr(result, "evaluations", ())
        and not getattr(result, "window_proofs", ())
        and not any(o.evidence for o in getattr(result, "operands", ()))
        and not (result.coverage and any(r.binding for r in result.coverage.records))
    )


def _conflicts_match(result, source, requests, rule, policy):
    if result.temporal_relation != "unknown":
        return False
    if not result.candidates:
        return True
    receipt = source.receipt
    rows = {
        r.id: r.position
        for r in source.case.occurrences
        if r.case == receipt.case and r.blob_id == receipt.blob_id
    }
    linked = {
        link.occurrence_id
        for link in source.case.receipt_occurrence_links
        if link.receipt_id == receipt.id
    }
    canonical = {m.id: m for m in source.case.messages}
    observed = {}
    for exchange in source.exchanges:
        if (
            rows.get(exchange.occurrence_id) != exchange.position
            or exchange.occurrence_id not in linked
        ):
            continue
        observed[exchange.occurrence_id] = {
            (m.core.id, m.core.direction, m.core.position)
            for m in exchange.messages
            if canonical.get(m.core.id) == m.core
            and exchange.occurrence_id in m.core.occurrence_ids
        }
    for candidate in result.candidates:
        if (
            candidate.temporal_relation != "unknown"
            or candidate.confidence != "limited"
            or candidate.kind != "conflicting_transition"
            or len(candidate.supporting) != 12
        ):
            return False
        roles = (
            "resource",
            "tenant",
            "epoch",
            "base_version",
            "outcome",
            "authoritative",
        )
        membership = {}
        for item in candidate.supporting:
            binding = item.proof.binding
            loc = binding.locator
            messages = observed.get(loc.occurrence_id, ())
            slot = item.proof.coverage_request_slot
            if (
                binding.receipt_id != receipt.id
                or binding.blob_id != receipt.blob_id
                or item.proof.request_slot != slot
                or not 0 <= slot < len(requests)
                or requests[slot].locator != loc
                or requests[slot].mapping_ref != binding.mapping_ref
                or item.role not in roles
                or binding.mapping_ref != getattr(rule, item.role + "_ref")
                or not 0 <= binding.mapping_ref < len(policy.mappings)
                or requests[slot].usage != policy.mappings[binding.mapping_ref].usage
                or loc.direction != "response"
                or loc.slot != 1
                or loc.kind != "response_json_member"
                or (loc.message_id, loc.direction, loc.slot) not in messages
                or (item.request_message_id, "request", 0) not in messages
            ):
                return False
            group = membership.setdefault(loc.occurrence_id, set())
            if item.role in group:
                return False
            group.add(item.role)
        if len(membership) != 2 or any(
            group != set(roles) for group in membership.values()
        ):
            return False
    return True


def _stage(
    index, expected, analyze, source, requests, foundation, profile, policy, rule
):
    name = _NAMES[index]
    try:
        result = analyze()
        if type(result) is not expected or result.status not in (
            "complete",
            "partial",
            "failed",
        ):
            return AdvancedStageResult(name=name, status="failed", code="stage_failed")
        matches = (
            _conflicts_match(result, source, requests, rule, policy)
            if index == 3
            else _manifest_matches(result, source, foundation, profile)
        )
        if not matches:
            return AdvancedStageResult(
                name=name, status="failed", code="provenance_mismatch"
            )
        data = result if index == 3 else result.summary
        metrics = ()
        if result.status != "failed" and (index == 3 or result.manifest is not None):
            metrics = tuple(
                AdvancedMetric(
                    name=key,
                    count=len(result.candidates)
                    if index == 3 and key == "candidates"
                    else getattr(data, key),
                )
                for key in _METRICS[index]
            )
        exhausted = bool(getattr(data, "exhausted", ()))
        if index != 3 and result.coverage is not None:
            exhausted |= bool(result.coverage.summary.exhausted)
        exhausted |= bool(
            getattr(getattr(result, "foundation_summary", None), "exhausted", ())
        )
        dependency = getattr(result, "diagnostic", None) in (
            "foundation_unavailable",
            "dependency_mismatch",
        ) or any(
            d.code in ("dependency_mismatch", "coverage_failed")
            for d in getattr(result, "diagnostics", ())
        )
        code = (
            "budget_exhausted"
            if exhausted
            else "dependency_failure"
            if dependency
            else {
                "complete": None,
                "partial": "stage_partial",
                "failed": "stage_failed",
            }[result.status]
        )
        return AdvancedStageResult(
            name=name, status=result.status, code=code, metrics=metrics, native=result
        )
    except Exception:
        return AdvancedStageResult(name=name, status="failed", code="stage_exception")


def _finish(source, stages, status, *, invalid_import=False):
    import_status = (
        getattr(source, "status", None) if type(source) is ImportResult else None
    )
    return AdvancedPipelineAnalysis(
        summary=AdvancedPipelineSummary(
            import_status=import_status
            if not invalid_import and import_status in ("complete", "partial", "failed")
            else "failed",
            status=status,
            stages=tuple(AdvancedStageSummary(**s.model_dump()) for s in stages),
        ),
        stages=tuple(stages),
    )


def _blocked(source, code):
    return _finish(
        source,
        [AdvancedStageResult(name=n, status="skipped", code=code) for n in _NAMES],
        "partial" if code in ("input_limit", "exchange_limit") else "failed",
        invalid_import=code == "invalid_import",
    )


def analyze_advanced_pipeline(
    import_result: ImportResult, *, options: AdvancedPipelineOptions
) -> AdvancedPipelineAnalysis:
    try:
        skip = _preflight(import_result, PipelineOptions())
    except (
        ValueError,
        TypeError,
        AttributeError,
        IndexError,
        KeyError,
        OverflowError,
        RecursionError,
    ):
        skip = "invalid_import"
    prepared = None
    if skip is None:
        try:
            prepared = _validated(options)
            receipt = import_result.receipt
            if (
                options.source_receipt_id != receipt.id
                or options.source_blob_id != receipt.blob_id
            ):
                skip = "source_binding_mismatch"
        except (
            ValueError,
            TypeError,
            AttributeError,
            IndexError,
            KeyError,
            OverflowError,
            RecursionError,
        ) as error:
            skip = (
                error.args[0]
                if error.args in (("request_limit",), ("config_limit",))
                else "invalid_options"
            )
    if skip is not None:
        return _blocked(import_result, skip)

    options, (foundation, profile, policy, requests) = prepared
    common = dict(options=foundation, profile=profile, policy=policy)
    stages = []
    for index, (enabled, expected, analyzer, specific) in enumerate(
        (
            (options.run_foundation, FoundationAnalysis, analyze_foundation, {}),
            (
                options.invariant_profiles,
                StatefulSecurityAnalysis,
                analyze_business_invariants,
                dict(profiles=options.invariant_profiles),
            ),
            (
                options.idempotency_profiles,
                IdempotencyAnalysis,
                analyze_idempotency,
                dict(profiles=options.idempotency_profiles),
            ),
            (
                options.conflict_profile,
                ConcurrencyAnalysis,
                analyze_concurrency,
                dict(rule=options.conflict_profile),
            ),
        )
    ):
        if enabled:
            stages.append(
                _stage(
                    index,
                    expected,
                    lambda: analyzer(import_result, requests, **common, **specific),
                    import_result,
                    requests,
                    foundation,
                    profile,
                    policy,
                    options.conflict_profile,
                )
            )
        else:
            stages.append(
                AdvancedStageResult(
                    name=_NAMES[index], status="skipped", code="not_configured"
                )
            )
    ran = [s for s in stages if s.status != "skipped"]
    useful = any(s.status == "complete" or s.metrics for s in ran)
    status = "failed"
    if useful:
        status = (
            "complete"
            if import_result.status == "complete"
            and all(s.status == "complete" for s in ran)
            else "partial"
        )
    elif any(s.code == "budget_exhausted" and s.status == "partial" for s in ran):
        status = "partial"
    return _finish(import_result, stages, status)


def analyze_research(
    import_result: ImportResult,
    *,
    options: PipelineOptions | None = None,
    advanced: AdvancedPipelineOptions | None = None,
) -> ResearchAnalysis:
    baseline = analyze_pipeline(import_result, options=options)
    status = baseline.summary.status
    extended = None
    if advanced is not None:
        # A caller's baseline input/configuration budget is a gate for the
        # whole research run, not merely for the first six analyzer calls.
        if all(s.status == "skipped" for s in baseline.stages):
            extended = _blocked(import_result, baseline.stages[0].code)
        else:
            extended = analyze_advanced_pipeline(import_result, options=advanced)
        if extended.summary.status != status:
            status = "partial"
    return ResearchAnalysis(status=status, baseline=baseline, advanced=extended)
