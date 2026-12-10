"""Fresh-source composition of exact observation memberships."""

from srf.integrations.http.models import ImportResult
from srf.knowledge.scope_import import AcceptedScope, classify_import_scope
from srf.knowledge.scope_models import ScopeManifest

from .business_effect_review import analyze_business_effects
from .contextual_review import build_contextual_review
from .evidence_dependency import analyze_evidence_dependencies
from .evidence_dependency_models import (
    DependencyObservation,
    EvidenceDependencyContext,
    EvidenceDependencyError,
    EvidenceDependencyReport,
)


def prepare_evidence_dependency_context(
    source: ImportResult, *, manifest: ScopeManifest, acceptance: AcceptedScope
) -> EvidenceDependencyContext:
    """Project exact scoped memberships, retaining isolated exchanges."""
    scope = classify_import_scope(manifest, source, acceptance)
    inventory = build_contextual_review(
        source, manifest=manifest, acceptance=acceptance, extra_budget=0
    )
    effects = analyze_business_effects(source, manifest=manifest, acceptance=acceptance)
    return _project_dependency_context(scope, inventory, effects)


def _project_dependency_context(scope, inventory, effects):
    if not (
        scope.acceptance
        == inventory.business.acceptance
        == inventory.prior.shapes.acceptance
        == inventory.prior.queue.discovery.acceptance
        == effects.context.acceptance
    ):
        raise EvidenceDependencyError("invalid_dependency_binding")
    refs = tuple(
        sorted(
            r.occurrence_id for r in scope.exchanges if r.request.status == "IN_SCOPE"
        )
    )
    observations = []
    for task in inventory.prior.queue.tasks:
        observations.append(
            DependencyObservation(
                id=task.id,
                kind="native_task",
                occurrence_ids=task.occurrence_ids,
            )
        )
    for items, kind in (
        (inventory.prior.shapes.observations, "structural"),
        (inventory.business.observations, "business_data"),
    ):
        for obs in items:
            observations.append(
                DependencyObservation(
                    id=obs.id,
                    kind=kind,
                    occurrence_ids=(obs.occurrence_id,),
                )
            )
    for item in effects.evaluations:
        members = (item.operation_id,)
        if item.outcome != "abstained":
            members += (item.before_id, item.after_id)
        observations.append(
            DependencyObservation(
                id=item.id,
                kind="effect_evaluation",
                occurrence_ids=tuple(sorted(members)),
            )
        )
    allowed = set(refs)
    if any(not allowed.issuperset(obs.occurrence_ids) for obs in observations):
        raise EvidenceDependencyError("invalid_dependency_membership")
    return EvidenceDependencyContext(
        acceptance=scope.acceptance,
        occurrence_ids=refs,
        observations=tuple(sorted(observations, key=lambda item: item.id)),
        upstream_incomplete=inventory.incomplete or effects.incomplete,
    )


def build_evidence_dependency_review(
    source: ImportResult, *, manifest: ScopeManifest, acceptance: AcceptedScope
) -> EvidenceDependencyReport:
    """Build a local metadata graph; never promote observations to findings."""
    context = prepare_evidence_dependency_context(
        source, manifest=manifest, acceptance=acceptance
    )
    return _report_from_context(context)


def _report_from_context(context):
    report = analyze_evidence_dependencies(context)
    if report.context != context:
        raise EvidenceDependencyError("invalid_dependency_report_binding")
    return report
