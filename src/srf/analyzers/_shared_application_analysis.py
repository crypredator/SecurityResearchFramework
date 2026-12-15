"""Private per-call composition; never cache native results across imports."""

from srf.knowledge.scope_import import classify_import_scope

from .business_data_classification import analyze_business_data
from .business_effect_review import analyze_business_effects
from .contextual_review import _assemble_contextual_review
from .delivery_policy_context import _project_delivery_context
from .discovery_context import _project_discovery_context
from .evidence_dependency_review import (
    _project_dependency_context,
    _report_from_context,
)
from .identity_relation_projection import _project_identity_relations
from .pipeline import analyze_pipeline
from .resource_observations import _project_resource_observations
from .resource_shape_context import prepare_resource_shape_context
from .resource_shape_detection import discover_resource_shapes
from .review_queue import _queue_from_context
from .structural_review import _assemble_structural_review


def _analyze_application(source, *, manifest, acceptance):
    scope, graph, references, _ = _compose_application(
        source, manifest=manifest, acceptance=acceptance, include_identity=False
    )
    return scope, graph, references


def _compose_application(source, *, manifest, acceptance, include_identity):
    scope, graph, references, identity, _ = _compose_application_full(
        source,
        manifest=manifest,
        acceptance=acceptance,
        include_identity=include_identity,
        include_delivery=False,
    )
    return scope, graph, references, identity


def _compose_application_full(
    source, *, manifest, acceptance, include_identity, include_delivery
):
    return _compose_application_bundle(
        source,
        manifest=manifest,
        acceptance=acceptance,
        include_identity=include_identity,
        include_delivery=include_delivery,
    )[:5]


def _compose_application_bundle(
    source, *, manifest, acceptance, include_identity, include_delivery
):
    scope = classify_import_scope(manifest, source, acceptance)
    pipeline = analyze_pipeline(source)
    discovery = _project_discovery_context(source, scope, pipeline)
    references = _project_resource_observations(scope, pipeline)
    identity = (
        _project_identity_relations(scope, pipeline) if include_identity else None
    )
    delivery = (
        _project_delivery_context(source, discovery, pipeline)
        if include_delivery
        else None
    )
    del pipeline
    queue = _queue_from_context(discovery)
    shapes = discover_resource_shapes(
        prepare_resource_shape_context(source, manifest=manifest, acceptance=acceptance)
    )
    prior = _assemble_structural_review(queue, shapes)
    business = analyze_business_data(source, manifest=manifest, acceptance=acceptance)
    inventory = _assemble_contextual_review(source, scope, prior, business, 0)
    effects = analyze_business_effects(source, manifest=manifest, acceptance=acceptance)
    graph = _report_from_context(_project_dependency_context(scope, inventory, effects))
    return scope, graph, references, identity, delivery, queue, business, effects
