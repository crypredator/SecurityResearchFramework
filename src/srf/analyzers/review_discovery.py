"""Bounded direct correlation of passive observations into review-only leads."""

from collections import defaultdict

from srf.core.models import identity
from srf.knowledge.scope_import import AcceptedScope

from .discovery_context import (
    MAX_CONTEXT_OCCURRENCES,
    DiscoveryContext,
    DiscoveryOccurrence,
    DiscoverySignalDetail,
)
from .hypothesis_models import HypothesisError
from .passive_catalog import MAX_ITEMS, MAX_REFERENCES, PassiveCatalog, PassiveSignal
from .pipeline import StageMetric, StageSummary
from .review_lead_models import (
    MAX_ANCHORS,
    MAX_LEADS,
    MAX_RELATED,
    ReviewDiscoveryReport,
    ReviewLead,
    questions_for,
    review_lead_id,
)

_FALSE_FLAGS = (
    "finding_created",
    "authorization_verified",
    "evidence_provenance_verified",
    "dispatch_enabled",
    "source_scope_isolated",
    "semantic_applicability_verified",
)
_SENSITIVE = frozenset(
    ("credential", "personal_data", "financial_data", "cryptographic_material")
)
_DETAIL_REQUIRED = frozenset(
    ("sensitive_response_pattern", "identity_relation", "state_transition_hint")
)


def _fields(value, cls):
    if type(value) is not cls:
        raise ValueError("invalid_model")
    fields = value.__dict__
    if fields.keys() != cls.model_fields.keys() or value.__pydantic_extra__ is not None:
        raise ValueError("invalid_fields")
    return dict(fields)


def _tuple(value, limit):
    if type(value) is not tuple or len(value) > limit:
        raise ValueError("invalid_collection")
    return value


def _scalar(value):
    # All projected strings are fixed labels or 64-character digests.
    if type(value) is str:
        if len(value) > 64:
            raise ValueError("invalid_text")
    elif value is not None and type(value) not in (int, bool):
        raise ValueError("invalid_scalar")
    return value


def _rebuild(cls, fields, **nested):
    for key, value in fields.items():
        if key in nested:
            continue
        _scalar(value)
        if key in _FALSE_FLAGS and value is not False:
            raise ValueError("invalid_authority")
        if key == "analyst_accepted" and value is not True:
            raise ValueError("invalid_acceptance")
    return cls(**(fields | nested))


def _signal(value):
    fields = _fields(value, PassiveSignal)
    refs = _tuple(fields["occurrence_ids"], MAX_REFERENCES)
    if any(type(ref) is not str or len(ref) != 64 for ref in refs):
        raise ValueError("invalid_reference")
    return _rebuild(PassiveSignal, fields, occurrence_ids=refs)


def _stage(value):
    fields = _fields(value, StageSummary)
    metrics = tuple(
        _rebuild(StageMetric, _fields(metric, StageMetric))
        for metric in _tuple(fields["metrics"], 23)
    )
    return _rebuild(StageSummary, fields, metrics=metrics)


def _validated(context):
    invalid = False
    try:
        fields = _fields(context, DiscoveryContext)
        cf = _fields(fields["catalog"], PassiveCatalog)
        binding = _rebuild(AcceptedScope, _fields(cf["acceptance"], AcceptedScope))
        items = tuple(_signal(item) for item in _tuple(cf["items"], MAX_ITEMS))
        stages = tuple(_stage(stage) for stage in _tuple(cf["stages"], 6))
        catalog = _rebuild(
            PassiveCatalog, cf, acceptance=binding, items=items, stages=stages
        )
        details = tuple(
            _rebuild(DiscoverySignalDetail, _fields(detail, DiscoverySignalDetail))
            for detail in _tuple(fields["details"], MAX_ITEMS)
        )
        occurrences = tuple(
            _rebuild(DiscoveryOccurrence, _fields(row, DiscoveryOccurrence))
            for row in _tuple(fields["occurrences"], MAX_CONTEXT_OCCURRENCES)
        )
        normalized = _rebuild(
            DiscoveryContext,
            fields,
            catalog=catalog,
            details=details,
            occurrences=occurrences,
        )
        for item in items:
            expected = identity(
                "passive-signal",
                binding.receipt_id,
                binding.snapshot_digest,
                binding.scope_digest,
                item.stage,
                item.kind,
                item.native_id,
                *item.occurrence_ids,
            )
            if item.id != expected:
                raise ValueError("invalid_signal_identity")
        if len(occurrences) > catalog.scoped_exchanges:
            raise ValueError("invalid_reference_count")
    except (
        ValueError,
        TypeError,
        AttributeError,
        KeyError,
        OverflowError,
        RecursionError,
    ):
        invalid = True
    if invalid:
        raise HypothesisError("invalid_discovery_context")
    return normalized


def discover_review_leads(context: DiscoveryContext) -> ReviewDiscoveryReport:
    """Return bounded review leads, never semantic or authorization decisions."""
    context = _validated(context)
    catalog = context.catalog
    details = {row.signal_id: row.detail for row in context.details}
    exact = defaultdict(set)
    conflicts = defaultdict(set)
    transitions = defaultdict(set)
    groups = defaultdict(set)

    for item in catalog.items:
        refs, key = item.occurrence_ids, item.id
        label = details[key]
        exact[refs].add(key)
        if len(refs) == 1 and item.kind == "response_conflict":
            conflicts[refs].add(key)
            groups["response_consistency_review", "not_available", refs].add(key)
        elif (
            len(refs) == 1
            and item.kind == "sensitive_response_pattern"
            and label in _SENSITIVE
        ):
            groups["sensitive_delivery_review", label, refs].add(key)
        elif (
            len(refs) == 2
            and item.kind == "state_transition_hint"
            and label == "exporter_interval_ordering_candidate"
        ):
            transitions[refs].add(key)

    oversized = 0
    for refs, anchors in transitions.items():
        left = conflicts.get((refs[0],), set())
        right = conflicts.get((refs[1],), set())
        if not (left or right):
            continue
        # These sets are disjoint by kind and exact occurrence tuple.
        # Avoid materializing large repeated unions in high-degree graphs.
        if len(anchors) + len(left) + len(right) > MAX_ANCHORS:
            oversized += 1
            continue
        groups["state_response_review", "not_available", refs] = anchors | left | right

    input_incomplete = bool(
        not catalog.import_complete
        or catalog.pipeline_status != "complete"
        or catalog.omitted_signals
        or catalog.unresolved_signals
        or catalog.scope_excluded_signals
        or catalog.excluded_exchanges
        or catalog.unknown_exchanges
        or any(
            item.kind in _DETAIL_REQUIRED and details[item.id] == "not_available"
            for item in catalog.items
        )
    )
    leads = []
    omitted = 0
    for (kind, detail, refs), anchor_set in sorted(groups.items()):
        if len(anchor_set) > MAX_ANCHORS:
            oversized += 1
            continue
        if len(leads) >= MAX_LEADS:
            omitted += 1
            continue
        anchors = tuple(sorted(anchor_set))
        related = set(exact[refs])
        for ref in refs:
            related.update(exact.get((ref,), ()))
        related = sorted(related - anchor_set)
        leads.append(
            ReviewLead(
                id=review_lead_id(catalog.acceptance, kind, detail, refs, anchors),
                kind=kind,
                detail=detail,
                occurrence_ids=refs,
                anchor_signal_ids=anchors,
                related_signal_ids=tuple(related[:MAX_RELATED]),
                omitted_related=max(0, len(related) - MAX_RELATED),
                open_questions=questions_for(kind),
            )
        )
    return ReviewDiscoveryReport(
        acceptance=catalog.acceptance,
        leads=tuple(leads),
        input_incomplete=input_incomplete,
        oversized_groups=oversized,
        omitted_leads=omitted,
        incomplete=bool(
            input_incomplete
            or oversized
            or omitted
            or any(lead.omitted_related for lead in leads)
        ),
    )
