"""Build a rule review seed from explicit signal selection, never auto-detect."""

from pydantic import ValidationError

from srf.core.models import identity
from srf.integrations.http.models import ImportResult
from srf.knowledge.rule_registry import RuleRecord, RuleRegistry, descriptor_digest
from srf.knowledge.scope_import import AcceptedScope
from srf.knowledge.scope_models import ScopeManifest

from .hypothesis_models import (
    MAX_OCCURRENCES,
    MAX_SIGNALS,
    HypothesisError,
    HypothesisSeed,
    HypothesisSelection,
)
from .passive_catalog import collect_passive_signals


def _selection(value):
    invalid = False
    try:
        if (
            type(value) is not HypothesisSelection
            or value.__dict__.keys() != HypothesisSelection.model_fields.keys()
            or type(value.signal_ids) is not tuple
            or len(value.signal_ids) > MAX_SIGNALS
            or type(value.rule_id) is not str
            or len(value.rule_id) > 96
            or type(value.revision) is not int
            or type(value.descriptor_digest) is not str
            or len(value.descriptor_digest) != 64
            or any(type(x) is not str or len(x) != 64 for x in value.signal_ids)
        ):
            raise ValueError("invalid_selection")
        validated = HypothesisSelection(**dict(value))
        if validated != value:
            raise ValueError("invalid_selection")
    except (ValidationError, ValueError, TypeError, AttributeError):
        invalid = True
    if invalid:
        raise HypothesisError("invalid_selection")
    return validated


def _rule(registry, selection):
    if type(registry) is not RuleRegistry:
        raise HypothesisError("untrusted_rule")
    invalid = False
    try:
        compiled = RuleRegistry().lookup(selection.rule_id, selection.revision)
        current = registry.lookup(selection.rule_id, selection.revision)
        if (
            type(current) is not RuleRecord
            or type(compiled) is not RuleRecord
            or current != compiled
            or current.dispatch_enabled is not False
            or compiled.review != "reviewed_builtin"
            or compiled.provenance != "compiled_native_catalog"
            or compiled.descriptor.capability != "existing_evidence_gate"
            or compiled.native_rule_id != selection.rule_id
            or compiled.digest != selection.descriptor_digest
            or descriptor_digest(compiled.descriptor) != compiled.digest
        ):
            raise ValueError("untrusted_rule")
    except (ValueError, TypeError, AttributeError, KeyError, RecursionError):
        invalid = True
    if invalid:
        raise HypothesisError("untrusted_rule")
    # Use the fresh compiled descriptor, not potentially unchecked registry data.
    return compiled.descriptor


def prepare_hypothesis_seed(
    source: ImportResult,
    *,
    manifest: ScopeManifest,
    acceptance: AcceptedScope,
    registry: RuleRegistry,
    selection: HypothesisSelection,
) -> HypothesisSeed:
    """Check selected reviewed rule shape, with all semantic predicates unknown."""
    selected = _selection(selection)
    descriptor = _rule(registry, selected)
    catalog = collect_passive_signals(source, manifest=manifest, acceptance=acceptance)
    index = {item.id: item for item in catalog.items}
    if any(key not in index for key in selected.signal_ids):
        raise HypothesisError("signal_not_available")
    refs = tuple(
        sorted(
            {ref for key in selected.signal_ids for ref in index[key].occurrence_ids}
        )
    )
    if not refs or len(refs) > MAX_OCCURRENCES:
        raise HypothesisError("reference_limit")
    rows = {row.occurrence_id: row for row in source.exchanges}
    blockers = []
    if len(refs) != descriptor.exchange_count:
        blockers.append("EXCHANGE_COUNT_MISMATCH")
    for ref in refs:
        requests = [m for m in rows[ref].messages if m.core.direction == "request"]
        if len(requests) != 1 or requests[0].method != descriptor.method:
            blockers.append("METHOD_MISMATCH")
            break
    binding = catalog.acceptance
    seed_id = identity(
        "hypothesis-seed",
        binding.case_digest,
        binding.receipt_id,
        binding.blob_id,
        binding.snapshot_digest,
        binding.scope_digest,
        selected.rule_id,
        selected.revision,
        selected.descriptor_digest,
        *selected.signal_ids,
        "occurrences",
        *refs,
    )
    return HypothesisSeed(
        id=seed_id,
        acceptance=binding,
        selection=selected,
        occurrence_ids=refs,
        shape_blockers=tuple(blockers),
        missing_requirements=descriptor.requirements,
        unassessed_alternatives=descriptor.alternatives,
        post_readiness_gates=descriptor.post_readiness_gates,
        import_complete=catalog.import_complete,
        catalog_incomplete=(
            not catalog.import_complete
            or catalog.pipeline_status != "complete"
            or catalog.omitted_signals > 0
            or catalog.unresolved_signals > 0
            or catalog.excluded_exchanges > 0
            or catalog.unknown_exchanges > 0
        ),
    )
