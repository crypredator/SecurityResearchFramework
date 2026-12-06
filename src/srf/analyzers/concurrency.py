"""Offline conflicts between two exporter-observed, mutually exclusive outcomes."""

from collections import defaultdict
from itertools import combinations
from typing import Literal

from srf.core.models import Digest, identity
from srf.integrations.http.models import ImportResult

from . import _invariant_rules as observed
from ._foundation_config import (
    FoundationError,
    FoundationOptions,
    SafeModel,
    reserve_work,
    snapshot,
    validated_options,
)
from ._invariant_profiles import (
    Collection,
    InvariantProfile,
    Label,
    Ordinal,
    _prepare_snapshot,
)
from .analysis_foundation import OperandEvidence, _own_run
from .idempotency import _membership_complete


class ConflictProfile(SafeModel):
    collection: Collection = "orders"
    operation: Literal["update_candidate"] = "update_candidate"
    tenant_independent: Literal[False] = False
    resource_ref: Ordinal
    tenant_ref: Ordinal
    epoch_ref: Ordinal
    base_version_ref: Ordinal
    outcome_ref: Ordinal
    authoritative_ref: Ordinal
    exclusive: tuple[Label, Label]


class ConflictEvidence(SafeModel):
    role: Literal[
        "resource", "tenant", "epoch", "base_version", "outcome", "authoritative"
    ]
    proof: OperandEvidence
    request_message_id: Digest


class TransitionConflict(SafeModel):
    id: Digest
    kind: Literal["conflicting_transition"] = "conflicting_transition"
    confidence: Literal["limited"] = "limited"
    temporal_relation: Literal["unknown"] = "unknown"
    supporting: tuple[ConflictEvidence, ...]


class ConcurrencyAnalysis(SafeModel):
    status: Literal["complete", "partial", "failed"]
    candidates: tuple[TransitionConflict, ...] = ()
    temporal_relation: Literal["unknown"] = "unknown"
    consistent: int = 0
    indeterminate: int = 0
    comparisons: int = 0
    exhausted: tuple[str, ...] = ()
    diagnostic: str | None = None


_ROLES = ("resource", "tenant", "epoch", "base_version", "outcome", "authoritative")
_MAX_EVALUATIONS = 16_000
_MAX_CANDIDATES = 256


def _reserve(source, requests, options, workflow, policy):
    """Reserve this subset's extra work before opening the owning run.

    Comparisons, operand extraction and resolver reads are charged against
    the existing Foundation meters; do not reserve those shared units twice.
    Extra visits/slots/bytes are declared allowances, not CPU/RSS guarantees.
    """
    if type(source) is not ImportResult or type(source.exchanges) is not tuple:
        raise FoundationError("invalid_input")
    n = len(source.exchanges)
    if n > min(options.max_input_exchanges, options.max_events):
        raise FoundationError("input_limit")
    if type(requests) not in (tuple, list):
        raise FoundationError("invalid_config")
    r = len(requests)
    if r > min(options.max_requests, options.coverage.max_requests):
        raise FoundationError("request_limit")
    base = reserve_work(
        source, snapshot(options, workflow, policy, source.run.options), r
    )
    pairs = min(n * max(0, n - 1) // 2, _MAX_EVALUATIONS, options.max_comparisons)
    candidates = min(_MAX_CANDIDATES, pairs, options.max_evidence // 12)
    # Membership scan, intent index, grouping, group guard, and pair visits.
    visits = 4 * n + 2 * pairs
    # Candidate record + twelve evidence references, plus result/diagnostic.
    outputs = 13 * candidates + 2
    work = 256 * (2 * r + 2 * n + visits + outputs + 1)
    for field, extra in (
        ("work_bytes", work),
        ("exchange_visits", visits),
        ("output_slots", outputs),
        ("diagnostic_slots", int(options.max_diagnostics > 0)),
    ):
        if getattr(base, field) + extra > getattr(options.aggregate, "max_" + field):
            raise FoundationError("aggregate_limit")
    return base


def _incomplete(run, reason, *, unknown=1):
    exhausted = tuple(sorted(run.exhausted))
    return ConcurrencyAnalysis(
        status="partial",
        indeterminate=unknown,
        comparisons=run.comparisons,
        exhausted=exhausted,
        diagnostic=reason if run.options.max_diagnostics else None,
    )


def _prepare(rule, workflow, policy, options):
    if type(rule) is not ConflictProfile:
        raise ValueError("invalid_profile")
    rule = ConflictProfile(**dict(rule))
    refs = tuple(getattr(rule, role + "_ref") for role in _ROLES)
    if len(set(refs)) != 6 or rule.exclusive[0] == rule.exclusive[1]:
        raise ValueError("ambiguous_profile")
    _, workflow, policy, scope_id = _prepare_snapshot(
        InvariantProfile(), workflow, policy, max_profile_bytes=options.max_config_bytes
    )
    life = workflow.lifecycle_profile
    if rule.collection not in life.collections or not set(rule.exclusive) <= set(
        life.safe_labels
    ):
        raise ValueError("invalid_domain")
    maps = [policy.mappings[i] for i in refs]
    if maps[0].namespace_ref == maps[1].namespace_ref:
        raise ValueError("invalid_namespace")
    for i, m in enumerate(maps):
        fields = (
            life.resource_fields
            if i == 0
            else life.tenant_fields
            if i == 1
            else life.state_fields
        )
        usage = "resource_identity_comparison" if i < 2 else "state_comparison"
        if m.kind != "response_json_member" or m.usage != usage or m.name not in fields:
            raise ValueError("invalid_mapping")
    if [m.operand for m in maps[2:]] != ["integer", "integer", "string", "boolean"]:
        raise ValueError("invalid_operand")
    return (
        rule,
        workflow,
        policy,
        refs,
        identity("conflicting-transition-profile-v1", scope_id, rule.model_dump_json()),
    )


def analyze_concurrency(
    import_result, requests, *, rule, profile, policy, options=None
):
    """Inspect one declared pair of exclusive outcomes in a trusted owning run."""
    diag_limit = 64
    try:
        options = validated_options(FoundationOptions() if options is None else options)
        diag_limit = options.max_diagnostics
        rule, profile, policy, refs, semantic = _prepare(rule, profile, policy, options)
        base = _reserve(import_result, requests, options, profile, policy)
        with _own_run(
            import_result, requests, options=options, profile=profile, policy=policy
        ) as run:
            if not run.bundle:
                return ConcurrencyAnalysis(
                    status=run.status,
                    exhausted=tuple(sorted(run.exhausted)),
                    diagnostic="foundation_unavailable"
                    if options.max_diagnostics
                    else None,
                )
            if (
                run.bundle.config.profile != profile
                or run.bundle.config.policy != policy
                or run.bundle.config.options != options
                or run.manifest is None
                or run.manifest.reservation != base
            ):
                raise ValueError("dependency_mismatch")
            if run.status == "failed":
                return ConcurrencyAnalysis(
                    status="failed",
                    diagnostic="foundation_unavailable"
                    if options.max_diagnostics
                    else None,
                )
            # Same positive membership check as Stage C; its only partial
            # exception is isolated native unknown_interval diagnostics.
            # This rule never uses exporter order or interval arithmetic.
            if not _membership_complete(run) or (
                run.status == "partial"
                and (
                    not run.diagnostics
                    or any(d.code != "upstream_partial" for d in run.diagnostics)
                )
            ):
                return _incomplete(run, "incomplete_observation_set")
            return _evaluate(run, rule, refs, semantic)
    except FoundationError as exc:
        reason = exc.args[0]
        exhausted = {
            "aggregate_limit": "aggregate",
            "input_limit": "input",
            "request_limit": "requests",
            "config_limit": "config",
        }.get(reason)
        if exhausted:
            return ConcurrencyAnalysis(
                status="partial",
                indeterminate=1,
                exhausted=(exhausted,),
                diagnostic=reason if diag_limit else None,
            )
        return ConcurrencyAnalysis(
            status="failed",
            diagnostic="invalid_config_or_dependency" if diag_limit else None,
        )
    except (
        ValueError,
        TypeError,
        IndexError,
        KeyError,
        AttributeError,
        OverflowError,
        RecursionError,
    ):
        return ConcurrencyAnalysis(
            status="failed",
            diagnostic="invalid_config_or_dependency" if diag_limit else None,
        )


def _evaluate(run, rule, refs, semantic):
    index = observed.build_index(run)
    proofs = {o.request_slot: o.evidence for o in run.outcomes if o.evidence}
    groups = defaultdict(list)
    candidates = []
    consistent = unknown = 0
    used = len(proofs)
    evaluations = 0
    exhausted = set(run.exhausted)
    membership_unknown = 0
    for occurrence, (_, event) in run.events.items():
        applicability = observed._applicable(run, rule, index, occurrence)
        if applicability is not None:
            if applicability[0] != "not_applicable":
                membership_unknown += 1
            continue
        key = (
            event.origin_scope_id,
            event.tenant_scope_id,
            run.resources[occurrence][1].group_id,
        )
        slots = tuple(
            observed._slot(run, index, occurrence, ref, typ)
            for ref, typ in zip(
                refs, (None, None, "integer", "integer", "enum", "boolean"), strict=True
            )
        )
        groups[key].append((occurrence, slots))
    # A missing scope can belong to any group. Never silently exclude a
    # potentially relevant member, even if a different pair is fully covered.
    if membership_unknown:
        return _incomplete(run, "group_membership_unknown", unknown=membership_unknown)
    try:
        for group in groups.values():
            if any(
                None in slots or observed._value(run, slots[-1]) is not True
                for _, slots in group
            ):
                unknown += 1
                continue
            group_start = len(candidates)
            group_consistent = consistent
            group_used = used
            for (a, x), (b, y) in combinations(group, 2):
                if evaluations >= _MAX_EVALUATIONS:
                    exhausted.add("evaluations")
                    raise FoundationError("publication_limit")
                evaluations += 1
                if not run._charge_comparison():
                    raise FoundationError("comparison_limit")
                if (
                    run.events[a][1].response_message_id
                    == run.events[b][1].response_message_id
                ):
                    unknown += 1
                    del candidates[group_start:]
                    consistent, used = group_consistent, group_used
                    break
                reason = run._scope(run.slot_keys[x[4]], run.slot_keys[y[4]])
                if reason == "comparison_limit":
                    raise FoundationError(reason)
                if reason:
                    unknown += 1
                    del candidates[group_start:]
                    consistent, used = group_consistent, group_used
                    break
                if not all(
                    observed._compare(
                        run, observed._value(run, x[i]), observed._value(run, y[i])
                    )
                    for i in (2, 3)
                ):
                    continue
                pair = (observed._value(run, x[4]), observed._value(run, y[4]))
                if not observed._membership(
                    run, pair, (rule.exclusive, rule.exclusive[::-1])
                ):
                    consistent += 1
                    continue
                if (
                    len(candidates) >= _MAX_CANDIDATES
                    or used + 12 > run.options.max_evidence
                ):
                    exhausted.add(
                        "candidates"
                        if len(candidates) >= _MAX_CANDIDATES
                        else "evidence"
                    )
                    raise FoundationError("publication_limit")
                support = tuple(
                    ConflictEvidence(
                        role=role,
                        proof=proofs[slot],
                        request_message_id=run.events[occ][1].request_message_id,
                    )
                    for occ, slots in sorted(((a, x), (b, y)))
                    for role, slot in zip(_ROLES, slots, strict=True)
                )
                cid = identity(
                    "conflicting-transition-v1",
                    semantic,
                    *(
                        identity(
                            e.role,
                            e.proof.binding.locator.message_id,
                            e.proof.binding.locator.occurrence_id,
                            e.proof.binding.locator.ordinal,
                            e.proof.binding.mapping_ref,
                        )
                        for e in support
                    ),
                )
                candidates.append(TransitionConflict(id=cid, supporting=support))
                used += 12
    except FoundationError as exc:
        if str(exc) not in ("comparison_limit", "publication_limit"):
            raise
        unknown += 1
        # The remaining relevant comparisons were not evaluated. For this
        # small MVP subset, suppress all pending results rather than publish
        # an incompletely reviewed group.
        candidates.clear()
        consistent = 0
    exhausted.update(run.exhausted)
    return ConcurrencyAnalysis(
        status="partial"
        if exhausted or unknown or run.status == "partial"
        else "complete",
        candidates=tuple(candidates),
        consistent=consistent,
        indeterminate=unknown,
        comparisons=run.comparisons,
        exhausted=tuple(sorted(exhausted)),
    )
