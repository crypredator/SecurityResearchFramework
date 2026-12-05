"""Private final-effect premises for Stage C.

A pair-level potential duplicate is deliberately not a public candidate.
The owning evaluator must resolve known counterevidence across the group
and reserve the entire public evidence chain before candidate publication.
"""

from dataclasses import dataclass

from ._foundation_config import FoundationError
from ._idempotency_attempts import _Attempt, _equal, _is_true, compare_retry
from ._invariant_rules import _slot, _value


@dataclass(frozen=True, repr=False)
class _FinalEffect:
    attempt: _Attempt
    roles: tuple[tuple[str, int], ...]
    effect_slot: int
    count_slot: int | None
    completeness_slot: int | None


@dataclass(frozen=True, repr=False)
class _EffectAssessment:
    decision: str
    reason: str
    effect: _FinalEffect | None = None


def prepare_final_effect(run, profile, index, attempt):
    """Establish explicit final business-record authority and linkage."""
    try:
        return _prepare_final_effect(run, profile, index, attempt)
    except FoundationError as exc:
        if exc.args == ("comparison_limit",):
            return _EffectAssessment("indeterminate", "comparison_limit")
        raise


def _prepare_final_effect(run, profile, index, attempt):
    if (
        run.closed
        or run.bundle is None
        or run.status == "failed"
        or type(attempt) is not _Attempt
        or attempt.owner is not run
        or attempt.profile is not profile
        or attempt.membership != "inside"
    ):
        return _EffectAssessment("indeterminate", "unknown_attempt")
    occurrence = attempt.occurrence_id
    event = run.events[occurrence][1]
    row = run.resolver.rows[occurrence]
    response = next((m for m in row.messages if m.core.position == 1), None)
    if (
        response is None
        or response.core.id != event.response_message_id
        or response.core.id not in run.resolver.checked
        or type(response.status) is not int
        or not 200 <= response.status < 300
        or response.status == 202
    ):
        return _EffectAssessment("indeterminate", "nonfinal_response")
    roles = (
        ("effect", profile.effect_ref),
        ("terminal_status", profile.final_status_ref),
        ("canonical", profile.canonical_ref),
        ("reversal", profile.reversal_ref),
    )
    if profile.count_ref is not None:
        roles += (
            ("effect_count", profile.count_ref),
            ("window_complete", profile.completeness_ref),
        )
    slots = {role: _slot(run, index, occurrence, ref) for role, ref in roles}
    if any(slot is None for slot in slots.values()):
        return _EffectAssessment("indeterminate", "missing_final_evidence")
    if not run._charge_comparison():
        return _EffectAssessment("indeterminate", "comparison_limit")
    terminal = run.values[run.slot_keys[slots["terminal_status"]]]
    if terminal.semantic_type != "enum" or terminal.value != profile.terminal_status:
        return _EffectAssessment("indeterminate", "nonfinal_effect")
    if not _is_true(run, slots["canonical"]):
        return _EffectAssessment("indeterminate", "canonical_identity_unknown")
    if _is_true(run, slots["reversal"]):
        return _EffectAssessment("not_applicable", "reversal_observed")
    # Positive boolean false is required; unknown was excluded by coverage.
    if _value(run, slots["reversal"]) is not False:
        return _EffectAssessment("indeterminate", "reversal_unknown")
    if profile.count_ref is not None and _is_true(run, slots["window_complete"]):
        if not run._charge_comparison():
            return _EffectAssessment("indeterminate", "comparison_limit")
        if _value(run, slots["effect_count"]) < 1:
            return _EffectAssessment("indeterminate", "window_count_conflict")
    final = _FinalEffect(
        attempt=attempt,
        roles=attempt.roles + tuple(slots.items()),
        effect_slot=slots["effect"],
        count_slot=slots.get("effect_count"),
        completeness_slot=slots.get("window_complete"),
    )
    return _EffectAssessment("ready", "final_effect_observed", final)


def _complete_count(run, effect):
    if effect.count_slot is None or effect.completeness_slot is None:
        return None
    if not _is_true(run, effect.completeness_slot):
        return None
    return _value(run, effect.count_slot)


def compare_effects(run, left, right):
    """Evaluate one eligible pair, without claiming group completeness.

    The returned potential_duplicate still requires group-wide evaluation
    of known contradictory window counts and atomic evidence reservation.
    """
    if (
        run.closed
        or run.bundle is None
        or run.status == "failed"
        or type(left) is not _FinalEffect
        or type(right) is not _FinalEffect
        or left.attempt.owner is not run
        or right.attempt.owner is not run
    ):
        return "indeterminate", "closed_context"
    verdict, reason = compare_retry(run, left.attempt, right.attempt)
    if verdict != "compatible":
        return verdict, reason
    try:
        same = _equal(run, left.effect_slot, right.effect_slot)
        if same is None:
            return "indeterminate", "type_mismatch"
        counts = tuple(
            c
            for c in (_complete_count(run, left), _complete_count(run, right))
            if c is not None
        )
        if not run._charge_comparison():
            return "indeterminate", "comparison_limit"
        if len(set(counts)) > 1 or any(c < (1 if same else 2) for c in counts):
            return "indeterminate", "window_count_conflict"
        if same:
            if any(c > 1 for c in counts):
                return "indeterminate", "additional_effect_identity_unknown"
            return "consistent_with_observations", "same_canonical_effect"
        return "potential_duplicate", "different_final_effects"
    except FoundationError as exc:
        if exc.args == ("comparison_limit",):
            return "indeterminate", "comparison_limit"
        raise


@dataclass(frozen=True, repr=False)
class _WindowGroup:
    decision: str
    reason: str
    pairs: tuple[tuple[int, int], ...] = ()


def _typed_key(run, slot):
    if not run._charge_comparison():
        raise FoundationError("comparison_limit")
    typed = run.values[run.slot_keys[slot]]
    # Private in-memory index only; no digest or public value projection.
    return (type(typed.value), typed.semantic_type, typed.value)


def plan_window_group(run, assessments, *, max_members, remaining_evaluations):
    """Check all supplied members before planning bounded representative pairs.

    The caller must establish that the group includes all relevant observed
    attempts and mark unresolved membership/truncation before invoking this
    function. This function never asserts capture or application completeness.
    """
    if run.closed or run.bundle is None or run.status == "failed":
        return _WindowGroup("indeterminate", "closed_context")
    if (
        type(assessments) is not tuple
        or type(max_members) is not int
        or not 0 <= max_members <= 512
        or type(remaining_evaluations) is not int
        or not 0 <= remaining_evaluations <= 100_000
    ):
        return _WindowGroup("indeterminate", "invalid_config")
    if len(assessments) > max_members:
        return _WindowGroup("indeterminate", "group_members_limit")
    if len(assessments) < 2:
        return _WindowGroup("indeterminate", "missing_retry")
    if len(assessments) - 1 > remaining_evaluations:
        return _WindowGroup("indeterminate", "evaluation_limit")
    # Do not silently drop nonfinal or unresolved members of the group.
    if any(
        type(a) is not _EffectAssessment
        or a.decision != "ready"
        or type(a.effect) is not _FinalEffect
        for a in assessments
    ):
        return _WindowGroup("indeterminate", "group_final_evidence_unknown")
    first = assessments[0].effect
    if first.attempt.owner is not run:
        return _WindowGroup("indeterminate", "closed_context")
    try:
        attempts = set()
        representatives = {}
        pairs = []
        complete_count = None
        for position, assessment in enumerate(assessments):
            effect = assessment.effect
            if (
                effect.attempt.owner is not run
                or effect.attempt.profile is not first.attempt.profile
            ):
                return _WindowGroup("indeterminate", "closed_context")
            if position:
                verdict, reason = compare_retry(run, first.attempt, effect.attempt)
                if verdict != "compatible":
                    return _WindowGroup("indeterminate", reason)
            attempt_key = _typed_key(run, effect.attempt.attempt_slot)
            if attempt_key in attempts:
                return _WindowGroup("indeterminate", "attempt_not_distinct")
            attempts.add(attempt_key)
            effect_key = _typed_key(run, effect.effect_slot)
            rep = representatives.get(effect_key)
            if rep is None:
                representatives[effect_key] = position
                if position:
                    pairs.append((0, position))
            else:
                pairs.append((rep, position))
            count = _complete_count(run, effect)
            if count is not None:
                if not run._charge_comparison():
                    return _WindowGroup("indeterminate", "comparison_limit")
                if complete_count is not None and count != complete_count:
                    return _WindowGroup("indeterminate", "window_count_conflict")
                complete_count = count
        if complete_count is not None:
            if not run._charge_comparison():
                return _WindowGroup("indeterminate", "comparison_limit")
            if complete_count < len(representatives):
                return _WindowGroup("indeterminate", "window_count_conflict")
        return _WindowGroup("ready", "compatible_window_group", tuple(pairs))
    except FoundationError as exc:
        if exc.args == ("comparison_limit",):
            return _WindowGroup("indeterminate", "comparison_limit")
        raise
