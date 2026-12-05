"""Private Stage C retry and window premises within one owning Foundation run.

No public candidates, independent coverage, raw value serialization or backend
execution claims. Native route parsing is reused for a closed structural tag.
"""

from dataclasses import dataclass

from ._coverage_sources import SourceError
from ._foundation_config import FoundationError
from ._idempotency_profiles import classify_window
from ._invariant_rules import _scope_slots, _slot, _value
from .business_logic import METHODS, _route


@dataclass(frozen=True, repr=False)
class _Attempt:
    owner: object
    profile: object
    occurrence_id: str
    scope: tuple[str, str, str]
    roles: tuple[tuple[str, int], ...]
    key_slot: int
    retry_slots: tuple[int, ...]
    attempt_slot: int
    window_slot: int
    start_slot: int
    clock_slot: int
    membership: str


@dataclass(frozen=True, repr=False)
class _Assessment:
    decision: str
    reason: str
    attempt: _Attempt | None = None


def _equal(run, left, right):
    a = run.values[run.slot_keys[left]]
    b = run.values[run.slot_keys[right]]
    if a.semantic_type != b.semantic_type or type(a.value) is not type(b.value):
        return None
    if not run._charge_comparison():
        raise FoundationError("comparison_limit")
    return a.value == b.value


def _is_true(run, slot):
    if not run._charge_comparison():
        raise FoundationError("comparison_limit")
    return _value(run, slot) is True


def _route_shape(run, request):
    """Project only a native route's supported shape, never its raw identities.

    Query/fragment and ambiguous URL syntax are out of scope. The previous
    resource analyzer establishes route/body identity equality separately.
    """
    url = request.url
    limit = run.bundle.config.business.max_url_bytes
    if type(url) is not str or not url or len(url) > limit:
        return None
    try:
        # Charge before the additional native route pass, including scanning.
        run.meter.charge("source_bytes", 4 * len(url))
        if (
            "?" in url
            or "#" in url
            or "\\" in url
            or any(ord(ch) <= 32 or ord(ch) == 127 or ch.isspace() for ch in url)
        ):
            return None
        parsed = _route(url, run.profile.lifecycle_profile, limit)
    except (ValueError, SourceError):
        return None
    if parsed is None:
        return None
    _, collection, tenant, resource = parsed
    # Return only the closed collection and a structural tag, not operands.
    if resource is None:
        return collection, "tenant_collection" if tenant is not None else "collection"
    return collection, "tenant_item" if tenant is not None else "item"


def prepare_attempt(run, profile, index, occurrence):
    """Collect all C2 premises, or abstain before cross-attempt evaluation."""
    try:
        return _prepare_attempt(run, profile, index, occurrence)
    except FoundationError as exc:
        if exc.args == ("comparison_limit",):
            return _Assessment("indeterminate", "comparison_limit")
        raise


def _prepare_attempt(run, profile, index, occurrence):
    if run.closed or run.bundle is None or run.status == "failed":
        return _Assessment("indeterminate", "closed_context")
    event_item = run.events.get(occurrence)
    if event_item is None:
        return _Assessment("indeterminate", "missing_observation")
    event = event_item[1]
    row = run.resolver.rows.get(occurrence)
    if row is None:
        return _Assessment("indeterminate", "missing_observation")
    request = next((m for m in row.messages if m.core.position == 0), None)
    if (
        request is None
        or request.core.id != event.request_message_id
        or request.core.id not in run.resolver.checked
        or index[1].get(occurrence) not in METHODS.values()
    ):
        return _Assessment("indeterminate", "unknown_operation")
    if request.method != profile.method:
        return _Assessment("not_applicable", "different_method")
    shape = _route_shape(run, request)
    if shape is None:
        return _Assessment("indeterminate", "unknown_route")
    if shape != (profile.collection, profile.route_shape):
        return _Assessment("not_applicable", "different_route")
    resource = run.resources.get(occurrence)
    if (
        resource is None
        or resource[1].collection != profile.collection
        or resource[1].group_id is None
        or not resource[1].tenant_known
        or event.tenant_scope_status != "known"
        or event.tenant_scope_basis != "observed"
        or event.tenant_scope_id is None
        or event.origin_scope_id is None
        or event.response_message_id not in run.resolver.checked
    ):
        return _Assessment("indeterminate", "unknown_scope")
    scope = _scope_slots(run, profile, index, occurrence)
    if scope is None:
        return _Assessment("indeterminate", "unknown_scope")
    key = _slot(run, index, occurrence, profile.key_ref)
    if key is None:
        return _Assessment("indeterminate", "key_unavailable")
    retry = tuple(
        _slot(run, index, occurrence, ref) for ref in sorted(profile.request_refs)
    )
    refs = (
        ("attempt", profile.attempt_ref),
        ("attempt_echo", profile.effect_attempt_ref),
        ("window", profile.window_ref),
        ("window_start", profile.start_ref),
        ("admission", profile.admission_ref),
        ("clock", profile.clock_ref),
        ("authority", profile.authority_ref),
    )
    slots = {role: _slot(run, index, occurrence, ref) for role, ref in refs}
    if any(slot is None for slot in (*retry, *slots.values())):
        return _Assessment("indeterminate", "missing_operand")
    if _equal(run, slots["attempt"], slots["attempt_echo"]) is not True:
        return _Assessment("indeterminate", "request_effect_link_unknown")
    if not _is_true(run, slots["authority"]):
        return _Assessment("indeterminate", "authority_unknown")
    if not run._charge_comparison():
        return _Assessment("indeterminate", "comparison_limit")
    membership = classify_window(
        _value(run, slots["window_start"]),
        _value(run, slots["admission"]),
        profile.ttl_ms,
        profile.start_uncertainty_ms,
        profile.admission_uncertainty_ms,
    )
    roles = (("resource", scope[0]), ("tenant", scope[1]), ("key", key))
    roles += tuple(("retry_field", slot) for slot in retry) + tuple(slots.items())
    attempt = _Attempt(
        owner=run,
        profile=profile,
        occurrence_id=occurrence,
        scope=(event.origin_scope_id, event.tenant_scope_id, resource[1].group_id),
        roles=roles,
        key_slot=key,
        retry_slots=retry,
        attempt_slot=slots["attempt"],
        window_slot=slots["window"],
        start_slot=slots["window_start"],
        clock_slot=slots["clock"],
        membership=membership,
    )
    if membership == "indeterminate":
        return _Assessment("indeterminate", "unknown_window", attempt)
    if membership == "outside":
        return _Assessment("not_applicable", "outside_window", attempt)
    return _Assessment("ready", "compatible_attempt", attempt)


def compare_retry(run, left, right):
    """Confirm compatible distinct attempts; not a final-effect verdict."""
    if run.closed or run.bundle is None or run.status == "failed":
        return "indeterminate", "closed_context"
    if (
        type(left) is not _Attempt
        or type(right) is not _Attempt
        or left.owner is not run
        or right.owner is not run
        or left.profile is not right.profile
        or left.occurrence_id == right.occurrence_id
        or left.scope != right.scope
    ):
        return "indeterminate", "unknown_scope"
    try:
        if not run._charge_comparison():
            return "indeterminate", "comparison_limit"
        reason = run._scope(run.slot_keys[left.key_slot], run.slot_keys[right.key_slot])
        if reason is not None:
            return "indeterminate", reason
        same_key = _equal(run, left.key_slot, right.key_slot)
        if same_key is None:
            return "indeterminate", "type_mismatch"
        if not same_key:
            return "not_applicable", "different_key"
        if len(left.retry_slots) != len(right.retry_slots):
            return "indeterminate", "missing_operand"
        for a, b in zip(left.retry_slots, right.retry_slots, strict=True):
            equal = _equal(run, a, b)
            if equal is None:
                return "indeterminate", "type_mismatch"
            if not equal:
                return "not_applicable", "different_request_semantics"
        distinct = _equal(run, left.attempt_slot, right.attempt_slot)
        if distinct is not False:
            return "indeterminate", "attempt_not_distinct"
        if _equal(run, left.clock_slot, right.clock_slot) is not True:
            return "indeterminate", "unknown_clock"
        same_window = _equal(run, left.window_slot, right.window_slot)
        if same_window is None:
            return "indeterminate", "unknown_window"
        if not same_window:
            return "not_applicable", "different_window"
        if _equal(run, left.start_slot, right.start_slot) is not True:
            return "indeterminate", "unknown_window"
        if "indeterminate" in (left.membership, right.membership):
            return "indeterminate", "unknown_window"
        if "outside" in (left.membership, right.membership):
            return "not_applicable", "outside_window"
        if left.membership != right.membership or left.membership != "inside":
            return "indeterminate", "unknown_window"
        return "compatible", "compatible_retry"
    except FoundationError as exc:
        if exc.args == ("comparison_limit",):
            return "indeterminate", "comparison_limit"
        raise
