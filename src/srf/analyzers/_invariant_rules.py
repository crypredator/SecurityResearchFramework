"""Private Stage B evaluator. Operands exist only inside an owning Foundation run."""

from collections import defaultdict

from srf.core.models import identity

from ._foundation_config import FoundationError
from ._invariant_profiles import (
    AllowedTransition,
    ForbiddenTransition,
    MonotonicConstraint,
)
from .business_logic import METHODS, PUBLIC_WORDS, OperationIntentCandidate


def build_index(run):
    slots = {}
    # An ambiguous declaration must not be resolved by selecting whichever
    # of its competing requests happened to receive coverage.
    for slot, req in enumerate(run.requests):
        key = (req.locator.occurrence_id, req.mapping_ref)
        if key in slots:
            previous = slots[key]
            if previous is None or run.requests[previous] != req:
                slots[key] = None
        else:
            slots[key] = slot
    intents = {}
    life = run.bundle.config.profile.lifecycle_profile
    native_intents = run.bundle.business.intents
    if (
        type(native_intents) is not tuple
        or len(native_intents) > run.bundle.config.business.max_exchanges
    ):
        raise FoundationError("dependency_mismatch")
    for intent in native_intents:
        if (
            type(intent) is not OperationIntentCandidate
            or intent.basis != "request_method"
        ):
            raise FoundationError("dependency_mismatch")
        item = run.events.get(intent.occurrence_id)
        if item is None:
            continue
        event = item[1]
        row = run.resolver.rows[event.occurrence_id]
        message = next((m for m in row.messages if m.core.position == 0), None)
        expected = identity(
            "business-logic-14.1-v1",
            life.profile_id,
            life.version,
            "intent",
            event.occurrence_id,
            event.request_message_id,
        )
        if (
            message is None
            or intent.occurrence_id in intents
            or intent.id != event.intent_id
            or intent.id != expected
            or intent.message_id != event.request_message_id
            or intent.selector != message.selector + "/method"
            or intent.intent != METHODS.get(message.method, "unknown")
        ):
            raise FoundationError("dependency_mismatch")
        intents[intent.occurrence_id] = intent.intent
    return slots, intents


def _slot(run, index, occurrence, ref, expected=None):
    if ref is None:
        return None
    slot = index[0].get((occurrence, ref))
    if slot is None or slot not in run.slot_keys:
        return None
    value = run.values[run.slot_keys[slot]]
    if expected is not None and value.semantic_type != expected:
        return None
    return slot


def _value(run, slot):
    return run.values[run.slot_keys[slot]].value


def _scope_slots(run, rule, index, occurrence):
    resource = _slot(run, index, occurrence, rule.resource_ref)
    tenant = _slot(run, index, occurrence, rule.tenant_ref)
    if resource is None or tenant is None:
        return None
    if run.resource_keys.get(occurrence) != {
        rule.resource_ref: run.slot_keys[resource]
    } or run.tenant_keys.get(occurrence) != {rule.tenant_ref: run.slot_keys[tenant]}:
        return None
    # A workflow tenant claim and a lifecycle resource partition must
    # refer to the same observed tenant member. A header/form claim can
    # disagree with a route or body tenant; independent equality groups
    # do not prove that these roles agree. Stage B deliberately abstains
    # on those unsupported joins rather than inspecting raw URL values.
    req = run.slot_keys[tenant]
    loc = req.locator
    mapping = run.policy.mappings[req.mapping_ref]
    life = run.bundle.config.profile.lifecycle_profile
    native = run.resources.get(occurrence)
    if (
        native is None
        or loc.kind != "response_json_member"
        or mapping.name not in life.tenant_fields
    ):
        return None
    base = f"/log/entries/{run.resolver.position(loc)}/response/content/text"
    suffix = (
        "#/" + mapping.name
        if mapping.name in PUBLIC_WORDS
        else f"@member/{loc.ordinal}"
    )
    if (
        sum(
            ref.message_id == loc.message_id
            and ref.occurrence_id == occurrence
            and ref.selector == base + suffix
            for ref in native[1].inputs
        )
        != 1
    ):
        return None
    return resource, tenant


def _applicable(run, rule, index, occurrence):
    event = run.events[occurrence][1]
    intent = index[1].get(occurrence)
    if intent is None or intent == "unknown":
        return "indeterminate", "unknown_operation"
    if event.request_message_id not in run.resolver.checked:
        return "indeterminate", "unknown_scope"
    if intent != rule.operation:
        return "not_applicable", "different_operation"
    item = run.resources.get(occurrence)
    if item is None or event.origin_scope_id is None:
        return "indeterminate", "unknown_scope"
    resource = item[1]
    if resource.collection != rule.collection:
        return "not_applicable", "different_collection"
    if event.tenant_scope_status == "conflict":
        return "indeterminate", "unknown_scope"
    if run.profile.tenant_policy == "tenant_not_applicable" and (
        resource.tenant_known or run.tenant_refs.get(occurrence)
    ):
        return "indeterminate", "unknown_scope"
    if not rule.tenant_independent:
        if (
            event.tenant_scope_status != "known"
            or event.tenant_scope_basis != "observed"
            or event.tenant_scope_id is None
            or resource.group_id is None
            or _scope_slots(run, rule, index, occurrence) is None
        ):
            return "indeterminate", "unknown_scope"
    return None


def _result(verdict, reason, roles=()):
    return verdict, reason, roles


def _compare(run, a, b):
    # Used only with operands of an already checked type or closed constants.
    if not run._charge_comparison():
        raise FoundationError("comparison_limit")
    return type(a) is type(b) and a == b


def _membership(run, pair, pairs):
    for left, right in pairs:
        if _compare(run, pair[0], left) and _compare(run, pair[1], right):
            return True
    return False


def _guard(run, index, occurrence, ref):
    slot = _slot(run, index, occurrence, ref, "boolean")
    if slot is None:
        return None, None
    return slot, _compare(run, _value(run, slot), True)


def _single(run, rule, occurrence, index):
    scope = _applicable(run, rule, index, occurrence)
    if scope is not None:
        return _result(*scope)
    roles = []
    if not rule.tenant_independent:
        resource, tenant = _scope_slots(run, rule, index, occurrence)
        roles.extend((("resource", resource), ("tenant", tenant)))
    if isinstance(rule, (AllowedTransition, ForbiddenTransition)):
        if rule.record_basis != "explicit_transition_record":
            return _result("indeterminate", "unknown_immediacy")
        before = _slot(run, index, occurrence, rule.before_ref, "enum")
        after = _slot(run, index, occurrence, rule.after_ref, "enum")
        if before is None or after is None:
            return _result("indeterminate", "missing_operand")
        roles.extend((("before", before), ("after", after)))
        if rule.intermediate_ref is not None:
            slot, flag = _guard(run, index, occurrence, rule.intermediate_ref)
            if flag is None:
                return _result("indeterminate", "unknown_immediacy")
            roles.append(("intermediate", slot))
            if flag:
                return _result("not_applicable", "intermediate_observed", tuple(roles))
        if rule.projection_ref is not None:
            slot, flag = _guard(run, index, occurrence, rule.projection_ref)
            if flag is None:
                return _result("indeterminate", "unknown_projection")
            roles.append(("projection", slot))
            if not flag:
                return _result("not_applicable", "different_projection", tuple(roles))
        member = _membership(run, (_value(run, before), _value(run, after)), rule.pairs)
        if isinstance(rule, AllowedTransition):
            violates = not member
        else:
            violates = member
            if violates and rule.exception_ref is not None:
                slot, flag = _guard(run, index, occurrence, rule.exception_ref)
                if flag is None:
                    return _result("indeterminate", "unknown_exception")
                roles.append(("exception", slot))
                if flag:
                    return _result(
                        "consistent_with_observations",
                        "exception_applies",
                        tuple(roles),
                    )
    else:
        if rule.record_basis != "same_response_projection":
            return _result("indeterminate", "unknown_projection")
        left = _slot(run, index, occurrence, rule.left_ref, rule.value_type)
        right = _slot(run, index, occurrence, rule.right_ref, rule.value_type)
        if left is None or right is None:
            return _result("indeterminate", "missing_operand")
        roles.extend((("left", left), ("right", right)))
        if rule.projection_ref is not None:
            slot, flag = _guard(run, index, occurrence, rule.projection_ref)
            if flag is None:
                return _result("indeterminate", "unknown_projection")
            roles.append(("projection", slot))
            if not flag:
                return _result("not_applicable", "different_projection", tuple(roles))
        a, b = _value(run, left), _value(run, right)
        if type(a) is not type(b):
            return _result("indeterminate", "type_mismatch")
        violates = not (
            _compare(run, a, b)
            if rule.relation == "equal"
            else _membership(run, (a, b), rule.pairs)
        )
    return (
        _result("candidate", "observed_deviation", tuple(roles))
        if violates
        else _result(
            "consistent_with_observations", "observed_consistency", tuple(roles)
        )
    )


def work_items(run, rule, index):
    """Bounded adjacent pairs in authoritative sequence, never all pairs.

    Group membership is native and validated. A group with unavailable order
    or duplicate order positions is not silently filtered into a valid series.
    """
    if not isinstance(rule, MonotonicConstraint):
        for occurrence in run.events:
            yield (occurrence, None, None)
        return
    groups = defaultdict(list)
    for occurrence in run.events:
        scope = _applicable(run, rule, index, occurrence)
        if scope is not None:
            yield (occurrence, None, scope)
            continue
        event = run.events[occurrence][1]
        resource = run.resources[occurrence][1]
        groups[
            (event.origin_scope_id, event.tenant_scope_id, resource.group_id)
        ].append(occurrence)
    for group in groups.values():
        if (
            rule.order_basis != "authoritative_sequence"
            or rule.scale == "unknown"
            or rule.projection_ref is None
        ):
            yield (group[0], None, ("indeterminate", "unknown_order"))
            continue
        order_slots = [_slot(run, index, o, rule.order_ref, "integer") for o in group]
        epoch_slots = [_slot(run, index, o, rule.epoch_ref) for o in group]
        if any(s is None for s in order_slots + epoch_slots):
            yield (group[0], None, ("indeterminate", "unknown_order"))
            continue
        # Reserve a conservative comparison bound before sorting. The
        # implementation does not claim exhaustive evaluation of all pairs.
        units = len(group) * max(1, len(group).bit_length()) * 2
        if units > run.options.max_comparisons - run.comparisons:
            run.exhausted.add("comparisons")
            run.status = "partial"
            yield (group[0], None, ("indeterminate", "comparison_limit"))
            return
        run.comparisons += units
        epochs = defaultdict(list)
        for order, epoch, occurrence in zip(
            order_slots, epoch_slots, group, strict=True
        ):
            # Private, covered typed epoch keys never enter public identity.
            value = _value(run, epoch)
            epochs[(type(value), value)].append((order, occurrence))
        representatives = []
        for members in epochs.values():
            representatives.append(members[0][1])
            ordered = sorted(members, key=lambda p: _value(run, p[0]))
            if len({_value(run, s) for s, _ in ordered}) != len(ordered):
                yield (members[0][1], None, ("indeterminate", "ambiguous_order"))
                continue
            if len(ordered) == 1 and len(epochs) == 1:
                yield (members[0][1], None, ("indeterminate", "missing_operand"))
            for (_, a), (_, b) in zip(ordered, ordered[1:]):
                yield (a, b, None)
        # Compare representatives only to report a proven different epoch.
        # Neither HAR order nor a reset sequence number orders epochs.
        for a, b in zip(representatives, representatives[1:]):
            yield (a, b, None)


def _rank(run, value, labels):
    for i, label in enumerate(labels):
        if _compare(run, value, label):
            return i
    return None


def _monotonic(run, rule, a, b, index):
    roles = []
    slots = []
    for occurrence, suffix in ((a, "earlier"), (b, "later")):
        scope = _scope_slots(run, rule, index, occurrence)
        if scope is None:
            return _result("indeterminate", "unknown_scope")
        resource, tenant = scope
        value = _slot(run, index, occurrence, rule.value_ref, rule.value_type)
        order = _slot(run, index, occurrence, rule.order_ref, "integer")
        epoch = _slot(run, index, occurrence, rule.epoch_ref)
        projection, flag = _guard(run, index, occurrence, rule.projection_ref)
        if value is None or order is None or epoch is None:
            return _result("indeterminate", "missing_operand")
        if flag is None:
            return _result("indeterminate", "unknown_projection")
        if not flag:
            return _result("indeterminate", "different_projection")
        roles.extend(
            (f"{role}_{suffix}", slot)
            for role, slot in (
                ("value", value),
                ("order", order),
                ("epoch", epoch),
                ("resource", resource),
                ("tenant", tenant),
                ("projection", projection),
            )
        )
        slots.append((value, order, epoch))
    x, y = slots
    # Native scope includes exact separately cleared tenant/resource equality.
    reason = run._scope(run.slot_keys[x[0]], run.slot_keys[y[0]])
    if reason is not None:
        return _result("indeterminate", reason)
    if not _compare(run, _value(run, x[2]), _value(run, y[2])):
        # Cross-epoch representatives have no declared ordering. Do not
        # describe them as earlier/later just because of enumeration order.
        neutral = tuple(
            (role.replace("_earlier", "_left").replace("_later", "_right"), slot)
            for role, slot in roles
            if role.startswith(("epoch_", "resource_", "tenant_", "projection_"))
        )
        return _result("not_applicable", "different_epoch", neutral)
    if not run._charge_comparison():
        return _result("indeterminate", "comparison_limit")
    if not _value(run, x[1]) < _value(run, y[1]):
        return _result("indeterminate", "unknown_order")
    left, right = _value(run, x[0]), _value(run, y[0])
    if rule.value_type == "enum":
        left, right = (
            _rank(run, left, rule.enum_order),
            _rank(run, right, rule.enum_order),
        )
        if left is None or right is None:
            return _result("indeterminate", "unknown_enum_order")
    if not run._charge_comparison():
        return _result("indeterminate", "comparison_limit")
    valid = (
        left <= right
        if rule.direction == "increasing" and rule.allow_equal
        else left < right
        if rule.direction == "increasing"
        else left >= right
        if rule.allow_equal
        else left > right
    )
    return (
        _result("consistent_with_observations", "observed_consistency", tuple(roles))
        if valid
        else _result("candidate", "observed_deviation", tuple(roles))
    )


def evaluate(run, rule, item, index):
    a, b, preset = item
    if preset is not None:
        return _result(*preset)
    try:
        if isinstance(rule, MonotonicConstraint):
            if b is None:
                return _result("indeterminate", "unknown_order")
            return _monotonic(run, rule, a, b, index)
        return _single(run, rule, a, index)
    except FoundationError as exc:
        if exc.args[0] == "comparison_limit":
            return _result("indeterminate", "comparison_limit")
        raise
