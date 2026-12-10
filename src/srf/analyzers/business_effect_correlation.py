"""Compare adjacent captured snapshots within exact C1 target groups."""

from collections import Counter, defaultdict
from itertools import pairwise
from typing import get_args

from srf.knowledge.scope_import import AcceptedScope

from .business_effect_context import (
    MAX_ROWS,
    BusinessEffectContext,
    BusinessEffectError,
    BusinessEffectRow,
    Role,
    Snapshot,
)
from .business_effect_models import (
    BusinessEffectEvaluation,
    BusinessEffectReport,
    Outcome,
    Reason,
    effect_evaluation_id,
)

_METHODS = get_args(BusinessEffectRow.model_fields["method"].annotation)
_ROLES = get_args(Role)
_SNAPSHOTS = get_args(Snapshot)
_COUNTS = (
    "scoped_exchanges",
    "excluded_exchanges",
    "unknown_exchanges",
    "unprojected_exchanges",
    "unavailable_snapshots",
    "unknown_intervals",
    "unknown_responses",
)
_AUTHORITY_FLAGS = (
    "backend_effect_verified",
    "resource_identity_verified",
    "causality_verified",
    "authorization_verified",
    "evidence_provenance_verified",
    "finding_created",
    "dispatch_enabled",
)


def _fields(model, cls):
    if type(model) is not cls or model.model_extra is not None:
        raise ValueError
    fields = model.__dict__
    declared = cls.model_fields
    if len(fields) != len(declared) or any(type(key) is not str for key in fields):
        raise ValueError
    if fields.keys() != declared.keys():
        raise ValueError
    return fields


def _check_digest(value: str) -> None:
    # The reconstructed model checks the Digest alphabet.
    if type(value) is not str or len(value) != 64:
        raise ValueError


def _checked_scope(scope: AcceptedScope) -> AcceptedScope:
    fields = _fields(scope, AcceptedScope)
    if scope.analyst_accepted is not True or scope.authorization_verified is not False:
        raise ValueError
    for key in (
        "case_digest",
        "receipt_id",
        "blob_id",
        "snapshot_digest",
        "scope_digest",
    ):
        _check_digest(fields[key])
    return AcceptedScope(**fields)


def _checked_row(row: BusinessEffectRow) -> BusinessEffectRow:
    fields = _fields(row, BusinessEffectRow)
    for key in ("occurrence_id", "request_message_id", "target_group_id"):
        _check_digest(fields[key])
    for optional in (row.response_message_id, row.state_group_id):
        if optional is not None:
            _check_digest(optional)
    for value, allowed in (
        (row.method, _METHODS),
        (row.role, _ROLES),
        (row.snapshot, _SNAPSHOTS),
    ):
        if type(value) is not str or value not in allowed:
            raise ValueError
    if type(row.redirect_observed) is not bool:
        raise ValueError
    status = row.response_status
    if status is not None and (type(status) is not int or not 100 <= status <= 599):
        raise ValueError
    bounds = row.exporter_bounds_us
    if bounds is not None and (
        type(bounds) is not tuple
        or len(bounds) != 2
        or any(type(t) is not int for t in bounds)
    ):
        raise ValueError
    # Applies the original Timestamp range, interval order and role validators.
    return BusinessEffectRow(**fields)


def _checked_context(context: BusinessEffectContext) -> BusinessEffectContext:
    try:
        fields = _fields(context, BusinessEffectContext)
        if type(context.rows) is not tuple or len(context.rows) > MAX_ROWS:
            raise ValueError
        version = context.schema_version
        if type(version) is not str or version != "business-effect-context.v1":
            raise ValueError
        if (
            type(context.import_complete) is not bool
            or type(context.incomplete) is not bool
        ):
            raise ValueError
        if any(fields[key] is not False for key in _AUTHORITY_FLAGS):
            raise ValueError
        for key in _COUNTS:
            count = fields[key]
            if type(count) is not int or not 0 <= count <= MAX_ROWS:
                raise ValueError
        scope = _checked_scope(context.acceptance)
        rows = tuple(_checked_row(row) for row in context.rows)
        return BusinessEffectContext(**(fields | {"acceptance": scope, "rows": rows}))
    except (ValueError, TypeError, KeyError, AttributeError, OverflowError):
        pass
    raise BusinessEffectError("invalid_effect_context")


def _evaluation(
    scope: AcceptedScope,
    operation_id: str,
    reason: Reason,
    *,
    outcome: Outcome = "abstained",
    before_id: str | None = None,
    after_id: str | None = None,
) -> BusinessEffectEvaluation:
    return BusinessEffectEvaluation(
        id=effect_evaluation_id(
            scope, operation_id, before_id, after_id, outcome, reason
        ),
        operation_id=operation_id,
        before_id=before_id,
        after_id=after_id,
        outcome=outcome,
        reason=reason,
    )


def _order_group(rows: list[BusinessEffectRow]) -> Reason | None:
    if any(row.exporter_bounds_us is None for row in rows):
        return "unknown_order"
    # The first key is the (start, end) tuple. Ties still fail the strict
    # interval check, even though the sort itself is deterministic.
    rows.sort(key=lambda row: (row.exporter_bounds_us, row.occurrence_id))
    for left, right in pairwise(rows):
        if left.exporter_bounds_us[1] >= right.exporter_bounds_us[0]:
            return "overlapping_intervals"
    return None


def _neighbors(
    scope: AcceptedScope, rows: list[BusinessEffectRow], index: int
) -> BusinessEffectEvaluation:
    op = rows[index].occurrence_id
    if index == 0 or index + 1 == len(rows):
        return _evaluation(scope, op, "missing_neighbor")
    before, after = rows[index - 1], rows[index + 1]
    if before.role != "read_snapshot" or after.role != "read_snapshot":
        return _evaluation(scope, op, "barrier_neighbor")
    if before.snapshot != "available" or after.snapshot != "available":
        return _evaluation(scope, op, "unavailable_snapshot")
    return _evaluation(
        scope,
        op,
        "ordered_adjacent_snapshots",
        outcome=(
            "equal_snapshot_values"
            if before.state_group_id == after.state_group_id
            else "different_snapshot_values"
        ),
        before_id=before.occurrence_id,
        after_id=after.occurrence_id,
    )


def correlate_business_effects(context: BusinessEffectContext) -> BusinessEffectReport:
    """Evaluate every projected mutation once, including explicit abstentions."""
    context = _checked_context(context)
    scope = context.acceptance
    evaluations = []
    if (
        not context.import_complete
        or context.excluded_exchanges
        or context.unknown_exchanges
        or context.unprojected_exchanges
    ):
        evaluations.extend(
            _evaluation(scope, row.occurrence_id, "capture_scope_gap")
            for row in context.rows
            if row.role == "mutation_response"
        )
    else:
        groups = defaultdict(list)
        for row in context.rows:
            groups[row.target_group_id].append(row)
        for rows in groups.values():
            reason = _order_group(rows)
            for index, row in enumerate(rows):
                if row.role == "mutation_response":
                    evaluations.append(
                        _evaluation(scope, row.occurrence_id, reason)
                        if reason is not None
                        else _neighbors(scope, rows, index)
                    )
        evaluations.sort(key=lambda item: item.operation_id)
    counts = Counter(item.outcome for item in evaluations)
    return BusinessEffectReport(
        context=context,
        evaluations=tuple(evaluations),
        mutation_rows=len(evaluations),
        different_rows=counts["different_snapshot_values"],
        equal_rows=counts["equal_snapshot_values"],
        abstained_rows=counts["abstained"],
        incomplete=bool(context.incomplete or counts["abstained"]),
    )
