"""Select optional review rows by marginal target/category coverage."""

from collections import Counter
from typing import get_args

from srf.knowledge.scope_import import AcceptedScope

from .review_priority_models import (
    MAX_PRIORITY_ROWS,
    Category,
    ReviewPriorityContext,
    ReviewPriorityError,
    ReviewPriorityPlan,
    ReviewPriorityRow,
    ReviewPrioritySelection,
)

_CATEGORIES = get_args(Category)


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


def _check_digest(value):
    # Check type and size before the model validates the digest alphabet.
    if type(value) is not str or len(value) != 64:
        raise ValueError


def _validated_scope(scope: AcceptedScope) -> AcceptedScope:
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


def _validated_row(row: ReviewPriorityRow) -> ReviewPriorityRow:
    fields = _fields(row, ReviewPriorityRow)
    if type(row.existing_review) is not bool:
        raise ValueError
    if type(row.category) is not str or row.category not in _CATEGORIES:
        raise ValueError
    for key in (
        "occurrence_id",
        "business_id",
        "request_message_id",
        "response_message_id",
        "target_group_id",
    ):
        _check_digest(fields[key])
    return ReviewPriorityRow(**fields)


def _validated_context(context: ReviewPriorityContext) -> ReviewPriorityContext:
    try:
        fields = _fields(context, ReviewPriorityContext)
        if type(context.rows) is not tuple or len(context.rows) > MAX_PRIORITY_ROWS:
            raise ValueError
        if type(context.upstream_incomplete) is not bool:
            raise ValueError
        version = context.schema_version
        if type(version) is not str or version != "review-priority-context.v1":
            raise ValueError
        scope = _validated_scope(context.acceptance)
        rows = tuple(_validated_row(row) for row in context.rows)
        # The context validator checks global uniqueness, order and group anchors.
        return ReviewPriorityContext(**(fields | {"acceptance": scope, "rows": rows}))
    except (ValueError, TypeError, KeyError, AttributeError):
        pass
    raise ReviewPriorityError("invalid_priority_context")


def prioritize_review(
    context: ReviewPriorityContext,
    *,
    budget: int,
) -> ReviewPriorityPlan:
    """Keep existing coverage and greedily allocate the extra review budget."""
    if type(budget) is not int or not 0 <= budget <= MAX_PRIORITY_ROWS:
        raise ReviewPriorityError("invalid_priority_budget")
    context = _validated_context(context)

    pairs: Counter[tuple[str, Category]] = Counter()
    targets: Counter[str] = Counter()
    categories: set[Category] = set()
    remaining: dict[str, ReviewPriorityRow] = {}

    def cover(row: ReviewPriorityRow) -> None:
        pairs[row.target_group_id, row.category] += 1
        targets[row.target_group_id] += 1
        categories.add(row.category)

    def priority(row: ReviewPriorityRow) -> tuple[bool, bool, bool, int, int, str]:
        pair_count = pairs[row.target_group_id, row.category]
        target_count = targets[row.target_group_id]
        return (
            pair_count != 0,
            row.category in categories,
            target_count != 0,
            pair_count,
            target_count,
            row.occurrence_id,
        )

    for row in context.rows:
        if row.existing_review:
            cover(row)
        else:
            remaining[row.occurrence_id] = row

    selected = []
    for _ in range(min(budget, len(remaining))):
        # Use the winning key itself as the pre-selection explanation.
        pair_seen, category_seen, target_seen, pair_count, target_count, ref = min(
            priority(row) for row in remaining.values()
        )
        selected.append(
            ReviewPrioritySelection(
                occurrence_id=ref,
                novel_target_category=not pair_seen,
                novel_category=not category_seen,
                novel_target=not target_seen,
                prior_pair_count=pair_count,
                prior_target_count=target_count,
            )
        )
        cover(remaining.pop(ref))

    return ReviewPriorityPlan(
        context=context,
        budget=budget,
        selected=tuple(selected),
        # Deleting selected keys preserves the validated occurrence-ID order.
        deferred=tuple(remaining),
        incomplete=context.upstream_incomplete,
    )
