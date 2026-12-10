"""Fresh scoped projection of retained B1 observations into exact target cohorts."""

from collections import defaultdict

from srf.integrations.http.models import ImportResult
from srf.knowledge.scope_import import AcceptedScope
from srf.knowledge.scope_models import ScopeManifest

from .contextual_review import build_contextual_review
from .review_priority_models import (
    ReviewPriorityContext,
    ReviewPriorityError,
    ReviewPriorityRow,
)


def prepare_review_priority_context(
    source: ImportResult, *, manifest: ScopeManifest, acceptance: AcceptedScope
) -> ReviewPriorityContext:
    """Group only exact captured GET URL strings, with no identity/policy claim."""
    report = build_contextual_review(
        source, manifest=manifest, acceptance=acceptance, extra_budget=0
    )
    return _project_priority_context(source, report)


def _project_priority_context(source, report):
    """Internal adapter for a fresh zero-budget B2a report."""
    memberships = {r.occurrence_id: r for r in report.rows}
    exchanges = {e.occurrence_id: e for e in source.exchanges}
    cohorts = defaultdict(list)
    for obs in report.business.observations:
        exchange = exchanges[obs.occurrence_id]
        requests = tuple(m for m in exchange.messages if m.core.direction == "request")
        if (
            len(requests) != 1
            or requests[0].method != "GET"
            or requests[0].core.id != obs.request_message_id
            or type(requests[0].url) is not str
            or not 0 < len(requests[0].url) <= 8192
        ):
            raise ReviewPriorityError("invalid_priority_source")
        cohorts[requests[0].url].append(obs)
    rows = []
    for group in cohorts.values():
        group_id = min(o.occurrence_id for o in group)
        for obs in group:
            member = memberships[obs.occurrence_id]
            if member.business_id != obs.id:
                raise ReviewPriorityError("invalid_priority_membership")
            rows.append(
                ReviewPriorityRow(
                    occurrence_id=obs.occurrence_id,
                    business_id=obs.id,
                    request_message_id=obs.request_message_id,
                    response_message_id=obs.response_message_id,
                    target_group_id=group_id,
                    category=obs.category,
                    existing_review=member.disposition == "EXISTING_REVIEW",
                )
            )
    return ReviewPriorityContext(
        acceptance=report.business.acceptance,
        rows=tuple(sorted(rows, key=lambda r: r.occurrence_id)),
        upstream_incomplete=report.incomplete,
    )
