"""Conservative field-pair classification of a fresh scoped local context."""

from srf.integrations.http.models import ImportResult
from srf.knowledge.scope_import import AcceptedScope
from srf.knowledge.scope_models import ScopeManifest

from .business_data_context import prepare_business_data_context
from .business_data_models import (
    MAX_OBSERVATIONS,
    BusinessDataObservation,
    BusinessDataReport,
    business_data_id,
)

_NUM = ("integer", "number")
_STR = ("string",)
_INT = ("integer",)

# Exact fixed field names and compatible types, not value or policy checks.
_PAIRS = (
    ("monetary", "amount", _NUM, "currency", _STR),
    ("monetary", "total_amount", _NUM, "currency", _STR),
    ("quantity", "quantity", _NUM, "unit", _STR),
    ("quantity", "count", _INT, "unit", _STR),
    ("lifecycle", "state", _STR, "revision", _INT),
    ("lifecycle", "status", _STR, "version", _INT),
    ("temporal", "start_date", _STR, "end_date", _STR),
    ("temporal", "starts_at", _STR, "ends_at", _STR),
)


def _classify(row):
    fields = {f.key: f for f in row.fields}
    matches = {}
    for category, a, a_types, b, b_types in _PAIRS:
        first, second = fields.get(a), fields.get(b)
        if (
            first is not None
            and second is not None
            and first.nonempty
            and second.nonempty
            and first.kind in a_types
            and second.kind in b_types
        ):
            matches.setdefault(category, set()).update((first.ordinal, second.ordinal))
    if not matches:
        return None
    if len(matches) != 1:
        return "ambiguous"
    category, ordinals = next(iter(matches.items()))
    return category, tuple(sorted(ordinals))


def analyze_business_data(
    source: ImportResult, *, manifest: ScopeManifest, acceptance: AcceptedScope
) -> BusinessDataReport:
    """Classify a newly prepared context; do not accept caller-built field rows."""
    ctx = prepare_business_data_context(
        source, manifest=manifest, acceptance=acceptance
    )
    observations = []
    matched = no_match = ambiguous = omitted = 0
    for row in ctx.rows:
        result = _classify(row)
        if result is None:
            no_match += 1
            continue
        if result == "ambiguous":
            ambiguous += 1
            continue
        matched += 1
        if len(observations) >= MAX_OBSERVATIONS:
            omitted += 1
            continue
        category, ordinals = result
        observations.append(
            BusinessDataObservation(
                id=business_data_id(
                    ctx.acceptance,
                    row.occurrence_id,
                    row.request_message_id,
                    row.response_message_id,
                    category,
                    ordinals,
                ),
                occurrence_id=row.occurrence_id,
                request_message_id=row.request_message_id,
                response_message_id=row.response_message_id,
                category=category,
                field_ordinals=ordinals,
            )
        )
    return BusinessDataReport(
        acceptance=ctx.acceptance,
        import_complete=ctx.import_complete,
        scoped_exchanges=ctx.scoped_exchanges,
        excluded_exchanges=ctx.excluded_exchanges,
        unknown_exchanges=ctx.unknown_exchanges,
        unsupported_exchanges=ctx.unsupported_exchanges,
        unassessed_exchanges=ctx.unassessed_exchanges,
        assessed_rows=len(ctx.rows),
        ignored_keys=sum(row.ignored_keys for row in ctx.rows),
        matched_rows=matched,
        no_match_rows=no_match,
        ambiguous_rows=ambiguous,
        omitted_observations=omitted,
        observations=tuple(observations),
        incomplete=bool(ctx.incomplete or ambiguous or omitted),
    )
