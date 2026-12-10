"""Bounded local preparation for structural resource observations."""

import re
from urllib.parse import urlsplit

from srf.integrations.http.models import ImportResult
from srf.knowledge.scope_import import AcceptedScope, classify_import_scope
from srf.knowledge.scope_models import ScopeManifest

from ._foundation_config import FoundationError, FoundationOptions, preflight_input
from .resource_shape_models import (
    MAX_FIELDS,
    MAX_INTEGER,
    MAX_PATH,
    MAX_ROWS,
    MAX_VALUE,
    ResourceShapeContext,
    ResourceShapeError,
    ResourceShapeField,
    ResourceShapeRow,
)
from .semantic_response import SemanticOptions, _json_body

_OPTIONS = SemanticOptions(
    max_json_bytes=64 << 10,
    max_total_json_bytes=8 << 20,
    max_json_depth=16,
    max_json_nodes=2048,
)
_PATH = re.compile(r"/[A-Za-z0-9._~/-]*")
_KEY = re.compile(r"[a-z][a-z0-9_]{0,63}")


def _private_scalar(value):
    if type(value) is str and len(value) <= MAX_VALUE:
        return value
    if type(value) is int and -MAX_INTEGER <= value <= MAX_INTEGER:
        return value
    return None


def prepare_resource_shape_context(
    source: ImportResult, *, manifest: ScopeManifest, acceptance: AcceptedScope
) -> ResourceShapeContext:
    """Prepare a scoped, local-only view; do not infer resource identity."""
    error = None
    try:
        preflight_input(
            source,
            FoundationOptions(
                max_input_exchanges=MAX_ROWS,
                max_input_bytes=64 << 20,
            ),
        )
    except FoundationError as exc:
        error = (
            "shape_input_limit"
            if exc.args == ("input_limit",)
            else "invalid_shape_input"
        )
    except (
        ValueError,
        TypeError,
        AttributeError,
        KeyError,
        OverflowError,
        RecursionError,
    ):
        error = "invalid_shape_input"
    if error is not None:
        raise ResourceShapeError(error)
    scope = classify_import_scope(manifest, source, acceptance)
    exchanges = {row.occurrence_id: row for row in source.exchanges}
    rows = []
    excluded = unknown = non_read = unassessed = scoped = 0
    remaining = _OPTIONS.max_total_json_bytes

    for decision in scope.exchanges:
        if decision.request.status == "OUT_OF_SCOPE":
            excluded += 1
            continue
        if decision.request.status != "IN_SCOPE":
            unknown += 1
            continue
        scoped += 1
        exchange = exchanges[decision.occurrence_id]
        request = next(
            (m for m in exchange.messages if m.core.direction == "request"), None
        )
        response = next(
            (m for m in exchange.messages if m.core.direction == "response"), None
        )
        if request is None or response is None or response.status is None:
            unassessed += 1
            continue
        if request.method != "GET" or response.status != 200:
            non_read += 1
            continue
        if decision.redirect is not None or not request.url:
            unassessed += 1
            continue
        path = urlsplit(request.url).path
        if len(path) > MAX_PATH or not _PATH.fullmatch(path):
            unassessed += 1
            continue
        root, status, used = _json_body(response, _OPTIONS, remaining)
        remaining = max(0, remaining - used)
        if status != "parsed" or type(root) is not dict or len(root) > MAX_FIELDS:
            unassessed += 1
            continue
        fields = tuple(
            ResourceShapeField(key=key, value=_private_scalar(root[key]))
            for key in sorted(root)
            if _KEY.fullmatch(key)
        )
        rows.append(
            ResourceShapeRow(
                occurrence_id=exchange.occurrence_id,
                request_message_id=request.core.id,
                response_message_id=response.core.id,
                path=path,
                fields=fields,
            )
        )
    return ResourceShapeContext(
        acceptance=scope.acceptance,
        rows=tuple(sorted(rows, key=lambda row: row.occurrence_id)),
        import_complete=scope.import_complete,
        scoped_exchanges=scoped,
        excluded_exchanges=excluded,
        unknown_exchanges=unknown,
        non_read_exchanges=non_read,
        unassessed_exchanges=unassessed,
    )
