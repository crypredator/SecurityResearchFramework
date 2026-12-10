"""Bounded local JSON field-shape context, not a sensitivity verdict."""

import re
from typing import Annotated, Literal

from pydantic import Field, StringConstraints, model_validator

from srf.core.models import Digest, DomainModel
from srf.integrations.http.models import ImportResult
from srf.knowledge.scope_import import AcceptedScope, classify_import_scope
from srf.knowledge.scope_models import ScopeManifest

from ._foundation_config import FoundationError, FoundationOptions, preflight_input
from .semantic_response import SemanticOptions, _json_body

MAX_ROWS = 2048
MAX_FIELDS = 128
MAX_KEY = 64
_OPTIONS = SemanticOptions(
    max_json_bytes=64 << 10,
    max_total_json_bytes=8 << 20,
    max_json_depth=16,
    max_json_nodes=2048,
)
_KEY = re.compile(r"[a-z][a-z0-9_]{0,63}")
FieldKey = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,63}$")]
ValueKind = Literal["null", "boolean", "integer", "number", "string", "object", "array"]


class BusinessDataError(ValueError):
    """Fixed local diagnostic."""


class BusinessFieldShape(DomainModel):
    # Only an ephemeral field name; never retain the actual value.
    key: FieldKey = Field(exclude=True, repr=False)
    kind: ValueKind
    ordinal: Annotated[int, Field(ge=0, lt=MAX_FIELDS)]
    nonempty: bool

    @model_validator(mode="after")
    def consistent(self):
        if self.kind == "null" and self.nonempty:
            raise ValueError("invalid_field_presence")
        if self.kind in ("boolean", "integer", "number") and not self.nonempty:
            raise ValueError("invalid_field_presence")
        return self


class BusinessDataRow(DomainModel):
    occurrence_id: Digest
    request_message_id: Digest
    response_message_id: Digest
    fields: Annotated[tuple[BusinessFieldShape, ...], Field(max_length=MAX_FIELDS)]
    ignored_keys: Annotated[int, Field(ge=0, le=MAX_FIELDS)]

    @model_validator(mode="after")
    def consistent(self):
        keys = tuple(f.key for f in self.fields)
        positions = tuple(f.ordinal for f in self.fields)
        total = len(keys) + self.ignored_keys
        if (
            total > MAX_FIELDS
            or positions != tuple(sorted(set(positions)))
            or any(p >= total for p in positions)
            or len(keys) != len(set(keys))
            or self.request_message_id == self.response_message_id
        ):
            raise ValueError("invalid_field_rows")
        return self


class BusinessDataContext(DomainModel):
    schema_version: Literal["business-data-context.v1"] = "business-data-context.v1"
    acceptance: AcceptedScope
    rows: Annotated[tuple[BusinessDataRow, ...], Field(max_length=MAX_ROWS)]
    import_complete: bool
    scoped_exchanges: Annotated[int, Field(ge=0, le=MAX_ROWS)]
    excluded_exchanges: Annotated[int, Field(ge=0, le=MAX_ROWS)]
    unknown_exchanges: Annotated[int, Field(ge=0, le=MAX_ROWS)]
    unsupported_exchanges: Annotated[int, Field(ge=0, le=MAX_ROWS)]
    unassessed_exchanges: Annotated[int, Field(ge=0, le=MAX_ROWS)]
    incomplete: bool

    @model_validator(mode="after")
    def consistent(self):
        ids = tuple(r.occurrence_id for r in self.rows)
        messages = {
            m for r in self.rows for m in (r.request_message_id, r.response_message_id)
        }
        if (
            ids != tuple(sorted(set(ids)))
            or len(messages) != 2 * len(ids)
            or self.scoped_exchanges
            != len(ids) + self.unsupported_exchanges + self.unassessed_exchanges
            or self.scoped_exchanges + self.excluded_exchanges + self.unknown_exchanges
            > MAX_ROWS
            or self.acceptance.analyst_accepted is not True
            or self.acceptance.authorization_verified is not False
        ):
            raise ValueError("invalid_business_context")
        if self.incomplete != bool(
            not self.import_complete
            or self.excluded_exchanges
            or self.unknown_exchanges
            or self.unassessed_exchanges
            or any(r.ignored_keys for r in self.rows)
        ):
            raise ValueError("invalid_business_completeness")
        return self


def _shape(key, value, ordinal):
    kind = {
        type(None): "null",
        bool: "boolean",
        int: "integer",
        float: "number",
        str: "string",
        dict: "object",
        list: "array",
    }[type(value)]
    present = value is not None
    if type(value) in (str, dict, list):
        present = len(value) != 0
    return BusinessFieldShape(key=key, kind=kind, ordinal=ordinal, nonempty=present)


def prepare_business_data_context(
    source: ImportResult, *, manifest: ScopeManifest, acceptance: AcceptedScope
) -> BusinessDataContext:
    """Inventory top-level JSON field shapes of scoped GET/200 responses."""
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
            "business_input_limit"
            if exc.args == ("input_limit",)
            else "invalid_business_input"
        )
    except (
        ValueError,
        TypeError,
        AttributeError,
        KeyError,
        OverflowError,
        RecursionError,
    ):
        error = "invalid_business_input"
    if error is not None:
        raise BusinessDataError(error)
    scope = classify_import_scope(manifest, source, acceptance)
    exchanges = {r.occurrence_id: r for r in source.exchanges}
    rows = []
    scoped = excluded = unknown = unsupported = unassessed = 0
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
        if (
            request is None
            or response is None
            or response.status is None
            or decision.redirect is not None
        ):
            unassessed += 1
            continue
        if request.method != "GET" or response.status != 200:
            unsupported += 1
            continue
        root, status, used = _json_body(response, _OPTIONS, remaining)
        remaining = max(0, remaining - used)
        if status != "parsed" or type(root) is not dict or len(root) > MAX_FIELDS:
            unassessed += 1
            continue
        fields = tuple(
            _shape(key, value, ordinal)
            for ordinal, (key, value) in enumerate(root.items())
            if _KEY.fullmatch(key)
        )
        rows.append(
            BusinessDataRow(
                occurrence_id=exchange.occurrence_id,
                request_message_id=request.core.id,
                response_message_id=response.core.id,
                fields=fields,
                ignored_keys=len(root) - len(fields),
            )
        )
    return BusinessDataContext(
        acceptance=scope.acceptance,
        rows=tuple(sorted(rows, key=lambda r: r.occurrence_id)),
        import_complete=scope.import_complete,
        scoped_exchanges=scoped,
        excluded_exchanges=excluded,
        unknown_exchanges=unknown,
        unsupported_exchanges=unsupported,
        unassessed_exchanges=unassessed,
        incomplete=bool(
            not scope.import_complete
            or excluded
            or unknown
            or unassessed
            or any(r.ignored_keys for r in rows)
        ),
    )
