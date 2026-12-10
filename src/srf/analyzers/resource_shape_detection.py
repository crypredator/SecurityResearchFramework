"""Review-only structural matches within a single prepared exchange."""

import re
from typing import Literal

from srf.knowledge.scope_import import AcceptedScope

from .resource_shape_models import (
    MAX_FIELDS,
    MAX_INTEGER,
    MAX_PATH,
    MAX_ROWS,
    MAX_SHAPES,
    MAX_VALUE,
    FieldKind,
    ResourceShapeContext,
    ResourceShapeError,
    ResourceShapeField,
    ResourceShapeObservation,
    ResourceShapeReport,
    ResourceShapeRow,
    resource_shape_id,
)

_COLLECTION = re.compile(r"[a-z][a-z0-9_]{1,47}")
_RESERVED = frozenset(("api", "version", "versions", "id", "ids"))
_VERSION_SEGMENT = re.compile(r"v[0-9]+")
_DECIMAL = re.compile(r"0|[1-9][0-9]{0,17}")
_UUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
_COUNTS = (
    "scoped_exchanges",
    "excluded_exchanges",
    "unknown_exchanges",
    "non_read_exchanges",
    "unassessed_exchanges",
)
type TokenShape = Literal["decimal", "uuid_like"]


def _fields(model, cls):
    if type(model) is not cls or model.model_extra is not None:
        raise ValueError
    fields = model.__dict__
    if fields.keys() != cls.model_fields.keys():
        raise ValueError
    return fields


def _check_digest(value: str) -> None:
    # The reconstructed model enforces the Digest alphabet.
    if type(value) is not str or len(value) != 64:
        raise ValueError


def _acceptance(scope: AcceptedScope) -> AcceptedScope:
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


def _field(field: ResourceShapeField) -> ResourceShapeField:
    fields = _fields(field, ResourceShapeField)
    if type(field.key) is not str or len(field.key) > 64:
        raise ValueError
    value = field.value
    if type(value) is str:
        if len(value) > MAX_VALUE:
            raise ValueError
    elif type(value) is int:
        if not -MAX_INTEGER <= value <= MAX_INTEGER:
            raise ValueError
    elif value is not None:
        raise ValueError
    return ResourceShapeField(**fields)


def _row(row: ResourceShapeRow) -> ResourceShapeRow:
    fields = _fields(row, ResourceShapeRow)
    for key in ("occurrence_id", "request_message_id", "response_message_id"):
        _check_digest(fields[key])
    if type(row.path) is not str or len(row.path) > MAX_PATH:
        raise ValueError
    if type(row.fields) is not tuple or len(row.fields) > MAX_FIELDS:
        raise ValueError
    checked = tuple(_field(item) for item in row.fields)
    return ResourceShapeRow(**(fields | {"fields": checked}))


def _context(context: ResourceShapeContext) -> ResourceShapeContext:
    try:
        fields = _fields(context, ResourceShapeContext)
        if type(context.rows) is not tuple or len(context.rows) > MAX_ROWS:
            raise ValueError
        if type(context.import_complete) is not bool:
            raise ValueError
        for key in _COUNTS:
            count = fields[key]
            if type(count) is not int or not 0 <= count <= MAX_ROWS:
                raise ValueError
        acceptance = _acceptance(context.acceptance)
        rows = tuple(_row(row) for row in context.rows)
        return ResourceShapeContext(
            **(fields | {"acceptance": acceptance, "rows": rows})
        )
    except (ValueError, TypeError, KeyError, AttributeError, OverflowError):
        pass
    raise ResourceShapeError("invalid_shape_context")


def _match(
    row: ResourceShapeRow,
) -> tuple[TokenShape, tuple[FieldKind, ...]] | Literal["ambiguous"] | None:
    segments = row.path.rsplit("/", 2)
    if len(segments) != 3:
        return None
    _, collection, token = segments
    if (
        not _COLLECTION.fullmatch(collection)
        or collection in _RESERVED
        or _VERSION_SEGMENT.fullmatch(collection)
    ):
        return None

    shape: TokenShape
    number = None
    if _DECIMAL.fullmatch(token):
        shape = "decimal"
        number = int(token)
    elif _UUID.fullmatch(token):
        shape = "uuid_like"
    else:
        return None

    stem = collection
    if len(stem) >= 3 and stem.endswith("s") and not stem.endswith("ss"):
        stem = stem[:-1]
    eligible: dict[str, FieldKind] = {
        "id": "generic_id",
        stem: "collection_name",
        stem + "_id": "collection_id",
    }
    matches = []
    contradiction = False
    for field in row.fields:
        kind = eligible.get(field.key)
        if kind is None:
            continue
        value = field.value
        if (type(value) is str and value == token) or (
            type(value) is int and value == number
        ):
            matches.append(kind)
        else:
            contradiction = True
    if not matches:
        return None
    if contradiction:
        return "ambiguous"
    return shape, tuple(sorted(matches))


def discover_resource_shapes(context: ResourceShapeContext) -> ResourceShapeReport:
    """Report exact terminal path / top-level field echoes in canonical row order."""
    context = _context(context)
    observations = []
    no_match = ambiguous = omitted = 0
    for row in context.rows:
        match = _match(row)
        if match is None:
            no_match += 1
        elif match == "ambiguous":
            ambiguous += 1
        elif len(observations) >= MAX_SHAPES:
            omitted += 1
        else:
            shape, kinds = match
            observation_id = resource_shape_id(
                context.acceptance,
                row.occurrence_id,
                row.request_message_id,
                row.response_message_id,
                shape,
                kinds,
            )
            observations.append(
                ResourceShapeObservation(
                    id=observation_id,
                    occurrence_id=row.occurrence_id,
                    request_message_id=row.request_message_id,
                    response_message_id=row.response_message_id,
                    token_shape=shape,
                    field_kinds=kinds,
                )
            )
    return ResourceShapeReport(
        acceptance=context.acceptance,
        import_complete=context.import_complete,
        **{key: getattr(context, key) for key in _COUNTS},
        assessed_rows=len(context.rows),
        no_match_rows=no_match,
        ambiguous_rows=ambiguous,
        omitted_observations=omitted,
        observations=tuple(observations),
        incomplete=bool(context.incomplete or ambiguous or omitted),
    )
