"""Local structural resource observations; never ownership or authorization proof."""

from typing import Annotated, Literal

from pydantic import Field, StringConstraints, field_validator, model_validator

from srf.core.models import Digest, DomainModel, identity
from srf.knowledge.scope_import import AcceptedScope

MAX_ROWS = 2048
MAX_FIELDS = 128
MAX_SHAPES = 512
MAX_PATH = 2048
MAX_VALUE = 64
MAX_INTEGER = 999_999_999_999_999_999

ShapeKey = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,63}$")]
PathText = Annotated[
    str,
    StringConstraints(
        min_length=1, max_length=MAX_PATH, pattern=r"^/[A-Za-z0-9._~/-]*$"
    ),
]
FieldKind = Literal["generic_id", "collection_name", "collection_id"]


class ResourceShapeError(ValueError):
    """Fixed diagnostic for invalid local structural context."""


class ResourceShapeField(DomainModel):
    # Private in serialized projections. None denotes a present but unsupported
    # value, including null, boolean, oversized string/integer or containers.
    key: ShapeKey = Field(exclude=True, repr=False)
    value: str | int | None = Field(exclude=True, repr=False)

    @field_validator("value")
    @classmethod
    def bounded_value(cls, value):
        if type(value) is str and len(value) > MAX_VALUE:
            raise ValueError("invalid_shape_value")
        if type(value) is int and not -MAX_INTEGER <= value <= MAX_INTEGER:
            raise ValueError("invalid_shape_value")
        return value


class ResourceShapeRow(DomainModel):
    occurrence_id: Digest
    request_message_id: Digest
    response_message_id: Digest
    path: PathText = Field(exclude=True, repr=False)
    fields: Annotated[tuple[ResourceShapeField, ...], Field(max_length=MAX_FIELDS)] = (
        Field(exclude=True, repr=False)
    )

    @field_validator("path")
    @classmethod
    def unambiguous_path(cls, value):
        if "//" in value or any(s in (".", "..") for s in value.split("/")):
            raise ValueError("invalid_shape_path")
        return value

    @model_validator(mode="after")
    def consistent(self):
        keys = tuple(row.key for row in self.fields)
        if keys != tuple(sorted(set(keys))):
            raise ValueError("noncanonical_shape_fields")
        if self.request_message_id == self.response_message_id:
            raise ValueError("invalid_shape_message_identity")
        return self


class ResourceShapeContext(DomainModel):
    """Ephemeral local GET/200 JSON input, not a signed source attestation."""

    acceptance: AcceptedScope
    rows: Annotated[tuple[ResourceShapeRow, ...], Field(max_length=MAX_ROWS)]
    import_complete: bool
    scoped_exchanges: Annotated[int, Field(ge=0, le=MAX_ROWS)]
    excluded_exchanges: Annotated[int, Field(ge=0, le=MAX_ROWS)]
    unknown_exchanges: Annotated[int, Field(ge=0, le=MAX_ROWS)]
    non_read_exchanges: Annotated[int, Field(ge=0, le=MAX_ROWS)]
    unassessed_exchanges: Annotated[int, Field(ge=0, le=MAX_ROWS)]

    @model_validator(mode="after")
    def consistent(self):
        refs = tuple(row.occurrence_id for row in self.rows)
        if refs != tuple(sorted(set(refs))):
            raise ValueError("noncanonical_shape_rows")
        if len(
            {
                x
                for row in self.rows
                for x in (row.request_message_id, row.response_message_id)
            }
        ) != 2 * len(refs):
            raise ValueError("duplicate_shape_message")
        if (
            self.scoped_exchanges
            != len(refs) + self.non_read_exchanges + self.unassessed_exchanges
        ):
            raise ValueError("invalid_shape_counts")
        if (
            self.scoped_exchanges + self.excluded_exchanges + self.unknown_exchanges
            > MAX_ROWS
        ):
            raise ValueError("shape_exchange_limit")
        if (
            self.acceptance.analyst_accepted is not True
            or self.acceptance.authorization_verified is not False
        ):
            raise ValueError("invalid_shape_acceptance")
        return self

    @property
    def incomplete(self):
        return bool(
            not self.import_complete
            or self.excluded_exchanges
            or self.unknown_exchanges
            or self.unassessed_exchanges
        )


class ResourceShapeObservation(DomainModel):
    id: Digest
    occurrence_id: Digest
    request_message_id: Digest
    response_message_id: Digest
    token_shape: Literal["decimal", "uuid_like"]
    field_kinds: Annotated[tuple[FieldKind, ...], Field(min_length=1, max_length=3)]
    basis: Literal["path_response_scalar_echo_only"] = "path_response_scalar_echo_only"
    state: Literal["REVIEW_ONLY"] = "REVIEW_ONLY"

    @model_validator(mode="after")
    def consistent(self):
        if self.field_kinds != tuple(sorted(set(self.field_kinds))):
            raise ValueError("noncanonical_shape_match")
        if self.request_message_id == self.response_message_id:
            raise ValueError("invalid_shape_message_identity")
        return self


def resource_shape_id(
    acceptance, occurrence_id, request_id, response_id, token_shape, field_kinds
):
    return identity(
        "resource-shape-observation",
        acceptance.receipt_id,
        acceptance.snapshot_digest,
        acceptance.scope_digest,
        occurrence_id,
        request_id,
        response_id,
        token_shape,
        *field_kinds,
    )


class ResourceShapeReport(DomainModel):
    schema_version: Literal["resource-shapes.v1"] = "resource-shapes.v1"
    acceptance: AcceptedScope
    import_complete: bool
    scoped_exchanges: Annotated[int, Field(ge=0, le=MAX_ROWS)]
    excluded_exchanges: Annotated[int, Field(ge=0, le=MAX_ROWS)]
    unknown_exchanges: Annotated[int, Field(ge=0, le=MAX_ROWS)]
    non_read_exchanges: Annotated[int, Field(ge=0, le=MAX_ROWS)]
    unassessed_exchanges: Annotated[int, Field(ge=0, le=MAX_ROWS)]
    assessed_rows: Annotated[int, Field(ge=0, le=MAX_ROWS)]
    no_match_rows: Annotated[int, Field(ge=0, le=MAX_ROWS)]
    ambiguous_rows: Annotated[int, Field(ge=0, le=MAX_ROWS)]
    omitted_observations: Annotated[int, Field(ge=0, le=MAX_ROWS)]
    observations: Annotated[
        tuple[ResourceShapeObservation, ...], Field(max_length=MAX_SHAPES)
    ]
    incomplete: bool
    resource_identity_verified: Literal[False] = False
    ownership_verified: Literal[False] = False
    authorization_verified: Literal[False] = False
    evidence_provenance_verified: Literal[False] = False
    finding_created: Literal[False] = False
    dispatch_enabled: Literal[False] = False
    source_scope_isolated: Literal[False] = False

    @field_validator(
        "resource_identity_verified",
        "ownership_verified",
        "authorization_verified",
        "evidence_provenance_verified",
        "finding_created",
        "dispatch_enabled",
        "source_scope_isolated",
        mode="before",
    )
    @classmethod
    def exact_false(cls, value):
        if value is not False:
            raise ValueError("invalid_authority_flag")
        return value

    @model_validator(mode="after")
    def consistent(self):
        if (
            self.acceptance.analyst_accepted is not True
            or self.acceptance.authorization_verified is not False
        ):
            raise ValueError("invalid_shape_acceptance")
        refs = tuple(row.occurrence_id for row in self.observations)
        if refs != tuple(sorted(set(refs))):
            raise ValueError("noncanonical_shapes")
        if any(
            row.id
            != resource_shape_id(
                self.acceptance,
                row.occurrence_id,
                row.request_message_id,
                row.response_message_id,
                row.token_shape,
                row.field_kinds,
            )
            for row in self.observations
        ):
            raise ValueError("invalid_shape_identity")
        if self.assessed_rows != (
            self.no_match_rows
            + self.ambiguous_rows
            + self.omitted_observations
            + len(refs)
        ):
            raise ValueError("invalid_shape_counts")
        if (
            self.scoped_exchanges
            != self.assessed_rows + self.non_read_exchanges + self.unassessed_exchanges
        ):
            raise ValueError("invalid_shape_counts")
        if (
            self.scoped_exchanges + self.excluded_exchanges + self.unknown_exchanges
            > MAX_ROWS
        ):
            raise ValueError("shape_exchange_limit")
        if self.incomplete != bool(
            not self.import_complete
            or self.excluded_exchanges
            or self.unknown_exchanges
            or self.unassessed_exchanges
            or self.ambiguous_rows
            or self.omitted_observations
        ):
            raise ValueError("invalid_shape_completeness")
        return self
