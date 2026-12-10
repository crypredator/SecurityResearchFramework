"""Closed review-only output for contextual field classification."""

from typing import Annotated, Literal

from pydantic import Field, field_validator, model_validator

from srf.core.models import Digest, DomainModel, identity
from srf.knowledge.scope_import import AcceptedScope

from .business_data_context import MAX_FIELDS, MAX_ROWS

MAX_OBSERVATIONS = 512
Category = Literal["monetary", "quantity", "lifecycle", "temporal"]
Basis = Literal["compatible_named_field_pair_only"]
Question = Literal["data_access_policy", "field_semantics", "public_or_private_context"]


class BusinessDataObservation(DomainModel):
    id: Digest
    occurrence_id: Digest
    request_message_id: Digest
    response_message_id: Digest
    category: Category
    field_ordinals: Annotated[
        tuple[Annotated[int, Field(ge=0, lt=MAX_FIELDS)], ...],
        Field(min_length=2, max_length=MAX_FIELDS),
    ]
    basis: Basis = "compatible_named_field_pair_only"
    questions: tuple[
        Literal["data_access_policy"],
        Literal["field_semantics"],
        Literal["public_or_private_context"],
    ] = ("data_access_policy", "field_semantics", "public_or_private_context")
    state: Literal["REVIEW_ONLY"] = "REVIEW_ONLY"

    @model_validator(mode="after")
    def consistent(self):
        if (
            self.field_ordinals != tuple(sorted(set(self.field_ordinals)))
            or self.request_message_id == self.response_message_id
        ):
            raise ValueError("invalid_business_observation")
        return self


def business_data_id(
    acceptance, occurrence_id, request_id, response_id, category, ordinals
):
    return identity(
        "business-data-observation",
        acceptance.receipt_id,
        acceptance.snapshot_digest,
        acceptance.scope_digest,
        occurrence_id,
        request_id,
        response_id,
        category,
        *ordinals,
    )


class BusinessDataReport(DomainModel):
    schema_version: Literal["business-data-report.v1"] = "business-data-report.v1"
    acceptance: AcceptedScope
    import_complete: bool
    scoped_exchanges: Annotated[int, Field(ge=0, le=MAX_ROWS)]
    excluded_exchanges: Annotated[int, Field(ge=0, le=MAX_ROWS)]
    unknown_exchanges: Annotated[int, Field(ge=0, le=MAX_ROWS)]
    unsupported_exchanges: Annotated[int, Field(ge=0, le=MAX_ROWS)]
    unassessed_exchanges: Annotated[int, Field(ge=0, le=MAX_ROWS)]
    assessed_rows: Annotated[int, Field(ge=0, le=MAX_ROWS)]
    ignored_keys: Annotated[int, Field(ge=0, le=MAX_ROWS * MAX_FIELDS)]
    matched_rows: Annotated[int, Field(ge=0, le=MAX_ROWS)]
    no_match_rows: Annotated[int, Field(ge=0, le=MAX_ROWS)]
    ambiguous_rows: Annotated[int, Field(ge=0, le=MAX_ROWS)]
    omitted_observations: Annotated[int, Field(ge=0, le=MAX_ROWS)]
    observations: Annotated[
        tuple[BusinessDataObservation, ...], Field(max_length=MAX_OBSERVATIONS)
    ]
    incomplete: bool
    sensitivity_verified: Literal[False] = False
    authorization_verified: Literal[False] = False
    evidence_provenance_verified: Literal[False] = False
    finding_created: Literal[False] = False
    dispatch_enabled: Literal[False] = False

    @field_validator(
        "sensitivity_verified",
        "authorization_verified",
        "evidence_provenance_verified",
        "finding_created",
        "dispatch_enabled",
        mode="before",
    )
    @classmethod
    def exact_false(cls, value):
        if value is not False:
            raise ValueError("invalid_authority_flag")
        return value

    @model_validator(mode="after")
    def consistent(self):
        ids = tuple(o.occurrence_id for o in self.observations)
        if (
            ids != tuple(sorted(set(ids)))
            or self.acceptance.analyst_accepted is not True
            or self.acceptance.authorization_verified is not False
            or self.matched_rows != len(ids) + self.omitted_observations
            or self.assessed_rows
            != self.matched_rows + self.no_match_rows + self.ambiguous_rows
            or self.scoped_exchanges
            != self.assessed_rows
            + self.unsupported_exchanges
            + self.unassessed_exchanges
            or self.scoped_exchanges + self.excluded_exchanges + self.unknown_exchanges
            > MAX_ROWS
            or self.ignored_keys > self.assessed_rows * MAX_FIELDS
        ):
            raise ValueError("invalid_business_report")
        if any(
            o.id
            != business_data_id(
                self.acceptance,
                o.occurrence_id,
                o.request_message_id,
                o.response_message_id,
                o.category,
                o.field_ordinals,
            )
            for o in self.observations
        ):
            raise ValueError("invalid_business_observation_id")
        if self.incomplete != bool(
            not self.import_complete
            or self.excluded_exchanges
            or self.unknown_exchanges
            or self.unassessed_exchanges
            or self.ignored_keys
            or self.ambiguous_rows
            or self.omitted_observations
        ):
            raise ValueError("invalid_business_completeness")
        return self
