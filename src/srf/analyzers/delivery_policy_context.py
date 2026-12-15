"""Retain scoped native response-pattern metadata, not sensitive values."""

from typing import Annotated, Literal

from pydantic import Field, model_validator

from srf.core.models import Digest, DomainModel, identity
from srf.knowledge.scope_import import AcceptedScope

from .passive_catalog import MAX_ITEMS
from .sensitive_data import SensitiveDataAnalysis

DataClass = Literal[
    "credential", "personal_data", "financial_data", "cryptographic_material"
]


class DeliveryPolicyError(ValueError):
    """Fixed local diagnostic."""


class DeliveryAnchor(DomainModel):
    signal_id: Digest
    native_id: Digest
    occurrence_id: Digest
    response_message_id: Digest
    data_class: DataClass
    json_property_hint: bool


class DeliveryPolicyContext(DomainModel):
    acceptance: AcceptedScope
    anchors: Annotated[tuple[DeliveryAnchor, ...], Field(max_length=MAX_ITEMS)]
    admitted_count: Annotated[int, Field(ge=0, le=MAX_ITEMS)]
    unresolved_count: Annotated[int, Field(ge=0, le=MAX_ITEMS)]

    @model_validator(mode="after")
    def consistent(self):
        ids = tuple(a.signal_id for a in self.anchors)
        if (
            ids != tuple(sorted(set(ids)))
            or len({a.native_id for a in self.anchors}) != len(ids)
            or self.admitted_count != len(ids) + self.unresolved_count
            or any(
                a.signal_id
                != identity(
                    "passive-signal",
                    self.acceptance.receipt_id,
                    self.acceptance.snapshot_digest,
                    self.acceptance.scope_digest,
                    "sensitive",
                    "sensitive_response_pattern",
                    a.native_id,
                    a.occurrence_id,
                )
                for a in self.anchors
            )
        ):
            raise ValueError("invalid_delivery_anchor_membership")
        return self


def _project_delivery_context(source, discovery, pipeline):
    catalog = discovery.catalog
    acceptance = catalog.acceptance
    admitted = tuple(s for s in catalog.items if s.kind == "sensitive_response_pattern")
    if not admitted:
        return DeliveryPolicyContext(
            acceptance=acceptance, anchors=(), admitted_count=0, unresolved_count=0
        )
    stage = next(s for s in pipeline.stages if s.name == "sensitive")
    native = stage.native
    if (
        stage.status not in ("complete", "partial")
        or type(native) is not SensitiveDataAnalysis
        or (native.source_receipt_id, native.source_blob_id)
        != (acceptance.receipt_id, acceptance.blob_id)
    ):
        raise DeliveryPolicyError("invalid_delivery_binding")
    evidence = {e.id: e for e in native.evidence}
    if len(evidence) != len(native.evidence):
        raise DeliveryPolicyError("duplicate_delivery_evidence")
    responses = {
        e.occurrence_id: tuple(
            m.core.id for m in e.messages if m.core.direction == "response"
        )
        for e in source.exchanges
    }
    labels = {d.signal_id: d.detail for d in discovery.details}
    anchors = []
    for signal in admitted:
        e = evidence.get(signal.native_id)
        if (
            e is None
            or e.direction != "response"
            or signal.occurrence_ids != (e.occurrence_id,)
            or responses.get(e.occurrence_id) != (e.message_id,)
            or labels.get(signal.id) != e.data_class
        ):
            continue
        anchors.append(
            DeliveryAnchor(
                signal_id=signal.id,
                native_id=e.id,
                occurrence_id=e.occurrence_id,
                response_message_id=e.message_id,
                data_class=e.data_class,
                json_property_hint=bool(
                    e.source_field == "body"
                    and e.field_name is not None
                    and e.json_pointer
                    and e.json_pointer.startswith("/")
                ),
            )
        )
    return DeliveryPolicyContext(
        acceptance=acceptance,
        anchors=tuple(sorted(anchors, key=lambda a: a.signal_id)),
        admitted_count=len(admitted),
        unresolved_count=len(admitted) - len(anchors),
    )
