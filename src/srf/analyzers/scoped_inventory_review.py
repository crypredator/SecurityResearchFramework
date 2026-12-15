"""Retained typed observations for local inventory and invariant review."""

from typing import Literal

from pydantic import model_validator

from srf.core.models import DomainModel

from .application_reconstruction import ApplicationReconstruction
from .business_data_models import BusinessDataReport
from .business_effect_models import BusinessEffectReport
from .business_invariant_review import BusinessInvariantReport
from .capability_contrasts import CapabilityReport
from .captured_link_inventory import CapturedLinkInventory
from .response_identity_contrasts import ResponseIdentityReport


class ScopedInventoryReview(DomainModel):
    schema_version: Literal["scoped-inventory-review.h12.v1"] = (
        "scoped-inventory-review.h12.v1"
    )
    application: ApplicationReconstruction
    business: BusinessDataReport
    effects: BusinessEffectReport
    references: CapturedLinkInventory
    response_identity: ResponseIdentityReport
    capabilities: CapabilityReport
    invariants: BusinessInvariantReport
    incomplete: bool

    @model_validator(mode="after")
    def consistent(self):
        graph = self.application.graph.context
        if (
            not graph.acceptance
            == self.business.acceptance
            == self.effects.context.acceptance
            == self.references.acceptance
            == self.response_identity.acceptance
            == self.capabilities.acceptance
            == self.invariants.acceptance
        ):
            raise ValueError("invalid_inventory_binding")
        rows = {r.occurrence_id: r for r in self.application.rows}
        if (
            self.business.scoped_exchanges != len(rows)
            or self.effects.context.scoped_exchanges != len(rows)
            or any(
                rows.get(r.occurrence_id) is None
                or rows[r.occurrence_id].request_message_id != r.request_message_id
                for r in (*self.business.observations, *self.effects.context.rows)
            )
        ):
            raise ValueError("invalid_inventory_membership")
        operations = {r.operation_group_id: r.method for r in self.application.rows}
        if self.references.scoped_rows != len(rows) or any(
            r.occurrence_id not in rows
            or (
                r.observed_operation_id is not None
                and operations.get(r.observed_operation_id) != r.method
            )
            for r in self.references.links
        ):
            raise ValueError("invalid_reference_membership")
        if any(
            report.scoped_rows != len(rows)
            or any(
                q.anchor_occurrence_id not in rows or q.target_occurrence_id not in rows
                for q in report.questions
            )
            for report in (self.response_identity, self.capabilities)
        ):
            raise ValueError("invalid_contrast_membership")
        effect_rows = {r.occurrence_id: r for r in self.effects.context.rows}
        context = self.effects.context
        if (
            self.invariants.scoped_rows != len(rows)
            or self.invariants.unassessed_frames
            != self.response_identity.unassessed_rows
            or self.invariants.scope_gap
            != bool(
                self.response_identity.scope_gap
                or context.unprojected_exchanges
                or len(effect_rows) != len(rows)
            )
        ):
            raise ValueError("invalid_invariant_membership")
        # Validate exact full-window membership and ordering against existing
        # source-bound C1 inventory. No independent proof of body semantics.
        if self.invariants.questions:
            if any(r.exporter_bounds_us is None for r in effect_rows.values()):
                raise ValueError("invalid_invariant_membership")
            ordered = sorted(
                effect_rows.values(),
                key=lambda r: (r.exporter_bounds_us, r.occurrence_id),
            )
            if any(
                a.exporter_bounds_us[1] >= b.exporter_bounds_us[0]
                for a, b in zip(ordered, ordered[1:])
            ):
                raise ValueError("invalid_invariant_membership")
            positions = {r.occurrence_id: i for i, r in enumerate(ordered)}
            for q in self.invariants.questions:
                start = positions.get(q.occurrence_ids[0])
                if start is None:
                    raise ValueError("invalid_invariant_membership")
                end = positions.get(q.occurrence_ids[-1])
                if (
                    end is None
                    or end < start
                    or end - start + 1 != len(q.occurrence_ids) + len(q.intervening_ids)
                ):
                    raise ValueError("invalid_invariant_membership")
                full = ordered[start : end + 1]
                skipped = set(q.intervening_ids)
                intervening = [r for r in full if r.occurrence_id in skipped]
                window = [r for r in full if r.occurrence_id not in skipped]
                if (
                    tuple(r.occurrence_id for r in intervening) != q.intervening_ids
                    or tuple(r.request_message_id for r in intervening)
                    != q.intervening_request_ids
                    or tuple(r.response_message_id for r in intervening)
                    != q.intervening_response_ids
                    or any(
                        r.role != "read_snapshot"
                        or r.target_group_id == window[0].target_group_id
                        for r in intervening
                    )
                ):
                    raise ValueError("invalid_invariant_membership")
                if (
                    tuple(r.occurrence_id for r in window) != q.occurrence_ids
                    or tuple(r.request_message_id for r in window) != q.request_ids
                    or tuple(r.response_message_id for r in window) != q.response_ids
                    or len({r.target_group_id for r in window}) != 1
                    or any(r.role != "read_snapshot" for r in window[::2])
                    or any(
                        r.role != "mutation_response"
                        or r.response_status not in (200, 201)
                        for r in window[1::2]
                    )
                    or (
                        len(window) == 5
                        and any(r.method != "POST" for r in window[1::2])
                    )
                    or (len(window) == 3 and window[1].method not in ("PATCH", "PUT"))
                ):
                    raise ValueError("invalid_invariant_membership")
        # No transitive evidence expansion: exact existing G1 incidence.
        expected = {
            ("business_data", o.id): (o.occurrence_id,)
            for o in self.business.observations
        }
        for item in self.effects.evaluations:
            members = (item.operation_id,)
            if item.outcome != "abstained":
                members += (item.before_id, item.after_id)
            expected["effect_evaluation", item.id] = tuple(sorted(members))
        actual = {
            (o.kind, o.id): o.occurrence_ids
            for o in graph.observations
            if o.kind in ("business_data", "effect_evaluation")
        }
        if actual != expected:
            raise ValueError("invalid_inventory_observations")
        if self.incomplete != bool(
            self.application.incomplete
            or self.business.incomplete
            or self.effects.incomplete
            or self.references.incomplete
            or self.response_identity.incomplete
            or self.capabilities.incomplete
            or self.invariants.incomplete
        ):
            raise ValueError("invalid_inventory_completeness")
        return self
