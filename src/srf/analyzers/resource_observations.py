"""Bounded review-only projection of existing request reference hints."""

from typing import Annotated, Literal

from pydantic import Field, field_validator, model_validator

from srf.core.models import Digest, DomainModel, identity
from srf.integrations.http.models import ImportResult
from srf.knowledge.scope_import import AcceptedScope, classify_import_scope
from srf.knowledge.scope_models import ScopeManifest

from .identity_authorization import IdentityAuthorizationAnalysis
from .pipeline import analyze_pipeline

MAX_OBSERVATIONS = 2000
ReferenceRole = Literal[
    "user_reference", "tenant_reference", "resource_reference", "resource_owner_hint"
]
ReferenceSource = Literal[
    "url.path_segment", "url.query", "postData.params", "request.header"
]
ReferenceTrust = Literal[
    "path_shape_heuristic", "request_parameter_assertion", "request_header_assertion"
]
_ROLES = frozenset(
    ("user_reference", "tenant_reference", "resource_reference", "resource_owner_hint")
)
_TRUST = {
    "url.path_segment": "path_shape_heuristic",
    "url.query": "request_parameter_assertion",
    "postData.params": "request_parameter_assertion",
    "request.header": "request_header_assertion",
}


class ResourceObservation(DomainModel):
    id: Digest
    occurrence_id: Digest
    request_message_id: Digest
    native_signal_id: Digest
    role: ReferenceRole
    source_field: ReferenceSource
    trust_label: ReferenceTrust
    state: Literal["REVIEW_ONLY"] = "REVIEW_ONLY"

    @model_validator(mode="after")
    def consistent(self):
        if _TRUST[self.source_field] != self.trust_label:
            raise ValueError("invalid_reference_trust")
        return self


def _observation_id(acceptance, item):
    return identity(
        "resource-observation",
        acceptance.receipt_id,
        acceptance.snapshot_digest,
        acceptance.scope_digest,
        item.occurrence_id,
        item.request_message_id,
        item.native_signal_id,
        item.role,
        item.source_field,
        item.trust_label,
    )


class ResourceObservationReport(DomainModel):
    schema_version: Literal["resource-observations.v1"] = "resource-observations.v1"
    acceptance: AcceptedScope
    identity_status: Literal["complete", "partial", "failed", "skipped"]
    import_complete: bool
    scoped_exchanges: Annotated[int, Field(ge=0)]
    excluded_exchanges: Annotated[int, Field(ge=0)]
    unknown_exchanges: Annotated[int, Field(ge=0)]
    observations: Annotated[
        tuple[ResourceObservation, ...], Field(max_length=MAX_OBSERVATIONS)
    ]
    excluded_signals: Annotated[int, Field(ge=0)]
    unresolved_signals: Annotated[int, Field(ge=0)]
    omitted_signals: Annotated[int, Field(ge=0)]
    incomplete: bool
    ownership_verified: Literal[False] = False
    authorization_verified: Literal[False] = False
    evidence_provenance_verified: Literal[False] = False
    finding_created: Literal[False] = False
    dispatch_enabled: Literal[False] = False
    source_scope_isolated: Literal[False] = False

    @field_validator(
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
        ids = tuple(row.id for row in self.observations)
        if ids != tuple(sorted(set(ids))):
            raise ValueError("noncanonical_observations")
        if any(
            row.id != _observation_id(self.acceptance, row) for row in self.observations
        ):
            raise ValueError("invalid_observation_identity")
        if self.incomplete != bool(
            not self.import_complete
            or self.identity_status != "complete"
            or self.excluded_exchanges
            or self.unknown_exchanges
            or self.excluded_signals
            or self.unresolved_signals
            or self.omitted_signals
        ):
            raise ValueError("invalid_completeness")
        return self


def collect_resource_observations(
    source: ImportResult, *, manifest: ScopeManifest, acceptance: AcceptedScope
) -> ResourceObservationReport:
    """Preserve native reference hints without interpreting values or equality.

    Scope is checked before running the bounded baseline pipeline. The adapter
    filters output only; the native pipeline can inspect the whole local import.
    """
    scope = classify_import_scope(manifest, source, acceptance)
    pipeline = analyze_pipeline(source)
    return _project_resource_observations(scope, pipeline)


def _project_resource_observations(scope, pipeline):
    """Private projection; native result must belong to this fresh scope."""
    acceptance = scope.acceptance
    stage = next(s for s in pipeline.stages if s.name == "identity")
    decisions = {row.occurrence_id: row for row in scope.exchanges}
    items = {}
    seen = set()
    excluded = unresolved = omitted = 0
    if stage.status in ("complete", "partial"):
        native = stage.native
        if type(native) is not IdentityAuthorizationAnalysis:
            raise ValueError("invalid_identity_stage")
        for signal in native.signals:
            if signal.semantic_role not in _ROLES:
                continue
            row = decisions.get(signal.occurrence_id)
            if (
                row is None
                or row.request_message_id != signal.message_id
                or _TRUST.get(signal.source_field) != signal.trust_label
                or signal.id in seen
            ):
                unresolved += 1
                continue
            seen.add(signal.id)
            if row.request.status != "IN_SCOPE":
                excluded += 1
                continue
            if len(items) >= MAX_OBSERVATIONS:
                omitted += 1
                continue
            item = ResourceObservation(
                id=identity(
                    "resource-observation",
                    acceptance.receipt_id,
                    acceptance.snapshot_digest,
                    acceptance.scope_digest,
                    signal.occurrence_id,
                    signal.message_id,
                    signal.id,
                    signal.semantic_role,
                    signal.source_field,
                    signal.trust_label,
                ),
                occurrence_id=signal.occurrence_id,
                request_message_id=signal.message_id,
                native_signal_id=signal.id,
                role=signal.semantic_role,
                source_field=signal.source_field,
                trust_label=signal.trust_label,
            )
            items[item.id] = item
    counts = [
        sum(row.request.status == status for row in scope.exchanges)
        for status in ("IN_SCOPE", "OUT_OF_SCOPE", "UNKNOWN")
    ]
    return ResourceObservationReport(
        acceptance=scope.acceptance,
        identity_status=stage.status,
        import_complete=scope.import_complete,
        scoped_exchanges=counts[0],
        excluded_exchanges=counts[1],
        unknown_exchanges=counts[2],
        observations=tuple(items[key] for key in sorted(items)),
        excluded_signals=excluded,
        unresolved_signals=unresolved,
        omitted_signals=omitted,
        incomplete=bool(
            not scope.import_complete
            or stage.status != "complete"
            or counts[1]
            or counts[2]
            or excluded
            or unresolved
            or omitted
        ),
    )
