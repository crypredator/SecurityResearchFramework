"""Single-pass passive discovery context. No hypothesis or proof promotion."""

from typing import Annotated, Literal

from pydantic import Field, field_validator, model_validator

from srf.core.models import Digest, DomainModel
from srf.integrations.http.models import ImportResult
from srf.knowledge.scope_import import AcceptedScope, classify_import_scope
from srf.knowledge.scope_models import ScopeManifest

from .hypothesis_models import HypothesisError
from .passive_catalog import MAX_ITEMS, PassiveCatalog, _project_catalog
from .pipeline import analyze_pipeline

MAX_CONTEXT_OCCURRENCES = 2048

Detail = Literal[
    "not_available",
    "credential",
    "personal_data",
    "financial_data",
    "cryptographic_material",
    "subject_equals_user_reference",
    "subject_equals_resource_reference",
    "tenant_equals_tenant_reference",
    "resource_owner_hint_equals_resource_reference",
    "exporter_interval_ordering_candidate",
]
Method = Literal["GET", "PATCH", "OTHER"]
ResponseClass = Literal["1xx", "2xx", "3xx", "4xx", "5xx", "UNKNOWN"]


class DiscoverySignalDetail(DomainModel):
    signal_id: Digest
    detail: Detail


class DiscoveryOccurrence(DomainModel):
    occurrence_id: Digest
    method: Method
    response_class: ResponseClass


class DiscoveryContext(DomainModel):
    schema_version: Literal["discovery-context.v1"] = "discovery-context.v1"
    catalog: PassiveCatalog
    details: Annotated[tuple[DiscoverySignalDetail, ...], Field(max_length=MAX_ITEMS)]
    occurrences: Annotated[
        tuple[DiscoveryOccurrence, ...], Field(max_length=MAX_CONTEXT_OCCURRENCES)
    ]
    finding_created: Literal[False] = False
    semantic_applicability_verified: Literal[False] = False
    source_scope_isolated: Literal[False] = False

    @field_validator(
        "finding_created",
        "semantic_applicability_verified",
        "source_scope_isolated",
        mode="before",
    )
    @classmethod
    def exact_false(cls, value):
        if value is not False:
            raise ValueError("invalid_authority_flag")
        return value

    @model_validator(mode="after")
    def exact_projection(self):
        items = self.catalog.items
        ids = {x.id for x in items}
        if len(ids) != len(items) or tuple(x.signal_id for x in self.details) != tuple(
            sorted(ids)
        ):
            raise ValueError("invalid_discovery_details")
        refs = {ref for item in items for ref in item.occurrence_ids}
        if tuple(x.occurrence_id for x in self.occurrences) != tuple(sorted(refs)):
            raise ValueError("invalid_discovery_occurrences")
        kinds = {item.id: item.kind for item in items}
        for detail in self.details:
            kind = kinds[detail.signal_id]
            if detail.detail == "not_available":
                continue
            if kind == "sensitive_response_pattern" and detail.detail in (
                "credential",
                "personal_data",
                "financial_data",
                "cryptographic_material",
            ):
                continue
            if kind == "identity_relation" and detail.detail in (
                "subject_equals_user_reference",
                "subject_equals_resource_reference",
                "tenant_equals_tenant_reference",
                "resource_owner_hint_equals_resource_reference",
            ):
                continue
            if (
                kind == "state_transition_hint"
                and detail.detail == "exporter_interval_ordering_candidate"
            ):
                continue
            raise ValueError("invalid_discovery_detail_kind")
        return self


def _response_class(messages):
    responses = [m for m in messages if m.core.direction == "response"]
    if len(responses) != 1:
        return "UNKNOWN"
    status = responses[0].status
    if type(status) is int and 100 <= status <= 599:
        return f"{status // 100}xx"
    return "UNKNOWN"


def prepare_discovery_context(
    source: ImportResult, *, manifest: ScopeManifest, acceptance: AcceptedScope
) -> DiscoveryContext:
    """Project only fixed labels and linked, scoped occurrence identities.

    Native analysis runs once. The result is not a signed snapshot and does
    not establish all transitive source dependencies or assertion truth.
    """
    scope = classify_import_scope(manifest, source, acceptance)
    pipeline = analyze_pipeline(source)
    return _project_discovery_context(source, scope, pipeline)


def _project_discovery_context(source, scope, pipeline):
    """Private projection of a freshly computed native analysis."""
    catalog = _project_catalog(scope, pipeline)
    native_details = {}
    # Only retain labels for native IDs admitted to the projected catalog.
    wanted = {(item.kind, item.native_id) for item in catalog.items}
    for stage in pipeline.stages:
        if stage.status not in ("complete", "partial") or stage.native is None:
            continue
        if stage.name == "sensitive":
            rows = (
                (x.id, x.data_class)
                for x in stage.native.evidence
                if x.direction == "response"
            )
            kind = "sensitive_response_pattern"
        elif stage.name == "identity":
            rows = ((x.id, x.relation) for x in stage.native.candidate_relations)
            kind = "identity_relation"
        elif stage.name == "business":
            rows = ((x.id, x.basis) for x in stage.native.transitions)
            kind = "state_transition_hint"
        else:
            continue
        for key, label in rows:
            if (kind, key) in wanted:
                if (kind, key) in native_details:
                    raise HypothesisError("ambiguous_native_detail")
                native_details[kind, key] = label
    refs = {ref for item in catalog.items for ref in item.occurrence_ids}
    if len(refs) > MAX_CONTEXT_OCCURRENCES:
        raise HypothesisError("reference_limit")
    exchanges = {row.occurrence_id: row for row in source.exchanges}
    occurrences = []
    for ref in sorted(refs):
        row = exchanges.get(ref)
        if row is None:
            raise HypothesisError("invalid_discovery_reference")
        requests = [m for m in row.messages if m.core.direction == "request"]
        if len(requests) != 1:
            raise HypothesisError("invalid_discovery_reference")
        method = requests[0].method
        occurrences.append(
            DiscoveryOccurrence(
                occurrence_id=ref,
                method=method if method in ("GET", "PATCH") else "OTHER",
                response_class=_response_class(row.messages),
            )
        )
    return DiscoveryContext(
        catalog=catalog,
        details=tuple(
            DiscoverySignalDetail(
                signal_id=item.id,
                detail=native_details.get((item.kind, item.native_id), "not_available"),
            )
            for item in sorted(catalog.items, key=lambda x: x.id)
        ),
        occurrences=tuple(occurrences),
    )
