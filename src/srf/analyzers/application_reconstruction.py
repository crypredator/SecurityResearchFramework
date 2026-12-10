"""G2a: typed observed target/operation memberships and existing reference hints."""

from collections import defaultdict
from typing import Annotated, Literal

from pydantic import Field, field_validator, model_validator

from srf.core.models import Digest, DomainModel
from srf.integrations.http.models import ImportResult
from srf.knowledge.scope_import import AcceptedScope
from srf.knowledge.scope_models import ScopeManifest

from ._shared_application_analysis import _analyze_application
from .evidence_dependency_models import MAX_OCCURRENCES, EvidenceDependencyReport
from .resource_observations import ResourceObservationReport

Method = Literal[
    "GET",
    "POST",
    "PUT",
    "PATCH",
    "DELETE",
    "HEAD",
    "OPTIONS",
    "TRACE",
    "CONNECT",
    "OTHER",
]
_METHODS = frozenset(
    ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE", "CONNECT")
)
Count = Annotated[int, Field(ge=0, le=MAX_OCCURRENCES)]


class ApplicationReconstructionError(ValueError):
    """Fixed diagnostic for invalid local application projection."""


class ApplicationOccurrence(DomainModel):
    occurrence_id: Digest
    request_message_id: Digest
    target_group_id: Digest
    operation_group_id: Digest
    method: Method


class ApplicationReconstruction(DomainModel):
    schema_version: Literal["application-reconstruction.g2a.v1"] = (
        "application-reconstruction.g2a.v1"
    )
    graph: EvidenceDependencyReport
    references: ResourceObservationReport
    rows: Annotated[
        tuple[ApplicationOccurrence, ...], Field(max_length=MAX_OCCURRENCES)
    ]
    target_count: Count
    operation_count: Count
    incomplete: bool
    resource_identity_verified: Literal[False] = False
    subject_identity_verified: Literal[False] = False
    policy_verified: Literal[False] = False
    authorization_verified: Literal[False] = False
    evidence_provenance_verified: Literal[False] = False
    finding_created: Literal[False] = False
    dispatch_enabled: Literal[False] = False

    @field_validator(
        "resource_identity_verified",
        "subject_identity_verified",
        "policy_verified",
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
        if (
            self.graph.context.acceptance != self.references.acceptance
            or tuple(r.occurrence_id for r in self.rows)
            != self.graph.context.occurrence_ids
            or len(self.rows) != self.references.scoped_exchanges
            or self.incomplete != (self.graph.incomplete or self.references.incomplete)
        ):
            raise ValueError("invalid_application_binding")
        targets, operations = defaultdict(list), defaultdict(list)
        requests = {}
        for row in self.rows:
            targets[row.target_group_id].append(row)
            operations[row.operation_group_id].append(row)
            requests[row.occurrence_id] = row.request_message_id
        if (
            self.target_count != len(targets)
            or self.operation_count != len(operations)
            or len(set(requests.values())) != len(requests)
            or any(
                group != min(r.occurrence_id for r in members)
                for group, members in targets.items()
            )
            or any(
                group != min(r.occurrence_id for r in members)
                or len({(r.target_group_id, r.method) for r in members}) != 1
                for group, members in operations.items()
            )
            or any(
                requests.get(ref.occurrence_id) != ref.request_message_id
                for ref in self.references.observations
            )
        ):
            raise ValueError("invalid_application_membership")
        # Closed standard methods form exactly one operation per target.
        known = {
            (members[0].target_group_id, members[0].method)
            for members in operations.values()
            if members[0].method != "OTHER"
        }
        if len(known) != sum(
            members[0].method != "OTHER" for members in operations.values()
        ):
            raise ValueError("invalid_application_operation")
        return self


def reconstruct_application(
    source: ImportResult, *, manifest: ScopeManifest, acceptance: AcceptedScope
) -> ApplicationReconstruction:
    """Fresh local graph and A1 hints; exact target equality is not identity."""
    scope, graph, references = _analyze_application(
        source, manifest=manifest, acceptance=acceptance
    )
    return _assemble_application(source, scope, graph, references)


def _assemble_application(source, scope, graph, references):
    if not scope.acceptance == graph.context.acceptance == references.acceptance:
        raise ApplicationReconstructionError("invalid_application_binding")
    exchanges = {e.occurrence_id: e for e in source.exchanges}
    target_members, operation_members = defaultdict(list), defaultdict(list)
    projected = []
    for decision in scope.exchanges:
        if decision.request.status != "IN_SCOPE":
            continue
        exchange = exchanges[decision.occurrence_id]
        requests = tuple(m for m in exchange.messages if m.core.direction == "request")
        if (
            len(requests) != 1
            or requests[0].core.id != decision.request_message_id
            or type(requests[0].url) is not str
            or not 0 < len(requests[0].url) <= 8192
            or type(requests[0].method) is not str
            or not 0 < len(requests[0].method) <= 8192
        ):
            raise ApplicationReconstructionError("invalid_application_source")
        request = requests[0]
        ref = exchange.occurrence_id
        url, method = request.url, request.method
        target_members[url].append(ref)
        operation_members[(url, method)].append(ref)
        projected.append((ref, request.core.id, url, method))
    targets = {key: min(members) for key, members in target_members.items()}
    operations = {key: min(members) for key, members in operation_members.items()}
    rows = tuple(
        sorted(
            (
                ApplicationOccurrence(
                    occurrence_id=ref,
                    request_message_id=message,
                    target_group_id=targets[url],
                    operation_group_id=operations[(url, method)],
                    method=method if method in _METHODS else "OTHER",
                )
                for ref, message, url, method in projected
            ),
            key=lambda row: row.occurrence_id,
        )
    )
    return ApplicationReconstruction(
        graph=graph,
        references=references,
        rows=rows,
        target_count=len(targets),
        operation_count=len(operations),
        incomplete=graph.incomplete or references.incomplete,
    )
