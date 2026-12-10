"""Bounded local inventory of captured state snapshots and operation responses."""

from collections import defaultdict
from datetime import UTC, datetime
from typing import Annotated, Literal

from pydantic import Field, field_validator, model_validator

from srf.core.models import Digest, DomainModel
from srf.integrations.http.models import ImportResult
from srf.knowledge.scope_import import AcceptedScope, classify_import_scope
from srf.knowledge.scope_models import ScopeManifest

from ._foundation_config import FoundationError, FoundationOptions, preflight_input
from .semantic_response import SemanticOptions, _json_body
from .workflow_correlation import _temporal_bounds

MAX_ROWS = 2048
MAX_FIELDS = 128
MAX_STATE = 64
_OPTIONS = SemanticOptions(
    max_json_bytes=64 << 10,
    max_total_json_bytes=8 << 20,
    max_json_depth=16,
    max_json_nodes=2048,
)
_MUTATION_METHODS = frozenset(("POST", "PUT", "PATCH", "DELETE"))
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
Timestamp = Annotated[int, Field(ge=-62135596800000000, le=253402300799999999)]
Role = Literal["read_snapshot", "mutation_response", "barrier"]
Snapshot = Literal["available", "unavailable", "not_applicable"]


class BusinessEffectError(ValueError):
    """Fixed local diagnostic."""


class BusinessEffectRow(DomainModel):
    occurrence_id: Digest
    request_message_id: Digest
    response_message_id: Digest | None
    target_group_id: Digest
    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE", "OTHER"]
    response_status: Annotated[int, Field(ge=100, le=599)] | None
    redirect_observed: bool
    role: Role
    snapshot: Snapshot
    state_group_id: Digest | None
    exporter_bounds_us: tuple[Timestamp, Timestamp] | None

    @model_validator(mode="after")
    def consistent(self):
        if (
            self.request_message_id == self.response_message_id
            or (self.response_message_id is None and self.response_status is not None)
            or (
                self.exporter_bounds_us is not None
                and self.exporter_bounds_us[0] > self.exporter_bounds_us[1]
            )
            or (self.snapshot == "available") != (self.state_group_id is not None)
        ):
            raise ValueError("invalid_effect_row")
        expected = "barrier"
        if not self.redirect_observed:
            if self.method == "GET" and self.response_status == 200:
                expected = "read_snapshot"
            elif self.method in _MUTATION_METHODS and self.response_status in (
                200,
                201,
                204,
            ):
                expected = "mutation_response"
        if self.role != expected:
            raise ValueError("invalid_effect_role")
        if self.role == "read_snapshot" and self.snapshot == "not_applicable":
            raise ValueError("invalid_snapshot_role")
        if self.role != "read_snapshot" and self.snapshot != "not_applicable":
            raise ValueError("invalid_snapshot_role")
        return self


class BusinessEffectContext(DomainModel):
    schema_version: Literal["business-effect-context.v1"] = "business-effect-context.v1"
    acceptance: AcceptedScope
    rows: Annotated[tuple[BusinessEffectRow, ...], Field(max_length=MAX_ROWS)]
    import_complete: bool
    scoped_exchanges: Annotated[int, Field(ge=0, le=MAX_ROWS)]
    excluded_exchanges: Annotated[int, Field(ge=0, le=MAX_ROWS)]
    unknown_exchanges: Annotated[int, Field(ge=0, le=MAX_ROWS)]
    unprojected_exchanges: Annotated[int, Field(ge=0, le=MAX_ROWS)]
    unavailable_snapshots: Annotated[int, Field(ge=0, le=MAX_ROWS)]
    unknown_intervals: Annotated[int, Field(ge=0, le=MAX_ROWS)]
    unknown_responses: Annotated[int, Field(ge=0, le=MAX_ROWS)]
    incomplete: bool
    backend_effect_verified: Literal[False] = False
    resource_identity_verified: Literal[False] = False
    causality_verified: Literal[False] = False
    authorization_verified: Literal[False] = False
    evidence_provenance_verified: Literal[False] = False
    finding_created: Literal[False] = False
    dispatch_enabled: Literal[False] = False

    @field_validator(
        "backend_effect_verified",
        "resource_identity_verified",
        "causality_verified",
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
        refs = tuple(r.occurrence_id for r in self.rows)
        messages = [
            m
            for r in self.rows
            for m in (r.request_message_id, r.response_message_id)
            if m is not None
        ]
        targets, states = defaultdict(list), defaultdict(list)
        for row in self.rows:
            targets[row.target_group_id].append(row.occurrence_id)
            if row.state_group_id is not None:
                states[row.state_group_id].append(row)
        if (
            refs != tuple(sorted(set(refs)))
            or len(messages) != len(set(messages))
            or any(g != min(members) for g, members in targets.items())
            or any(
                g != min(r.occurrence_id for r in members)
                or len({r.target_group_id for r in members}) != 1
                for g, members in states.items()
            )
            or self.scoped_exchanges != len(refs) + self.unprojected_exchanges
            or self.scoped_exchanges + self.excluded_exchanges + self.unknown_exchanges
            > MAX_ROWS
            or self.unavailable_snapshots
            != sum(r.snapshot == "unavailable" for r in self.rows)
            or self.unknown_intervals
            != sum(r.exporter_bounds_us is None for r in self.rows)
            or self.unknown_responses
            != sum(r.response_status is None for r in self.rows)
            or self.acceptance.analyst_accepted is not True
            or self.acceptance.authorization_verified is not False
        ):
            raise ValueError("invalid_effect_context")
        if self.incomplete != bool(
            not self.import_complete
            or self.excluded_exchanges
            or self.unknown_exchanges
            or self.unprojected_exchanges
            or self.unavailable_snapshots
            or self.unknown_intervals
            or self.unknown_responses
        ):
            raise ValueError("invalid_effect_completeness")
        return self


def _microseconds(value):
    delta = value - _EPOCH
    return (delta.days * 86400 + delta.seconds) * 1000000 + delta.microseconds


def prepare_business_effect_context(
    source: ImportResult, *, manifest: ScopeManifest, acceptance: AcceptedScope
) -> BusinessEffectContext:
    """Inventory exact-target groups; do not infer state changes or effects."""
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
            "effect_input_limit"
            if exc.args == ("input_limit",)
            else "invalid_effect_input"
        )
    except (
        ValueError,
        TypeError,
        AttributeError,
        KeyError,
        OverflowError,
        RecursionError,
    ):
        error = "invalid_effect_input"
    if error is not None:
        raise BusinessEffectError(error)
    scope = classify_import_scope(manifest, source, acceptance)
    exchanges = {e.occurrence_id: e for e in source.exchanges}
    targets, states = defaultdict(list), defaultdict(list)
    projected = []
    remaining = _OPTIONS.max_total_json_bytes
    scoped = excluded = unknown = unprojected = 0
    for decision in scope.exchanges:
        if decision.request.status == "OUT_OF_SCOPE":
            excluded += 1
            continue
        if decision.request.status != "IN_SCOPE":
            unknown += 1
            continue
        scoped += 1
        exchange = exchanges[decision.occurrence_id]
        requests = tuple(m for m in exchange.messages if m.core.direction == "request")
        responses = tuple(
            m for m in exchange.messages if m.core.direction == "response"
        )
        if (
            len(requests) != 1
            or len(responses) > 1
            or requests[0].core.id != decision.request_message_id
            or type(requests[0].url) is not str
            or not 0 < len(requests[0].url) <= 8192
        ):
            unprojected += 1
            continue
        request = requests[0]
        response = responses[0] if responses else None
        url = request.url
        ref = exchange.occurrence_id
        method = (
            request.method if request.method in _MUTATION_METHODS | {"GET"} else "OTHER"
        )
        status = response.status if response is not None else None
        if type(status) is not int or not 100 <= status <= 599:
            status = None
        role, snapshot, state = "barrier", "not_applicable", None
        if decision.redirect is None and method == "GET" and status == 200:
            role, snapshot = "read_snapshot", "unavailable"
            root, parsed, used = _json_body(response, _OPTIONS, remaining)
            remaining = max(0, remaining - used)
            if parsed == "parsed" and type(root) is dict and len(root) <= MAX_FIELDS:
                candidate = root.get("state")
                # Status is not assumed to be a synonym for state.
                if type(candidate) is str and 0 < len(candidate) <= MAX_STATE:
                    state, snapshot = candidate, "available"
        elif (
            decision.redirect is None
            and method in _MUTATION_METHODS
            and status in (200, 201, 204)
        ):
            role = "mutation_response"
        bounds = _temporal_bounds(exchange)
        targets[url].append(ref)
        if state is not None:
            states[(url, state)].append(ref)
        projected.append(
            (
                url,
                state,
                dict(
                    occurrence_id=ref,
                    request_message_id=request.core.id,
                    response_message_id=response.core.id
                    if response is not None
                    else None,
                    method=method,
                    response_status=status,
                    redirect_observed=decision.redirect is not None,
                    role=role,
                    snapshot=snapshot,
                    exporter_bounds_us=tuple(_microseconds(t) for t in bounds)
                    if bounds
                    else None,
                ),
            )
        )
    target_ids = {k: min(v) for k, v in targets.items()}
    state_ids = {k: min(v) for k, v in states.items()}
    rows = tuple(
        sorted(
            (
                BusinessEffectRow(
                    **fields,
                    target_group_id=target_ids[url],
                    state_group_id=state_ids.get((url, state)),
                )
                for url, state, fields in projected
            ),
            key=lambda row: row.occurrence_id,
        )
    )
    unavailable = sum(r.snapshot == "unavailable" for r in rows)
    untimed = sum(r.exporter_bounds_us is None for r in rows)
    unknown_responses = sum(r.response_status is None for r in rows)
    return BusinessEffectContext(
        acceptance=scope.acceptance,
        rows=rows,
        import_complete=scope.import_complete,
        scoped_exchanges=scoped,
        excluded_exchanges=excluded,
        unknown_exchanges=unknown,
        unprojected_exchanges=unprojected,
        unavailable_snapshots=unavailable,
        unknown_intervals=untimed,
        unknown_responses=unknown_responses,
        incomplete=bool(
            not scope.import_complete
            or excluded
            or unknown
            or unprojected
            or unavailable
            or untimed
            or unknown_responses
        ),
    )
