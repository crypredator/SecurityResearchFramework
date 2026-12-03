"""Offline lifecycle observations from one HAR import (ruleset 14.1/v1)."""

import re
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal
from urllib.parse import urlsplit

from pydantic import Field, StringConstraints, model_validator

from srf.analyzers.semantic_response import _json_body
from srf.analyzers.sensitive_data import (
    _FINANCIAL_FIELDS,
    _PII_FIELDS,
    _SECRET_FIELDS,
)
from srf.core.models import Digest, DomainModel, identity
from srf.integrations.http.har import PROFILE
from srf.integrations.http.models import ImportResult

COLLECTIONS = tuple(
    (
        "accounts orders documents projects invoices files records items resources "
        "users customers members tenants organizations workspaces"
    ).split()
)
FIELDS = tuple(
    "status state phase lifecycle_status lifecycle_state version revision".split()
)
LABELS = tuple(
    (
        "pending active inactive approved rejected paid unpaid processing completed "
        "failed cancelled canceled draft submitted open closed archived expired "
        "suspended locked deleted enabled disabled created"
    ).split()
)
IDS = ("resource_id", "object_id", "entity_id", "uuid", "id")
METHODS = {
    "GET": "read_candidate",
    "HEAD": "read_candidate",
    "POST": "create_or_action_candidate",
    "PATCH": "update_candidate",
    "PUT": "update_candidate",
    "DELETE": "delete_candidate",
}
ID_PATTERN = re.compile(
    r"(?:[0-9]{1,12}|[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12})"
)
namespace = "business-logic-14.1-v1"


class BusinessLogicOptions(DomainModel):
    max_exchanges: Annotated[int, Field(ge=1, le=10000)] = 1000
    max_url_bytes: Annotated[int, Field(ge=1, le=32768)] = 4096
    max_json_bytes: Annotated[int, Field(ge=1, le=1048576)] = 65536
    max_total_bytes: Annotated[int, Field(ge=1, le=16777216)] = 1048576
    max_json_depth: Annotated[int, Field(ge=1, le=64)] = 16
    max_json_nodes: Annotated[int, Field(ge=1, le=16384)] = 2048
    max_fields: Annotated[int, Field(ge=1, le=65536)] = 4096
    max_comparisons: Annotated[int, Field(ge=1, le=65536)] = 4096
    max_diagnostics: Annotated[int, Field(ge=1, le=1024)] = 100


ProfileName = Annotated[
    str, StringConstraints(pattern=r"^[A-Za-z][A-Za-z0-9_-]{0,39}$")
]
Vocabulary = Annotated[tuple[ProfileName, ...], Field(max_length=48)]
PUBLIC_WORDS = frozenset(
    (
        *FIELDS,
        *LABELS,
        *COLLECTIONS,
        *IDS,
        "tenant_id",
        "shipment",
        "shipments",
        "shipment_id",
        "shipping_state",
        "dispatched",
        "warehouse_id",
        "shipping",
        "generic-resource",
    )
)


def _normalized_profile_name(value: str) -> str:
    """Canonicalize field vocabulary exactly like the PHASE 13 field classifier."""
    value = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", value)
    return re.sub(r"[^a-zA-Z0-9]+", "_", value).strip("_").lower()


# Reuse PHASE 13's authoritative named-field classes. A few conservative aliases
# preserve prior protection or cover common financial/IP naming variants that
# the PHASE 13 field sets intentionally do not classify as a data class.
_SENSITIVE_PROFILE_FIELDS = frozenset(
    _normalized_profile_name(name)
    for name in _SECRET_FIELDS | _PII_FIELDS | _FINANCIAL_FIELDS
) | frozenset(
    {
        "account_number",
        "account_no",
        "card_no",
        "cc_number",
        "credit_card_number",
        "ip_address",
        "jwt",
        "payment_card_number",
        "signature",
        "user_name",
        "username",
        "bearer",
    }
)


def _is_sensitive_profile_name(value: str) -> bool:
    return _normalized_profile_name(value) in _SENSITIVE_PROFILE_FIELDS


def _public(word, vocabulary, role):
    """Unreviewed vocabulary is referenced by profile ordinal, never echoed."""
    return word if word in PUBLIC_WORDS else f"{role}@{vocabulary.index(word)}"


class LifecycleProfile(DomainModel):
    """Version top-level JSON mappings, including their ordinal order.

    Bump the profile version when changing its mappings. Endpoint intent overrides
    and query/form mappings are outside this MVP.
    """

    profile_id: ProfileName = "generic-resource"
    version: Annotated[
        str, StringConstraints(pattern=r"^[0-9]{1,3}(\.[0-9]{1,3}){0,2}$")
    ] = "1"
    collections: Vocabulary = COLLECTIONS
    state_fields: Vocabulary = FIELDS
    safe_labels: Vocabulary = LABELS
    resource_fields: Vocabulary = IDS
    tenant_fields: Vocabulary = ("tenant_id",)

    @model_validator(mode="after")
    def safe_vocabulary(self):
        for selected in (
            self.collections,
            self.state_fields,
            self.safe_labels,
            self.resource_fields,
            self.tenant_fields,
            (self.profile_id,),
        ):
            if len(set(selected)) != len(selected) or any(
                _is_sensitive_profile_name(x) for x in selected
            ):
                raise ValueError("unsafe or duplicate lifecycle vocabulary")
        keys = self.state_fields + self.resource_fields + self.tenant_fields
        if len(set(keys)) != len(keys):
            raise ValueError("ambiguous field mappings")
        return self


class Ref(DomainModel):
    id: Digest
    occurrence_id: Digest
    message_id: Digest
    selector: str


class OperationIntentCandidate(Ref):
    intent: str
    basis: Literal["request_method"] = "request_method"


class ResourceIdentityCandidate(Ref):
    inputs: tuple[Ref, ...]
    collection: str
    tenant_known: bool
    group_id: Digest | None = None


class RequestedStateHint(Ref):
    pointer: str | None
    member_ordinal: int
    value_type: str
    label: str | None


class ObservedStateField(Ref):
    pointer: str | None
    member_ordinal: int
    value_type: str
    label: str | None


class StateSnapshot(DomainModel):
    consistency: Literal["unknown"] = "unknown"
    id: Digest
    resource_id: Digest
    fields: tuple[ObservedStateField, ...]
    completeness: Literal["partial"] = "partial"


class StateTransitionCandidate(DomainModel):
    id: Digest
    earlier_field: Digest
    later_field: Digest
    basis: Literal["exporter_interval_ordering_candidate"] = (
        "exporter_interval_ordering_candidate"
    )
    alternatives: tuple[str, ...] = (
        "cache",
        "different_projection",
        "intervening_event",
    )


class ObservedExchangeEvent(DomainModel):
    id: Digest
    receipt_id: Digest
    blob_id: Digest
    occurrence_id: Digest
    position: int
    selector: str
    message_ids: tuple[Digest, ...]
    start: datetime | None
    end: datetime | None
    timestamp_resolution_available: bool
    clock_uncertainty: Literal["unknown"] = "unknown"
    business_result: Literal["unknown"] = "unknown"


class BusinessDiagnostic(DomainModel):
    code: str
    position: int | None


class Summary(DomainModel):
    input_exchanges: int
    emitted_events: int
    skipped_exchanges: int
    diagnostic_count: int
    skipped_fields: int
    skipped_comparisons: int


class BusinessLogicAnalysis(DomainModel):
    ruleset: str = namespace
    profile_id: Digest
    profile_version: str
    status: Literal["complete", "partial", "failed"]
    events: tuple[ObservedExchangeEvent, ...]
    intents: tuple[OperationIntentCandidate, ...]
    resources: tuple[ResourceIdentityCandidate, ...]
    requested: tuple[RequestedStateHint, ...]
    observed: tuple[ObservedStateField, ...]
    snapshots: tuple[StateSnapshot, ...]
    transitions: tuple[StateTransitionCandidate, ...]
    diagnostics: tuple[BusinessDiagnostic, ...]
    summary: Summary


def _interval(exchange):
    """Require an explicit offset and subsecond resolution. Pad bounds for rounding."""
    stamp = exchange.started or ""
    match = re.fullmatch(
        r"[0-9]{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.(\d{1,6}))?"
        r"(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)",
        stamp,
        re.ASCII,
    )
    try:
        if not match or stamp.endswith("-00:00"):
            return None, None, None
        start = datetime.fromisoformat(stamp).astimezone(UTC)
        if exchange.duration_ms is None or exchange.duration_ms < 0:
            return start, None, None
        end = start + timedelta(milliseconds=exchange.duration_ms)
        fraction = match.group(1)
        if not fraction:
            return start, end, None
        margin = timedelta(microseconds=10 ** (6 - len(fraction))) + timedelta(
            milliseconds=1
        )
        return start, end, (start - margin, end + margin)
    except (ValueError, OverflowError):
        return None, None, None


def _identifier(v):
    return (type(v) is int and 0 <= v < 10**12) or (
        isinstance(v, str) and ID_PATTERN.fullmatch(v) is not None
    )


def _route(url, profile, limit):
    """Accept an exact collection route, optionally scoped by /tenants/<id>."""
    if not url:
        return None
    if len(url) > limit or len(url.encode("utf8", "surrogatepass")) > limit:
        raise ValueError("url_limit")
    u = urlsplit(url)
    if u.scheme not in ("http", "https") or not u.hostname or u.username is not None:
        return None
    parts = u.path.split("/")[1:]
    tenant = None
    if len(parts) >= 3 and parts[0] == "tenants" and _identifier(parts[1]):
        tenant = parts[1]
        parts = parts[2:]
    if len(parts) not in (1, 2) or parts[0] not in profile.collections:
        return None
    rid = parts[1] if len(parts) == 2 else None
    if rid is not None and not _identifier(rid):
        return None
    port = u.port if u.port is not None else (443 if u.scheme == "https" else 80)
    return (u.scheme, u.hostname, port), parts[0], tenant, rid


def analyze_business_logic(
    import_result: ImportResult,
    options: BusinessLogicOptions | None = None,
    profile: LifecycleProfile | None = None,
) -> BusinessLogicAnalysis:
    """Validate current-exchange membership before deriving any source-linked result."""
    opts = options or BusinessLogicOptions()
    profile = profile or LifecycleProfile()

    def sid(kind, *parts):
        return identity(namespace, profile.profile_id, profile.version, kind, *parts)

    events = []
    intents = []
    requested = []
    all_observed = []
    resources = []
    snapshots = []
    transitions = []
    diagnostics = []
    count = skipped_fields = skipped_comparisons = field_count = 0

    def issue(code, pos=None):
        nonlocal count
        count += 1
        if len(diagnostics) < opts.max_diagnostics:
            diagnostics.append(BusinessDiagnostic(code=code, position=pos))

    case = import_result.case
    receipt = import_result.receipt
    rows = {r.id: r for r in case.occurrences}
    messages = {m.id: m for m in case.messages}
    valid = (
        receipt is not None
        and receipt in case.receipts
        and receipt.case == case.case
        and any(b.id == receipt.blob_id for b in case.blobs)
    )
    linked = {
        link.occurrence_id
        for link in case.receipt_occurrence_links
        if valid and link.receipt_id == receipt.id
    }
    failed = not valid or import_result.status == "failed"
    if failed or import_result.status == "partial":
        issue("invalid_receipt_or_import" if failed else "partial_import")
    exchanges = import_result.exchanges
    if len(exchanges) > opts.max_exchanges:
        issue("exchange_limit")
    remaining = opts.max_total_bytes
    groups = defaultdict(list)
    comparisons = 0
    seen = set()
    for ex in () if failed else exchanges[: opts.max_exchanges]:
        pos = ex.position
        row = rows.get(ex.occurrence_id)
        if (
            row is None
            or row.id not in linked
            or row.case != case.case
            or row.blob_id != receipt.blob_id
            or row.position != pos
            or row.locator_profile != PROFILE
            or row.id in seen
            or len(ex.messages) > 2
        ):
            issue("invalid_exchange", pos)
            continue
        base = f"/log/entries/{pos}"
        pair = {}
        for m in ex.messages:
            c = m.core
            d = c.direction
            if (
                d not in ("request", "response")
                or d in pair
                or c.protocol != "HTTP"
                or c.position != int(d == "response")
                or messages.get(c.id) != c
                or row.id not in c.occurrence_ids
                or m.selector != base + "/" + d
            ):
                break
            pair[d] = m
        if len(pair) != len(ex.messages):
            issue("invalid_message", pos)
            continue
        seen.add(row.id)
        start, end, interval = _interval(ex)
        if interval is None:
            issue("unknown_interval", pos)
        events.append(
            ObservedExchangeEvent(
                id=sid("event", row.id),
                receipt_id=receipt.id,
                blob_id=row.blob_id,
                occurrence_id=row.id,
                position=pos,
                selector=base,
                message_ids=tuple(m.core.id for m in pair.values()),
                start=start,
                end=end,
                timestamp_resolution_available=interval is not None,
            )
        )
        if len(pair) != 2:
            issue("missing_side", pos)
        route = None
        req = pair.get("request")
        if req:
            intents.append(
                OperationIntentCandidate(
                    id=sid("intent", row.id, req.core.id),
                    occurrence_id=row.id,
                    message_id=req.core.id,
                    selector=req.selector + "/method",
                    intent=METHODS.get(req.method, "unknown"),
                )
            )
            try:
                route = _route(req.url, profile, opts.max_url_bytes)
            except ValueError:
                issue("invalid_or_large_url", pos)
        for direction, m in pair.items():
            root = {}
            if m.body.state == "parse_error":
                issue("body_parse_error", pos)
                continue
            if m.body.state not in ("empty", "omitted"):
                root, state, used = _json_body(m, opts, remaining)
                remaining = max(0, remaining - used)
                if state != "parsed":
                    issue(state, pos)
                    continue
            if not isinstance(root, dict):
                continue
            observed = []
            comparable = {}
            ordinals = {k: i for i, k in enumerate(root)}
            for name in profile.state_fields:
                if name not in root:
                    continue
                if field_count >= opts.max_fields:
                    skipped_fields += 1
                    issue("field_limit", pos)
                    continue
                v = root[name]
                label = (
                    _public(v, profile.safe_labels, "label")
                    if isinstance(v, str) and v in profile.safe_labels
                    else None
                )
                safe_name = _public(name, profile.state_fields, "state_field")
                field_type = (
                    RequestedStateHint if direction == "request" else ObservedStateField
                )
                field = field_type(
                    id=sid(direction, row.id, m.core.id, name),
                    occurrence_id=row.id,
                    message_id=m.core.id,
                    selector=m.selector
                    + ("/postData/text" if direction == "request" else "/content/text"),
                    pointer="/" + safe_name if name in PUBLIC_WORDS else None,
                    member_ordinal=ordinals[name],
                    value_type=type(v).__name__,
                    label=label,
                )
                field_count += 1
                if direction == "request":
                    requested.append(field)
                else:
                    observed.append(field)
                    all_observed.append(field)
                    if label is not None or (
                        name in ("revision", "version")
                        and type(v) is int
                        and 0 <= v < 10**9
                    ):
                        comparable[name] = (field.id, v)
            if direction != "response" or not route:
                continue
            origin, collection, tenant, path_id = route
            refs = [(k, root[k]) for k in profile.resource_fields if k in root]
            values = [v for _, v in refs] + ([path_id] if path_id is not None else [])
            if not values or not all(
                _identifier(v) and type(v) is type(values[0]) and v == values[0]
                for v in values
            ):
                issue("unknown_resource", pos)
                continue
            tenant_refs = [k for k in profile.tenant_fields if k in root]
            tenants = [root[k] for k in tenant_refs]
            if tenant is not None:
                tenants.append(tenant)
            if tenants and not all(
                _identifier(t) and type(t) is type(tenants[0]) and t == tenants[0]
                for t in tenants
            ):
                issue("ambiguous_tenant", pos)
                continue
            tenant = tenants[0] if tenants else None

            def evidence(message, selector):
                return Ref(
                    id=sid("identity-input", row.id, message.core.id, selector),
                    occurrence_id=row.id,
                    message_id=message.core.id,
                    selector=selector,
                )

            route_ref = evidence(req, req.selector + "/url")
            inputs = [route_ref]
            for field in [k for k, _ in refs] + tenant_refs:
                suffix = (
                    "#/" + field
                    if field in PUBLIC_WORDS
                    else f"@member/{ordinals[field]}"
                )
                inputs.append(evidence(m, m.selector + "/content/text" + suffix))
            primary = inputs[1] if refs else route_ref
            resource = ResourceIdentityCandidate(
                id=sid("resource", row.id, *(ref.id for ref in inputs)),
                occurrence_id=row.id,
                message_id=primary.message_id,
                selector=primary.selector,
                inputs=tuple(inputs),
                collection=_public(collection, profile.collections, "collection"),
                tenant_known=tenant is not None,
            )
            index = len(resources)
            resources.append(resource)
            if observed:
                snapshots.append(
                    StateSnapshot(
                        id=sid("snapshot", row.id, m.core.id),
                        resource_id=resource.id,
                        fields=tuple(observed),
                    )
                )
            if tenant is not None:
                groups[
                    origin, collection, type(tenant), tenant, type(values[0]), values[0]
                ].append((index, interval, comparable))

    # Group IDs use evidence membership only. Compare adjacent disjoint intervals;
    # neither capture order nor an unknown clock can supply a missing temporal edge.
    for members in groups.values():
        group = sid("group", *sorted(resources[i].id for i, _, _ in members))
        for i, _, _ in members:
            resources[i] = resources[i].model_copy(update={"group_id": group})
        timed = sorted((bounds, i, fields) for i, bounds, fields in members if bounds)
        for (a, _, left), (b, _, right) in zip(timed, timed[1:]):
            if a[1] >= b[0]:
                continue
            for key in sorted(left.keys() & right.keys()):
                if comparisons >= opts.max_comparisons:
                    skipped_comparisons += 1
                    issue("comparison_limit")
                    continue
                comparisons += 1
                first, x = left[key]
                second, y = right[key]
                if type(x) is type(y) and x != y:
                    transitions.append(
                        StateTransitionCandidate(
                            id=sid("transition", first, second),
                            earlier_field=first,
                            later_field=second,
                        )
                    )
    return BusinessLogicAnalysis(
        profile_id=identity("lifecycle-profile", profile.profile_id, profile.version),
        profile_version=profile.version,
        status="failed" if failed else "partial" if count else "complete",
        events=tuple(events),
        intents=tuple(intents),
        requested=tuple(requested),
        observed=tuple(all_observed),
        resources=tuple(resources),
        snapshots=tuple(snapshots),
        transitions=tuple(transitions),
        diagnostics=tuple(diagnostics),
        summary=Summary(
            input_exchanges=len(exchanges),
            emitted_events=len(events),
            skipped_exchanges=len(exchanges) - len(events),
            diagnostic_count=count,
            skipped_fields=skipped_fields,
            skipped_comparisons=skipped_comparisons,
        ),
    )
