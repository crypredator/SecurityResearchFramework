"""Bounded offline inventory of explicit JSON hypermedia references."""

from typing import Annotated, Literal
from urllib.parse import urlsplit

from pydantic import Field, field_validator, model_validator

from srf.core.models import Digest, DomainModel, identity
from srf.knowledge.scope_import import AcceptedScope
from srf.knowledge.scope_matcher import match_scope

from .semantic_response import SemanticOptions, _json_body

MAX_LINKS = 512
MAX_PER_RESPONSE = 64
MAX_ROWS = 2048
_OPTIONS = SemanticOptions(
    max_json_bytes=64 << 10,
    max_total_json_bytes=8 << 20,
    max_json_depth=16,
    max_json_nodes=2048,
)
Count = Annotated[int, Field(ge=0, le=MAX_ROWS * 2048)]
LinkMethod = Literal["GET", "HEAD"]


def _target(source_url, href):
    if (
        type(href) is not str
        or not 0 < len(href) <= 2048
        or any(c in href for c in "?#{}\\")
        or any(c.isspace() or not c.isprintable() for c in href)
    ):
        return None
    try:
        if href.startswith("/") and not href.startswith("//"):
            base = urlsplit(source_url)
            href = base.scheme + "://" + base.netloc + href
        parts = urlsplit(href)
        if (
            parts.scheme not in ("http", "https")
            or not parts.netloc
            or parts.username is not None
            or parts.password is not None
            or not parts.path
            or len(href) > 4096
        ):
            return None
    except ValueError:
        return None
    return href


def _target_id(acceptance, method, url):
    return identity(
        "captured-link-target.h5.v1",
        acceptance.receipt_id,
        acceptance.snapshot_digest,
        acceptance.scope_digest,
        method,
        url,
    )


class CapturedLink(DomainModel):
    id: Digest
    occurrence_id: Digest
    response_message_id: Digest
    ordinal: Annotated[int, Field(ge=0, lt=MAX_PER_RESPONSE)]
    method: LinkMethod
    target_id: Digest
    observed_operation_id: Digest | None
    # Local-only display capability, not a portable target or dispatch request.
    local_target: Annotated[str, Field(min_length=1, max_length=4096)] = Field(
        exclude=True, repr=False
    )
    state: Literal["REFERENCE_ONLY"] = "REFERENCE_ONLY"


class CapturedLinkInventory(DomainModel):
    schema_version: Literal["captured-link-inventory.h5.v1"] = (
        "captured-link-inventory.h5.v1"
    )
    acceptance: AcceptedScope
    scoped_rows: Annotated[int, Field(ge=0, le=MAX_ROWS)]
    assessed_rows: Annotated[int, Field(ge=0, le=MAX_ROWS)]
    unsupported_rows: Annotated[int, Field(ge=0, le=MAX_ROWS)]
    unassessed_rows: Annotated[int, Field(ge=0, le=MAX_ROWS)]
    inspected_links: Count
    rejected_links: Count
    omitted_links: Count
    scope_gap: bool
    links: Annotated[tuple[CapturedLink, ...], Field(max_length=MAX_LINKS)]
    incomplete: bool
    endpoint_existence_verified: Literal[False] = False
    authorization_verified: Literal[False] = False
    evidence_provenance_verified: Literal[False] = False
    dispatch_enabled: Literal[False] = False

    @field_validator(
        "endpoint_existence_verified",
        "authorization_verified",
        "evidence_provenance_verified",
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
        keys = tuple((r.occurrence_id, r.ordinal) for r in self.links)
        if (
            keys != tuple(sorted(set(keys)))
            or self.scoped_rows
            != self.assessed_rows + self.unsupported_rows + self.unassessed_rows
            or self.inspected_links != len(self.links) + self.rejected_links
            or self.inspected_links > MAX_LINKS
            or self.incomplete
            != bool(self.scope_gap or self.unassessed_rows or self.omitted_links)
        ):
            raise ValueError("invalid_link_accounting")
        for r in self.links:
            if (
                _target("", r.local_target) != r.local_target
                or r.target_id != _target_id(self.acceptance, r.method, r.local_target)
                or r.id
                != identity(
                    "captured-link.h5.v1",
                    r.target_id,
                    r.occurrence_id,
                    r.response_message_id,
                    r.ordinal,
                )
            ):
                raise ValueError("invalid_link_identity")
        return self


def _project_captured_links(source, scope, manifest, application):
    """Reuse accepted scope and exact observed operation groups; no I/O."""
    acceptance = scope.acceptance
    if acceptance != application.graph.context.acceptance:
        raise ValueError("invalid_link_binding")
    decisions = {
        r.occurrence_id: r for r in scope.exchanges if r.request.status == "IN_SCOPE"
    }
    exchanges = {e.occurrence_id: e for e in source.exchanges}
    if set(decisions) != {r.occurrence_id for r in application.rows}:
        raise ValueError("invalid_link_scope")
    observed = {}
    bound = {}
    for row in application.rows:
        e = exchanges[row.occurrence_id]
        requests = tuple(m for m in e.messages if m.core.direction == "request")
        responses = tuple(m for m in e.messages if m.core.direction == "response")
        if (
            len(requests) != 1
            or len(responses) > 1
            or requests[0].core.id != row.request_message_id
            or decisions[row.occurrence_id].request_message_id != row.request_message_id
        ):
            raise ValueError("invalid_link_source")
        request = requests[0]
        observed[request.url, request.method] = row.operation_group_id
        bound[row.occurrence_id] = (request, responses[0] if responses else None)
    assessed = unsupported = unassessed = inspected = rejected = omitted = 0
    remaining = _OPTIONS.max_total_json_bytes
    links = []
    for occurrence in sorted(bound):
        request, response = bound[occurrence]
        if response is None:
            unassessed += 1
            continue
        if (
            request.method != "GET"
            or response.status != 200
            or decisions[occurrence].redirect is not None
        ):
            unsupported += 1
            continue
        root, parsed, used = _json_body(response, _OPTIONS, remaining)
        remaining = max(0, remaining - used)
        if parsed != "parsed":
            unassessed += 1
            continue
        assessed += 1
        items = root.get("links") if type(root) is dict else None
        if type(items) is not list:
            continue
        limit = min(len(items), MAX_PER_RESPONSE, MAX_LINKS - inspected)
        omitted += len(items) - limit
        for ordinal, item in enumerate(items[:limit]):
            inspected += 1
            if type(item) is not dict or item.get("method") not in ("GET", "HEAD"):
                rejected += 1
                continue
            method = item["method"]
            url = _target(request.url, item.get("href"))
            if url is None:
                rejected += 1
                continue
            decision = match_scope(manifest, url=url, method=method)
            if decision.scope_digest != acceptance.scope_digest:
                raise ValueError("invalid_link_binding")
            if decision.status != "IN_SCOPE":
                rejected += 1
                continue
            target_id = _target_id(acceptance, method, url)
            links.append(
                CapturedLink(
                    id=identity(
                        "captured-link.h5.v1",
                        target_id,
                        occurrence,
                        response.core.id,
                        ordinal,
                    ),
                    occurrence_id=occurrence,
                    response_message_id=response.core.id,
                    ordinal=ordinal,
                    method=method,
                    target_id=target_id,
                    local_target=url,
                    observed_operation_id=observed.get((url, method)),
                )
            )
    gap = not scope.import_complete or not scope.all_observed_requests_match
    return CapturedLinkInventory(
        acceptance=acceptance,
        scoped_rows=len(bound),
        assessed_rows=assessed,
        unsupported_rows=unsupported,
        unassessed_rows=unassessed,
        inspected_links=inspected,
        rejected_links=rejected,
        omitted_links=omitted,
        scope_gap=gap,
        links=tuple(links),
        incomplete=bool(gap or unassessed or omitted),
    )
