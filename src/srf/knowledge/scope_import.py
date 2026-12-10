"""Offline scope classification of a single explicitly accepted HAR import.

Acceptance records a local analyst declaration, not authentication or permission
to send requests. Raw-source verification remains a separate provenance step.
"""

import json
from typing import Annotated, Literal

from pydantic import Field

from srf.core.models import ArtifactReceipt, Digest, DomainModel, identity
from srf.core.validation import ResearchCase
from srf.integrations.http.models import (
    ImportResult,
    ImportRun,
    ImportSummary,
    NormalizedExchange,
    NormalizedMessage,
)

from .scope_matcher import match_scope, scope_manifest_digest
from .scope_models import ScopeError, ScopeManifest, ScopeMatch

MAX_EXCHANGES = 2048
MAX_RULE_PAIRS = 32768


class AcceptedScope(DomainModel):
    case_digest: Digest
    receipt_id: Digest
    blob_id: Digest
    snapshot_digest: Digest
    scope_digest: Digest
    analyst_accepted: Literal[True] = True
    authorization_verified: Literal[False] = False


class ExchangeScope(DomainModel):
    occurrence_id: Digest
    request_message_id: Digest | None
    request: ScopeMatch
    redirect: ScopeMatch | None = None


class ImportScopeReport(DomainModel):
    acceptance: AcceptedScope
    exchanges: Annotated[tuple[ExchangeScope, ...], Field(max_length=MAX_EXCHANGES)]
    import_complete: bool
    all_observed_requests_match: bool
    active_requests_enabled: Literal[False] = False
    evidence_provenance_verified: Literal[False] = False


def _check(condition: bool) -> None:
    if not condition:
        raise ScopeError("invalid_import")


def _text(value):
    _check(value is None or type(value) is str)
    if value is not None and len(value) > 8192:
        raise ScopeError("scope_limit")
    return value


def _snapshot(result: ImportResult):
    """Check relevant graph links; bind scope fields, not the entire raw HAR."""
    _check(type(result) is ImportResult)
    _check(type(result.exchanges) is tuple)
    if len(result.exchanges) > MAX_EXCHANGES:
        raise ScopeError("scope_limit")
    _check(
        result.status in ("complete", "partial") and result.run.status == result.status
    )
    _check(type(result.run) is ImportRun and type(result.summary) is ImportSummary)
    case, receipt = result.case, result.receipt
    _check(type(case) is ResearchCase and type(receipt) is ArtifactReceipt)
    _check(type(case.case) is str and 0 < len(case.case) <= 8192)
    if any(
        len(getattr(case, name)) > 200000
        for name in (
            "receipts",
            "blobs",
            "occurrences",
            "receipt_occurrence_links",
            "messages",
        )
    ):
        raise ScopeError("scope_limit")
    _check(receipt is not None and receipt.case == case.case)
    _check(
        receipt in case.receipts and any(b.id == receipt.blob_id for b in case.blobs)
    )
    occurrences = {o.id: o for o in case.occurrences}
    messages = {m.id: m for m in case.messages}
    linked = {
        link.occurrence_id
        for link in case.receipt_occurrence_links
        if link.receipt_id == receipt.id
    }
    _check(
        len(occurrences) == len(case.occurrences)
        and len(messages) == len(case.messages)
    )
    seen = set()
    rows = []
    digest_parts = []
    missing_response = False
    for exchange in result.exchanges:
        _check(type(exchange) is NormalizedExchange)
        row = occurrences.get(exchange.occurrence_id)
        _check(
            row is not None
            and row.id in linked
            and row.id not in seen
            and row.blob_id == receipt.blob_id
            and row.case == case.case
            and row.position == exchange.position
        )
        seen.add(row.id)
        _check(type(exchange.messages) is tuple and len(exchange.messages) <= 2)
        request = response = None
        for message in exchange.messages:
            _check(type(message) is NormalizedMessage)
            core = message.core
            _check(
                core.protocol == "HTTP"
                and core.exchange == row.id
                and core.occurrence_ids == (row.id,)
                and messages.get(core.id) == core
            )
            if core.direction == "request":
                _check(request is None and core.position == 0)
                request = message
            elif core.direction == "response":
                _check(response is None and core.position == 1)
                response = message
            else:
                raise ScopeError("invalid_import")
        url = _text(request.url) if request else None
        method = _text(request.method) if request else None
        request_id = request.core.id if request else None
        redirect = False
        redirect_fields = ()
        if response is None:
            missing_response = True
        if response is not None:
            location = _text(response.redirect_url)
            _check(response.status is None or type(response.status) is int)
            if len(response.headers) > 4096:
                raise ScopeError("scope_limit")
            locations = tuple(
                _text(h.value) for h in response.headers if h.name.lower() == "location"
            )
            redirect = bool(
                location
                or locations
                or response.status is not None
                and 300 <= response.status < 400
            )
            redirect_fields = (response.core.id, response.status, location, locations)
        rows.append((row.id, request_id, url, method, redirect))
        # Bind the actual supplied scope-relevant fields, including query and
        # redirect metadata, without retaining them in the returned report.
        digest_parts.append(
            identity(
                "scope-exchange",
                row.id,
                request_id or "",
                json.dumps(
                    (url, method, redirect_fields),
                    ensure_ascii=True,
                    separators=(",", ":"),
                    allow_nan=False,
                ),
            )
        )
    summary = result.summary
    counters = tuple(getattr(summary, name) for name in ImportSummary.model_fields)
    _check(all(type(count) is int and count >= 0 for count in counters))
    complete = (
        result.status == "complete"
        and bool(rows)
        and not missing_response
        and len(rows) == summary.discovered_records == summary.processed_records
        and not any(
            (
                summary.partial_records,
                summary.failed_records,
                summary.skipped_records,
                summary.unsupported_records,
            )
        )
        and summary.extracted_messages == sum(len(e.messages) for e in result.exchanges)
        and seen == linked
        and all(row[1] is not None for row in rows)
    )
    case_digest = identity("scope-case", case.case)
    snapshot = identity(
        "scope-import",
        case_digest,
        receipt.id,
        receipt.blob_id,
        result.status,
        int(complete),
        *counters,
        *digest_parts,
    )
    return case_digest, receipt, snapshot, rows, complete


def _bound(manifest, result):
    scope_digest = scope_manifest_digest(manifest)
    invalid = False
    try:
        snapshot = _snapshot(result)
    except ScopeError:
        raise
    except (AttributeError, TypeError, ValueError, KeyError, OverflowError):
        invalid = True
    if invalid:
        raise ScopeError("invalid_import")
    if (
        len(snapshot[3]) * (len(manifest.includes) + len(manifest.excludes))
        > MAX_RULE_PAIRS
    ):
        raise ScopeError("scope_limit")
    return scope_digest, snapshot


def accept_import_scope(
    manifest: ScopeManifest, result: ImportResult, *, analyst_accepted: bool
) -> AcceptedScope:
    """Explicit local declaration for this exact manifest and import snapshot."""
    if analyst_accepted is not True:
        raise ScopeError("scope_not_accepted")
    digest, (case_digest, receipt, snapshot, _, _) = _bound(manifest, result)
    return AcceptedScope(
        case_digest=case_digest,
        receipt_id=receipt.id,
        blob_id=receipt.blob_id,
        snapshot_digest=snapshot,
        scope_digest=digest,
    )


def classify_import_scope(
    manifest: ScopeManifest, result: ImportResult, acceptance: AcceptedScope
) -> ImportScopeReport:
    """Classify requests individually; never infer a follow-up redirect method."""
    if type(acceptance) is not AcceptedScope:
        raise ScopeError("scope_not_accepted")
    digest, (case_digest, receipt, snapshot, rows, complete) = _bound(manifest, result)
    expected = AcceptedScope(
        case_digest=case_digest,
        receipt_id=receipt.id,
        blob_id=receipt.blob_id,
        snapshot_digest=snapshot,
        scope_digest=digest,
    )
    if (
        acceptance != expected
        or acceptance.analyst_accepted is not True
        or acceptance.authorization_verified is not False
    ):
        raise ScopeError("scope_not_accepted")
    decisions = tuple(
        ExchangeScope(
            occurrence_id=occurrence_id,
            request_message_id=request_id,
            request=match_scope(manifest, url=url, method=method),
            redirect=ScopeMatch(
                status="UNKNOWN", diagnostic="MISSING_METHOD", scope_digest=digest
            )
            if redirect
            else None,
        )
        for occurrence_id, request_id, url, method, redirect in rows
    )
    return ImportScopeReport(
        acceptance=expected,
        exchanges=decisions,
        import_complete=complete,
        all_observed_requests_match=bool(decisions)
        and all(item.request.status == "IN_SCOPE" for item in decisions),
    )
