"""Explicit HAR 1.2 profile for caller-owned local binary streams."""

import base64
import json
import math
from datetime import UTC, datetime
from time import monotonic
from typing import BinaryIO

from srf.core.models import (
    ProtocolMessage,
    ReceiptOccurrenceLink,
    SourceRecordOccurrence,
)
from srf.core.validation import ResearchCase

from .models import (
    Body,
    FormParam,
    HarCookie,
    Header,
    ImportDiagnostic,
    ImportLimits,
    ImportOptions,
    ImportResult,
    ImportRun,
    ImportSummary,
    NormalizedExchange,
    NormalizedMessage,
)

PROFILE = "har-1.2-entry-index.v1"
# Bound provenance allocation independently of the per-run processing budget.
_MAX_DISCOVERED_ENTRIES = 100_000
_AMBIGUOUS = object()


def _object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        return _AMBIGUOUS
    return result


def _check(value, depth):
    if depth < 0:
        raise ValueError("depth limit")
    if isinstance(value, (dict, list)):
        for child in value.values() if isinstance(value, dict) else value:
            _check(child, depth - 1)
    elif isinstance(value, float) and not math.isfinite(value):
        raise ValueError("invalid number")


def _body(data, name, options, codes):
    if name not in data:
        return Body(state="omitted")
    obj = data[name]
    if not isinstance(obj, dict):
        codes.add("invalid_body")
        return Body(state="parse_error")
    info = dict(
        mime_type=obj.get("mimeType") if isinstance(obj.get("mimeType"), str) else None,
        declared_size=obj.get("size") if type(obj.get("size")) is int else None,
        encoding=obj.get("encoding") if isinstance(obj.get("encoding"), str) else None,
        compression=(
            obj.get("compression")
            if type(obj.get("compression")) in (int, float)
            and math.isfinite(obj.get("compression"))
            else None
        ),
    )
    if "compression" in obj and info["compression"] is None:
        codes.add("invalid_compression")
    if "text" not in obj:
        return Body(state="unavailable", **info)
    text = obj["text"]
    if not isinstance(text, str):
        codes.add("invalid_body")
        return Body(state="parse_error", **info)
    size = (
        len(text)
        if text.isascii()
        else sum(
            len(text[i : i + 4096].encode("utf-8", "surrogatepass"))
            for i in range(0, len(text), 4096)
        )
    )
    info["exported_text_bytes"] = size
    encoded = obj.get("encoding") == "base64"
    limit = options.max_encoded_body if encoded else options.max_body
    if size > limit:
        reason = "encoded_limit" if encoded else "text_limit"
        codes.add(reason)
        return Body(state="truncated", limit_reason=reason, **info)
    decoded = None
    if "encoding" in obj:
        if obj["encoding"] != "base64":
            codes.add("unsupported_encoding")
            return Body(state="unavailable", text=text, **info)
        if len(text) % 4:
            codes.add("invalid_base64")
            return Body(state="parse_error", text=text, **info)
        padding = 2 if text.endswith("==") else int(text.endswith("="))
        if (len(text) // 4) * 3 - padding > options.max_body:
            codes.add("decoded_limit")
            return Body(state="truncated", limit_reason="decoded_limit", **info)
        try:
            decoded = base64.b64decode(text, validate=True)
        except ValueError:
            codes.add("invalid_base64")
            return Body(state="parse_error", text=text, **info)
        info.update(decoded_size=len(decoded), transformations=("base64_decode",))
    return Body(
        state="present" if text else "empty", text=text, decoded=decoded, **info
    )


def _post_data_params(data, codes):
    post_data = data.get("postData")
    if not isinstance(post_data, dict) or "params" not in post_data:
        return ()
    params = post_data["params"]
    if not isinstance(params, list):
        codes.add("invalid_post_data_params")
        return ()
    result = []
    optional = ("value", "fileName", "contentType", "comment")
    for ordinal, item in enumerate(params):
        if not isinstance(item, dict) or not isinstance(item.get("name"), str):
            codes.add("invalid_post_data_param")
            continue
        if any(key in item and not isinstance(item[key], str) for key in optional):
            codes.add("invalid_post_data_param")
            continue
        result.append(
            FormParam(
                ordinal=ordinal,
                name=item["name"],
                value=item.get("value"),
                file_name=item.get("fileName"),
                content_type=item.get("contentType"),
                comment=item.get("comment"),
            )
        )
    return tuple(result)


def _cookies(data, codes):
    if "cookies" not in data:
        return ()
    cookies = data["cookies"]
    if not isinstance(cookies, list):
        codes.add("invalid_cookies")
        return ()
    result = []
    optional_strings = ("path", "domain", "expires", "comment")
    for ordinal, item in enumerate(cookies):
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("name"), str)
            or not isinstance(item.get("value"), str)
        ):
            codes.add("invalid_cookie")
            continue
        if any(
            key in item and not isinstance(item[key], str)
            for key in optional_strings
        ) or any(
            key in item and type(item[key]) is not bool
            for key in ("httpOnly", "secure")
        ):
            codes.add("invalid_cookie")
            continue
        result.append(
            HarCookie(
                ordinal=ordinal,
                name=item["name"],
                value=item["value"],
                path=item.get("path"),
                domain=item.get("domain"),
                expires=item.get("expires"),
                http_only=item.get("httpOnly"),
                secure=item.get("secure"),
                comment=item.get("comment"),
            )
        )
    return tuple(result)


def _message(data, row, slot, options, codes):
    direction = ("request", "response")[slot]
    core = ProtocolMessage(
        occurrence_ids=(row.id,),
        protocol="HTTP",
        direction=direction,
        exchange=row.id,
        position=slot,
    )

    def field(name, kind, required=False):
        if type(data.get(name)) is kind:
            return data[name]
        if required or name in data:
            codes.add("invalid_field")
        return None

    headers = []
    for i, item in enumerate(field("headers", list, True) or []):
        if isinstance(item, dict) and all(
            isinstance(item.get(k), str) for k in ("name", "value")
        ):
            headers.append(Header(ordinal=i, name=item["name"], value=item["value"]))
        else:
            codes.add("invalid_header")
    return NormalizedMessage(
        core=core,
        selector=f"/log/entries/{row.position}/{direction}",
        method=field("method", str, not slot),
        url=field("url", str, not slot),
        status=field("status", int, bool(slot)),
        reason=field("statusText", str),
        version=field("httpVersion", str, True),
        redirect_url=field("redirectURL", str),
        headers=tuple(headers),
        post_data_params=_post_data_params(data, codes) if not slot else (),
        cookies=_cookies(data, codes),
        body_size=field("bodySize", int),
        body=_body(data, "content" if slot else "postData", options, codes),
    )


def import_artifact(
    case: ResearchCase, stream: BinaryIO, options: ImportOptions = ImportOptions()
) -> ImportResult:
    receipt = None
    deadline = monotonic() + options.max_seconds
    started = datetime.now(UTC)
    limits = ImportLimits(**options.model_dump(include=set(ImportLimits.model_fields)))

    def run_metadata(status):
        return ImportRun(timestamp=started, options=limits, status=status)

    def fail(code, stage, discovered=0):
        return ImportResult(
            case=case,
            receipt=receipt,
            status="failed",
            run=run_metadata("failed"),
            summary=ImportSummary(discovered_records=discovered),
            diagnostics=(ImportDiagnostic(code=code, stage=stage),),
        )

    raw = bytearray()
    try:
        while len(raw) <= options.max_bytes:
            if monotonic() >= deadline:
                return fail("time_limit", "read")
            chunk = stream.read(min(65536, options.max_bytes + 1 - len(raw)))
            if not isinstance(chunk, bytes):
                return fail("invalid_stream", "read")
            if not chunk:
                break
            raw.extend(chunk)
    except (OSError, ValueError):
        return fail("read_failed", "read")
    if len(raw) > options.max_bytes:
        return fail("artifact_limit", "read")
    try:
        case, receipt = case.register(
            bytes(raw), options.source, options.registration_key
        )
    except ValueError:
        return fail("registration_conflict", "registration")
    try:
        root = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_object)
        _check(root, options.max_depth)
    except (ValueError, RecursionError):
        return fail("invalid_container", "container")
    log = root.get("log") if isinstance(root, dict) else None
    if not isinstance(log, dict) or log.get("version") != "1.2":
        return fail("invalid_profile", "container")
    entries = log.get("entries")
    if not isinstance(entries, list):
        return fail("invalid_entries", "container")
    if len(entries) > _MAX_DISCOVERED_ENTRIES:
        return fail("entry_hard_limit", "container", len(entries))
    rows = {r.id: r for r in case.occurrences}
    links = {r.id: r for r in case.receipt_occurrence_links}
    messages = {r.id: r for r in case.messages}
    diagnostics = []
    exchanges = []
    entry_rows = []
    for position in range(len(entries)):
        row = SourceRecordOccurrence(
            case=case.case,
            blob_id=receipt.blob_id,
            locator_profile=PROFILE,
            position=position,
        )
        rows[row.id] = row
        link = ReceiptOccurrenceLink(receipt_id=receipt.id, occurrence_id=row.id)
        links[link.id] = link
        entry_rows.append(row)
    processed = partial = failed = 0
    if len(entries) > options.max_entries:
        diagnostics.append(
            ImportDiagnostic(
                code="entry_limit", stage="record", position=options.max_entries
            )
        )
    for row, entry in zip(
        entry_rows[: options.max_entries], entries[: options.max_entries], strict=True
    ):
        position = row.position
        if monotonic() >= deadline:
            diagnostics.append(
                ImportDiagnostic(code="time_limit", stage="record", position=position)
            )
            break
        processed += 1
        before = len(diagnostics)
        if not isinstance(entry, dict):
            diagnostics.append(
                ImportDiagnostic(
                    code="invalid_entry", stage="record", position=position
                )
            )
            failed += 1
            continue
        views = []
        for slot, direction in enumerate(("request", "response")):
            codes = set()
            if isinstance(entry.get(direction), dict):
                view = _message(entry[direction], row, slot, options, codes)
                if messages.setdefault(view.core.id, view.core) != view.core:
                    codes.add("message_conflict")
                else:
                    views.append(view)
            else:
                codes.add("missing_or_invalid_message")
            diagnostics.extend(
                ImportDiagnostic(code=c, stage="message", position=position, slot=slot)
                for c in sorted(codes)
            )
        start = entry.get("startedDateTime")
        if not views:
            failed += 1
        elif len(diagnostics) > before:
            partial += 1
        timings = entry.get("timings")
        duration = entry.get("time")
        exchanges.append(
            NormalizedExchange(
                occurrence_id=row.id,
                position=position,
                started=start if isinstance(start, str) else None,
                duration_ms=duration if type(duration) in (float, int) else None,
                timings_ms=tuple(
                    (k, v) for k, v in timings.items() if type(v) in (float, int)
                )
                if isinstance(timings, dict)
                else (),
                messages=tuple(views),
            )
        )
    fields = dict(case)
    fields.update(
        occurrences=tuple(rows.values()),
        receipt_occurrence_links=tuple(links.values()),
        messages=tuple(messages.values()),
    )
    status = "partial" if diagnostics else "complete"
    return ImportResult(
        case=ResearchCase(**fields),
        receipt=receipt,
        status=status,
        run=run_metadata(status),
        summary=ImportSummary(
            discovered_records=len(entries),
            processed_records=processed,
            partial_records=partial,
            failed_records=failed,
            skipped_records=len(entries) - processed,
            extracted_messages=sum(len(e.messages) for e in exchanges),
        ),
        exchanges=tuple(exchanges),
        diagnostics=tuple(diagnostics),
    )
