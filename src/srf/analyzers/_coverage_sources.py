"""Bounded resolution of occurrence-specific HAR source locators.

No public model contains the resolved name or value. A complete result is
limited to the captured normalized representation, never the original wire.
"""

import base64
import json
import math
import re
from collections import defaultdict
from datetime import datetime
from urllib.parse import parse_qsl

from srf.core.models import ProtocolMessage, Timing
from srf.integrations.http.har import PROFILE
from srf.integrations.http.models import (
    Body,
    FormParam,
    HarCookie,
    Header,
    ImportResult,
    NormalizedExchange,
    NormalizedMessage,
)

from .sensitive_data import SensitiveOptions, _decode_body, _media_type

MISSING = object()
_HEADER = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
_STRING = re.compile(r'"(?:[^"\\\x00-\x1f]|\\(?:["\\/bfnrt]|u[0-9A-Fa-f]{4}))*"')
_NUMBER = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")
_WS = re.compile(r"[ \t\r\n]*")
_DIGEST = re.compile(r"[0-9a-f]{64}")
_TOKEN = r"[!#$%&'*+.^_\x60|~0-9A-Za-z-]+"
_MEDIA = re.compile(r"[ \t]*(" + _TOKEN + r"/" + _TOKEN + r")[ \t]*")
_PARAM = re.compile(
    r";[ \t]*("
    + _TOKEN
    + r")[ \t]*=[ \t]*("
    + _TOKEN
    + r'|"[^"\\\x00-\x1f\x7f]*")[ \t]*'
)
_CHARSETS = frozenset(
    {
        "utf8",
        "utf-8",
        "utf-8-sig",
        "ascii",
        "us-ascii",
        "windows-1251",
        "cp1251",
        "iso-8859-1",
        "latin1",
        "latin-1",
    }
)


def _strict_media(raw):
    match = _MEDIA.match(raw)
    if match is None:
        raise SourceError("media_conflict")
    media = match.group(1).lower()
    i = match.end()
    seen = set()
    charset = None
    while i < len(raw):
        match = _PARAM.match(raw, i)
        if match is None:
            raise SourceError("media_conflict")
        key = match.group(1).lower()
        if key in seen:
            raise SourceError("media_conflict")
        seen.add(key)
        if key == "charset":
            charset = match.group(2).strip('"').lower()
            if charset not in _CHARSETS:
                raise SourceError("charset_unsupported")
        i = match.end()
    return media, charset


_LOCAL_IMPORT_CODES = frozenset(
    {
        "invalid_body",
        "invalid_compression",
        "text_limit",
        "encoded_limit",
        "unsupported_encoding",
        "invalid_base64",
        "decoded_limit",
        "invalid_post_data_params",
        "invalid_post_data_param",
        "invalid_cookies",
        "invalid_cookie",
        "invalid_field",
        "invalid_header",
        "message_conflict",
        "missing_or_invalid_message",
    }
)


class SourceError(ValueError):
    """Fixed internal reason code; no source content in the exception."""


def _text_bytes(value, cap):
    if type(value) is not str or len(value) > cap:
        raise SourceError("source_limit")
    n = 0
    for ch in value:
        c = ord(ch)
        if 0xD800 <= c <= 0xDFFF:
            raise SourceError("invalid_encoding")
        n += 1 if c < 128 else 2 if c < 2048 else 3 if c < 65536 else 4
        if n > cap:
            raise SourceError("source_limit")
    return n


def _json_preflight(text, depth_cap, nodes_cap):
    """Validate grammar and charge node/depth limits before tree creation."""
    end = len(text)
    nodes = 0

    def ws(i):
        return _WS.match(text, i).end()

    def string(i):
        match = _STRING.match(text, i)
        if match is None:
            raise SourceError("invalid_json")
        return match.end()

    def value(i, depth):
        nonlocal nodes
        nodes += 1
        if depth > depth_cap:
            raise SourceError("json_depth_limit")
        if nodes > nodes_cap:
            raise SourceError("json_nodes_limit")
        i = ws(i)
        if i >= end:
            raise SourceError("invalid_json")
        c = text[i]
        if c == '"':
            return string(i)
        if c in "{[":
            close = "}" if c == "{" else "]"
            i = ws(i + 1)
            if i < end and text[i] == close:
                return i + 1
            while True:
                if c == "{":
                    i = ws(string(i))
                    if i >= end or text[i] != ":":
                        raise SourceError("invalid_json")
                    i += 1
                i = ws(value(i, depth + 1))
                if i < end and text[i] == close:
                    return i + 1
                if i >= end or text[i] != ",":
                    raise SourceError("invalid_json")
                i = ws(i + 1)
        for word in ("true", "false", "null"):
            if text.startswith(word, i):
                return i + len(word)
        match = _NUMBER.match(text, i)
        if match is None:
            raise SourceError("invalid_json")
        return match.end()

    if ws(value(0, 1)) != end:
        raise SourceError("invalid_json")


def _parse_object(text, limits):
    _json_preflight(text, limits.max_json_depth, limits.max_json_nodes)

    def pairs(items):
        result = {}
        for key, val in items:
            if key in result:
                raise SourceError("duplicate_key")
            result[key] = val
        return result

    def finite(token):
        number = float(token)
        if not math.isfinite(number):
            raise SourceError("invalid_json")
        return number

    def integer(token):
        # A larger integer cannot be a supported int64 operand. Bound the
        # conversion even if the oversized token is not the selected member.
        if len(token) > 21:
            raise SourceError("integer_range")
        return int(token)

    try:
        root = json.loads(
            text, object_pairs_hook=pairs, parse_float=finite, parse_int=integer
        )
    except SourceError:
        raise
    except (ValueError, RecursionError, OverflowError):
        raise SourceError("invalid_json") from None
    if type(root) is not dict:
        raise SourceError("unsupported_representation")

    # JSON escapes can introduce isolated surrogates into otherwise valid text.
    def validate(node):
        if type(node) is str:
            _text_bytes(node, limits.max_source_bytes)
        elif type(node) is dict:
            for key, val in node.items():
                _text_bytes(key, limits.max_source_bytes)
                validate(val)
        elif type(node) is list:
            for val in node:
                validate(val)

    validate(root)
    return root


class SourceResolver:
    def __init__(self, result: ImportResult, limits, charge):
        self.result = result
        self.limits = limits
        self.charge = charge
        self.rows = {}
        self.messages = {}
        self.occurrences = {}
        self.by_id = defaultdict(list)
        self.invalid = {}
        self.checked = set()
        self.diagnostic_positions = {}
        self.links = set()
        self._index()

    def _index(self):
        r = self.result
        case = r.case
        receipt = r.receipt
        if type(r.exchanges) is not tuple or type(r.diagnostics) is not tuple:
            raise SourceError("binding_invalid")
        if (
            receipt is None
            or r.status == "failed"
            or r.run.status != r.status
            or r.adapter != "har-1.2.v1"
            or (
                r.run.adapter,
                r.run.adapter_version,
                r.run.format_profile,
                r.run.parser_schema_version,
            )
            != ("har", "1", "HAR 1.2", "2")
            or receipt.case != case.case
        ):
            raise SourceError("binding_invalid")
        collections = (
            case.blobs,
            case.receipts,
            case.occurrences,
            case.receipt_occurrence_links,
            case.messages,
            r.diagnostics,
        )
        if any(type(items) is not tuple for items in collections):
            raise SourceError("binding_invalid")
        if sum(map(len, collections)) > self.limits.max_core_refs:
            raise SourceError("core_refs_limit")
        if len(r.exchanges) > self.limits.max_exchanges:
            raise SourceError("exchanges_limit")
        if any(
            type(row) is not NormalizedExchange or type(row.messages) is not tuple
            for row in r.exchanges
        ):
            raise SourceError("binding_invalid")
        if sum(len(row.messages) for row in r.exchanges) > self.limits.max_messages:
            raise SourceError("messages_limit")
        # Computed IDs depend on text metadata. Bound their inputs before
        # computing them; no raw metadata or ID derived from an operand exits.
        self._inspect_bytes(case.case)
        self._inspect_bytes(receipt.registration_key)
        self._inspect_bytes(receipt.source)
        receipt_id = receipt.id
        receipt_matches = 0
        for stored in case.receipts:
            self._inspect_bytes(stored.case)
            self._inspect_bytes(stored.registration_key)
            self._inspect_bytes(stored.source)
            if stored.id == receipt_id:
                if stored != receipt:
                    raise SourceError("receipt_mismatch")
                receipt_matches += 1
        if receipt_matches != 1:
            raise SourceError("receipt_mismatch")
        if sum(x.id == receipt.blob_id for x in case.blobs) != 1:
            raise SourceError("binding_invalid")
        for occ in case.occurrences:
            self._inspect_bytes(occ.case)
            self._inspect_bytes(occ.locator_profile)
            if not _DIGEST.fullmatch(occ.blob_id):
                raise SourceError("binding_invalid")
            if type(occ.position) is not int or not 0 <= occ.position <= 100_000:
                raise SourceError("binding_invalid")
            key = occ.id
            if key in self.occurrences:
                raise SourceError("binding_invalid")
            self.occurrences[key] = occ
        for link in case.receipt_occurrence_links:
            if link.receipt_id == receipt_id:
                if link.occurrence_id not in self.occurrences:
                    raise SourceError("link_invalid")
                occ = self.occurrences[link.occurrence_id]
                if (
                    occ.case != case.case
                    or occ.blob_id != receipt.blob_id
                    or occ.locator_profile != PROFILE
                ):
                    raise SourceError("link_invalid")
                if link.occurrence_id in self.links:
                    raise SourceError("link_invalid")
                self.links.add(link.occurrence_id)
        remaining_refs = self.limits.max_core_refs - sum(map(len, collections))
        for core in case.messages:
            if (
                type(core) is not ProtocolMessage
                or type(core.occurrence_ids) is not tuple
            ):
                raise SourceError("binding_invalid")
            if not core.occurrence_ids or len(core.occurrence_ids) > remaining_refs:
                raise SourceError("core_refs_limit")
            remaining_refs -= len(core.occurrence_ids)
            seen_refs = set()
            for occurrence_id in core.occurrence_ids:
                if (
                    not _DIGEST.fullmatch(occurrence_id)
                    or occurrence_id not in self.occurrences
                    or occurrence_id in seen_refs
                ):
                    raise SourceError("binding_invalid")
                seen_refs.add(occurrence_id)
            if type(core.position) is not int or not 0 <= core.position <= 2**31 - 1:
                raise SourceError("binding_invalid")
            key = core.id
            if key in self.messages:
                raise SourceError("binding_invalid")
            self.messages[key] = core
        positions = set()
        for row in r.exchanges:
            if (
                not _DIGEST.fullmatch(row.occurrence_id)
                or type(row.position) is not int
                or row.position < 0
                or row.occurrence_id in self.rows
                or row.position in positions
            ):
                raise SourceError("binding_invalid")
            self.rows[row.occurrence_id] = row
            positions.add(row.position)
            if len(row.messages) > 2:
                raise SourceError("binding_invalid")
            slots = set()
            for message in row.messages:
                if (
                    type(message) is not NormalizedMessage
                    or type(message.core) is not ProtocolMessage
                    or type(message.core.occurrence_ids) is not tuple
                ):
                    raise SourceError("binding_invalid")
                if not message.core.occurrence_ids or not _DIGEST.fullmatch(
                    message.core.occurrence_ids[0]
                ):
                    raise SourceError("binding_invalid")
                if type(
                    message.core.position
                ) is not int or message.core.position not in (0, 1):
                    raise SourceError("binding_invalid")
                key = message.core.id
                if message.core.position in slots:
                    raise SourceError("binding_invalid")
                slots.add(message.core.position)
                self.by_id[key].append((row, message))
        # The importer has no diagnostic-suppression cap. Unknown/global
        # diagnostics cannot establish isolation, nor can unprocessed entries.
        if r.status == "partial" and not r.diagnostics:
            raise SourceError("diagnostic_loss_unknown")
        if r.status == "complete" and (
            r.diagnostics
            or r.summary.skipped_records
            or r.summary.failed_records
            or r.summary.partial_records
            or r.summary.discovered_records != len(r.exchanges)
        ):
            raise SourceError("binding_invalid")
        for item in r.diagnostics:
            if (
                item.code not in _LOCAL_IMPORT_CODES
                or item.stage != "message"
                or item.position not in positions
                or item.slot not in (0, 1)
            ):
                raise SourceError("diagnostic_loss_unknown")
            key = (item.position, item.slot)
            reason = (
                "source_truncated"
                if item.code in ("text_limit", "encoded_limit", "decoded_limit")
                else "payload_conflict"
                if item.code == "message_conflict"
                else "collection_incomplete"
            )
            # Keep the more specific observed cause when several local
            # import diagnostics affect the same message.
            if (
                key not in self.diagnostic_positions
                or reason != "collection_incomplete"
            ):
                self.diagnostic_positions[key] = reason
        # With only localized import failures, every discovered entry must
        # have exactly one linked normalized exchange. An unexplained omitted
        # row/slot is a global dependency failure, not local diagnostic loss.
        if (
            self.rows.keys() != self.links
            or len(self.rows) != r.summary.discovered_records
            or len(self.rows) != r.summary.processed_records
            or r.summary.skipped_records
            or sum(len(row.messages) for row in r.exchanges)
            != r.summary.extracted_messages
        ):
            raise SourceError("binding_invalid")
        if positions and (min(positions) != 0 or max(positions) != len(positions) - 1):
            raise SourceError("binding_invalid")
        for row in r.exchanges:
            present = {message.core.position for message in row.messages}
            for slot in (0, 1):
                if (
                    slot not in present
                    and (row.position, slot) not in self.diagnostic_positions
                ):
                    raise SourceError("binding_invalid")

    def position(self, loc):
        row = self.rows.get(loc.occurrence_id)
        return row.position if row is not None else 2**31 - 1

    def _bind(self, row, message):
        occ = self.occurrences.get(row.occurrence_id)
        core = message.core
        receipt = self.result.receipt
        if (
            occ is None
            or occ.position != row.position
            or occ.case != self.result.case.case
            or occ.blob_id != receipt.blob_id
            or occ.locator_profile != PROFILE
            or occ.id not in self.links
        ):
            raise SourceError("link_invalid")
        if (
            core.protocol != "HTTP"
            or core.position not in (0, 1)
            or core.direction != ("request", "response")[core.position]
            or core.exchange != core.occurrence_ids[0]
            or message.selector != f"/log/entries/{row.position}/{core.direction}"
            or message.fidelity != "exporter_normalized"
        ):
            raise SourceError("binding_invalid")
        canonical = self.messages.get(core.id)
        if canonical is None:
            raise SourceError("binding_invalid")
        # Validate and account for the complete normalized payload even if
        # this canonical message appears only once. Unchecked containers
        # must not bypass the shared-message comparison guard.
        self._payload_cost(message)
        self._payload_cost(canonical)
        if canonical != core or row.occurrence_id not in core.occurrence_ids:
            raise SourceError("binding_invalid")
        if (row.position, core.position) in self.diagnostic_positions:
            raise SourceError(self.diagnostic_positions[(row.position, core.position)])

    def _payload_cost(self, value, *, skip_selector=False, depth=0):
        # Reserve comparison work before equality; no dump/copy of payload.
        # Reject unchecked model_copy/model_construct containers which would
        # otherwise evade accounting or cause unbounded recursive comparisons.
        if depth > 16:
            raise SourceError("binding_invalid")
        self.charge("comparison_bytes", 1)
        if type(value) in (
            NormalizedMessage,
            ProtocolMessage,
            Timing,
            Body,
            FormParam,
            Header,
            HarCookie,
        ):
            for field in type(value).model_fields:
                if skip_selector and field == "selector":
                    continue
                self._payload_cost(getattr(value, field), depth=depth + 1)
        elif type(value) is tuple:
            if len(value) > self.limits.max_core_refs:
                raise SourceError("payload_comparison_limit")
            self.charge("comparison_bytes", len(value))
            for item in value:
                self._payload_cost(item, depth=depth + 1)
        elif type(value) is str:
            self.charge(
                "comparison_bytes", len(value) if value.isascii() else 4 * len(value)
            )
            _text_bytes(value, self.limits.max_comparison_bytes)
        elif type(value) is bytes:
            self.charge("comparison_bytes", len(value))
        elif value is None or type(value) in (bool, float, datetime):
            if type(value) is float and not math.isfinite(value):
                raise SourceError("binding_invalid")
            self.charge("comparison_bytes", 16)
        elif type(value) is int and value.bit_length() <= 64:
            self.charge("comparison_bytes", 16)
        else:
            raise SourceError("binding_invalid")

    def _check_shared(self, key):
        if key in self.invalid:
            raise SourceError(self.invalid[key])
        if key in self.checked:
            return
        occurrences = self.by_id.get(key, ())
        if not occurrences:
            raise SourceError("binding_invalid")
        first = occurrences[0][1]
        # All observed appearances, not just requested records, must pass.
        try:
            observed = {row.occurrence_id for row, _ in occurrences}
            canonical = self.messages.get(key)
            if canonical is None:
                raise SourceError("binding_invalid")
            self._payload_cost(canonical)
            for occurrence_id in canonical.occurrence_ids:
                if occurrence_id in self.links and occurrence_id not in observed:
                    raise SourceError("binding_invalid")
            for row, message in occurrences:
                self._bind(row, message)
                if len(occurrences) > 1:
                    self._payload_cost(first, skip_selector=True)
                    self._payload_cost(message, skip_selector=True)
                    if any(
                        getattr(first, f) != getattr(message, f)
                        for f in type(first).model_fields
                        if f != "selector"
                    ):
                        raise SourceError("payload_conflict")
        except SourceError as error:
            self.invalid[key] = error.args[0]
            raise
        except ValueError:
            self.invalid[key] = "inspection_incomplete"
            raise SourceError("inspection_incomplete") from None
        self.checked.add(key)

    def loss_scope(self, loc):
        return "isolated_elsewhere" if self.diagnostic_positions else "none"

    def _inspect_bytes(self, value):
        if type(value) is not str or len(value) > self.limits.max_source_bytes:
            raise SourceError("source_limit")
        self.charge("source_bytes", len(value) if value.isascii() else 4 * len(value))
        return _text_bytes(value, self.limits.max_source_bytes)

    def _collection(self, items, *, header=False):
        if len(items) > self.limits.max_collection:
            raise SourceError("collection_limit")
        for i, item in enumerate(items):
            if type(item.ordinal) is not int or item.ordinal != i:
                raise SourceError("invalid_ordinals")
            self._inspect_bytes(item.name)
            if header and not _HEADER.fullmatch(item.name):
                raise SourceError("invalid_header")
            if item.value is not None:
                self._inspect_bytes(item.value)
                if header and any(
                    ord(c) < 32 and c != "\t" or ord(c) == 127 for c in item.value
                ):
                    raise SourceError("invalid_header")
            elif header:
                raise SourceError("invalid_header")
        return items

    def _find(self, items, loc, name, *, header=False):
        found = None
        for item in self._collection(items, header=header):
            equal = item.name.lower() == name.lower() if header else item.name == name
            if equal:
                if found is not None:
                    raise SourceError("duplicate_name")
                found = item
        if found is None:
            raise SourceError("source_missing")
        if found.ordinal != loc.ordinal:
            raise SourceError("ordinal_mismatch")
        if not header and (
            found.file_name is not None or found.content_type is not None
        ):
            raise SourceError("prohibited_source")
        if header and any(
            ord(c) < 32 and c != "\t" or ord(c) == 127 for c in found.value
        ):
            raise SourceError("invalid_header")
        return found.name, found.value if found.value is not None else MISSING

    def _media(self, message):
        headers = self._collection(message.headers, header=True)
        if sum(h.name.lower() == "content-type" for h in headers) > 1:
            raise SourceError("media_conflict")
        declarations = [h.value for h in headers if h.name.lower() == "content-type"]
        if message.body.mime_type is not None:
            self._inspect_bytes(message.body.mime_type)
            declarations.append(message.body.mime_type)
        media_types = set()
        charsets = set()
        for raw in declarations:
            self._inspect_bytes(raw)
            media, charset = _strict_media(raw)
            media_types.add(media)
            if charset is not None:
                charsets.add(charset)
        if len(media_types) > 1 or len(charsets) > 1:
            raise SourceError("media_conflict")
        strict = (next(iter(media_types), None), next(iter(charsets), None))
        media, charset, error = _media_type(message)
        if error or strict != (media, charset):
            raise SourceError("media_conflict")
        return media, charset

    def _body_text(self, message):
        body = message.body
        if body.state != "present" or body.limit_reason is not None:
            raise SourceError(
                "source_truncated" if body.state == "truncated" else "source_missing"
            )
        if body.text is None:
            raise SourceError("unsupported_representation")
        n = self._inspect_bytes(body.text)
        if body.exported_text_bytes != n:
            raise SourceError("representation_conflict")
        if body.decoded is not None:
            if (
                body.encoding != "base64"
                or body.transformations != ("base64_decode",)
                or body.decoded_size != len(body.decoded)
                or len(body.decoded) > self.limits.max_source_bytes
            ):
                raise SourceError("representation_conflict")
            self.charge("source_bytes", len(body.decoded))
            self.charge("source_bytes", n)
            try:
                raw = base64.b64decode(body.text, validate=True)
            except ValueError:
                raise SourceError("representation_conflict") from None
            if raw != body.decoded:
                raise SourceError("representation_conflict")
        elif (
            body.encoding is not None
            or body.transformations
            or body.decoded_size is not None
        ):
            raise SourceError("representation_conflict")
        # The shared decoder repeats the media-header pass; reserve it too.
        self._media(message)
        # _decode_body may allocate a bounded string/UTF-8 copy. Reserve its
        # conservative upper bound before invoking the shared decoder.
        self.charge(
            "source_bytes", 4 * (len(body.decoded) if body.decoded is not None else n)
        )
        text_result, error = _decode_body(
            message,
            SensitiveOptions(
                max_body_bytes=max(1, min(self.limits.max_source_bytes, 1 << 20))
            ),
        )
        if error or text_result is None:
            raise SourceError(
                "charset_unsupported"
                if error == "body_charset_unsupported"
                else "unsupported_representation"
            )
        text, _ = text_result
        size = self._inspect_bytes(text)
        # HAR declared size does not establish wire fidelity. An explicit
        # incompatible positive size prevents positive normalized coverage.
        if body.declared_size is not None and body.declared_size >= 0:
            actual = len(body.decoded) if body.decoded is not None else size
            if body.declared_size != actual:
                raise SourceError("representation_conflict")
        return text, size

    def _body(self, message):
        media, _ = self._media(message)
        if not media or not (media == "application/json" or media.endswith("+json")):
            raise SourceError("unsupported_media")
        if message.post_data_params:
            raise SourceError("representation_conflict")
        text, size = self._body_text(message)
        # Preflight + parse + recursive scalar validation are separate passes.
        self.charge("source_bytes", 3 * size)
        return _parse_object(text, self.limits)

    def _check_form(self, message):
        media, charset = self._media(message)
        if media != "application/x-www-form-urlencoded":
            raise SourceError("unsupported_media")
        items = self._collection(message.post_data_params)
        body = message.body
        # HAR may provide params without text. In that case the structured
        # collection is the only supported source representation.
        if (
            body.state == "unavailable"
            and body.text is None
            and body.decoded is None
            and body.encoding is None
            and not body.transformations
            and body.limit_reason is None
        ):
            return
        if body.state != "present":
            raise SourceError("representation_conflict")
        if charset not in (None, "utf8", "utf-8", "ascii", "us-ascii"):
            raise SourceError("charset_unsupported")
        text, size = self._body_text(message)
        self.charge("source_bytes", 3 * size)
        if not text.isascii() or re.search(r"%(?![0-9A-Fa-f]{2})", text):
            raise SourceError("representation_conflict")
        try:
            pairs = parse_qsl(
                text,
                keep_blank_values=True,
                strict_parsing=True,
                encoding="ascii" if charset in ("ascii", "us-ascii") else "utf-8",
                errors="strict",
                max_num_fields=self.limits.max_collection,
                separator="&",
            )
        except (ValueError, UnicodeError):
            raise SourceError("representation_conflict") from None
        if len(pairs) != len(items) or any(
            item.file_name is not None
            or item.content_type is not None
            or pair != (item.name, item.value)
            for pair, item in zip(pairs, items, strict=True)
        ):
            raise SourceError("representation_conflict")
        # Never use raw form text to resolve the requested operand; it only
        # corroborates the exact structured representation.

    def resolve(self, loc, name):
        row = self.rows.get(loc.occurrence_id)
        if row is None:
            raise SourceError("occurrence_mismatch")
        if loc.direction != ("request", "response")[
            loc.slot
        ] or not loc.kind.startswith(loc.direction + "_"):
            raise SourceError("direction_mismatch")
        matches = [
            m
            for m in row.messages
            if m.core.id == loc.message_id and m.core.position == loc.slot
        ]
        if len(matches) != 1:
            raise SourceError("binding_invalid")
        message = matches[0]
        self._check_shared(loc.message_id)
        if loc.kind == "request_header":
            return self._find(message.headers, loc, name, header=True)
        if loc.kind == "request_form_param":
            self._check_form(message)
            return self._find(message.post_data_params, loc, name)
        root = self._body(message)
        for ordinal, (key, value) in enumerate(root.items()):
            if key == name:
                if ordinal != loc.ordinal:
                    raise SourceError("ordinal_mismatch")
                return key, value
        raise SourceError("source_missing")
