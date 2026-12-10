"""Resolve source membership and direct raw HAR locators in memory."""

import hashlib
import json
import math

from srf.core.models import (
    ArtifactBlob,
    ArtifactReceipt,
    Evidence,
    ReceiptOccurrenceLink,
    SourceRecordOccurrence,
    identity,
)
from srf.core.validation import ResearchCase
from srf.integrations.http.har import PROFILE

from .provenance_models import (
    MAX_EVIDENCE_IDS,
    MAX_GRAPH_ITEMS,
    MAX_GRAPH_TEXT_CHARS,
    MAX_HAR_ENTRIES,
    MAX_JSON_DEPTH,
    MAX_JSON_NODES,
    MAX_POINTER_TOKENS,
    MAX_SELECTOR_CHARS,
    MAX_SOURCE_BYTES,
    MAX_TEXT_CHARS,
    MAX_TRANSFORMATIONS,
    EvidenceProvenanceItem,
    ProvenanceDiagnostic,
    ProvenanceError,
    ProvenanceQuery,
    ProvenanceReport,
)


def _fields(model, cls, error):
    if type(model) is not cls or model.__dict__.keys() != cls.model_fields.keys():
        raise ProvenanceError(error)
    if model.model_extra is not None:
        raise ProvenanceError(error)
    return model.__dict__


def _digest_string(value):
    return (
        type(value) is str
        and len(value) == 64
        and all(c in "0123456789abcdef" for c in value)
    )


def _check_query(query):
    _fields(query, ProvenanceQuery, "invalid_input")
    ids = query.evidence_ids
    if (
        not _digest_string(query.receipt_id)
        or type(ids) is not tuple
        or not 1 <= len(ids) <= MAX_EVIDENCE_IDS
        or not all(_digest_string(key) for key in ids)
        or len(set(ids)) != len(ids)
    ):
        raise ProvenanceError("invalid_input")


class _GraphIndexBuilder:
    def __init__(self):
        self.chars = 0

    def text(self, value):
        if type(value) is not str:
            raise ProvenanceError("invalid_graph")
        self.chars += len(value)
        if len(value) > MAX_TEXT_CHARS or self.chars > MAX_GRAPH_TEXT_CHARS:
            raise ProvenanceError("resource_limit")
        if not value or value != value.strip():
            raise ProvenanceError("invalid_graph")
        value.encode("utf-8")

    def index(self, collection, cls):
        indexed = {}
        for item in collection:
            fields = _fields(item, cls, "invalid_graph")
            for name, value in fields.items():
                if name in ("size", "position"):
                    if type(value) is not int or value < 0:
                        raise ProvenanceError("invalid_graph")
                elif name == "transformations":
                    if type(value) is not tuple:
                        raise ProvenanceError("invalid_graph")
                    if len(value) > MAX_TRANSFORMATIONS:
                        raise ProvenanceError("resource_limit")
                    for step in value:
                        self.text(step)
                else:
                    self.text(value)
                    if name in ("id", "occurrence_id", "receipt_id", "blob_id"):
                        if not _digest_string(value):
                            raise ProvenanceError("invalid_graph")
                    if name == "selector" and len(value) > MAX_SELECTOR_CHARS:
                        raise ProvenanceError("resource_limit")
            checked = cls(**fields)
            if checked.__dict__ != fields:
                raise ProvenanceError("invalid_graph")
            key = checked.id
            if key in indexed:
                raise ProvenanceError("invalid_graph")
            indexed[key] = checked
        return indexed


def _source_graph(case, receipt_id):
    _fields(case, ResearchCase, "invalid_graph")
    builder = _GraphIndexBuilder()
    builder.text(case.case)
    collections = (
        case.blobs,
        case.receipts,
        case.occurrences,
        case.receipt_occurrence_links,
        case.evidence,
    )
    if any(type(items) is not tuple for items in collections):
        raise ProvenanceError("invalid_graph")
    if sum(map(len, collections)) > MAX_GRAPH_ITEMS:
        raise ProvenanceError("resource_limit")

    blobs = builder.index(case.blobs, ArtifactBlob)
    receipts = builder.index(case.receipts, ArtifactReceipt)
    rows = builder.index(case.occurrences, SourceRecordOccurrence)
    links = builder.index(case.receipt_occurrence_links, ReceiptOccurrenceLink)
    evidence = builder.index(case.evidence, Evidence)
    for collection in (receipts, rows):
        for record in collection.values():
            if record.case != case.case or record.blob_id not in blobs:
                raise ProvenanceError("invalid_graph")

    linked = set()
    selected_rows = set()
    for link in links.values():
        receipt = receipts.get(link.receipt_id)
        row = rows.get(link.occurrence_id)
        if receipt is None or row is None or row.blob_id != receipt.blob_id:
            raise ProvenanceError("invalid_graph")
        linked.add(link.occurrence_id)
        if link.receipt_id == receipt_id:
            selected_rows.add(link.occurrence_id)
    if len(linked) != len(rows) or any(
        ev.occurrence_id not in rows for ev in evidence.values()
    ):
        raise ProvenanceError("invalid_graph")
    if receipt_id not in receipts:
        raise ProvenanceError("receipt_not_found")
    return blobs[receipts[receipt_id].blob_id], rows, selected_rows, evidence


def _json_budget(text):
    """Bound allocation and parser nesting before decoding the object tree.

    For valid JSON, each object colon, first array element and array comma
    accounts for exactly one child. Delimiters in strings have no effect.
    The JSON decoder remains responsible for syntax.
    """
    stack = []
    quoted = escaped = False
    previous = None
    count = 1
    if count > MAX_JSON_NODES:
        raise ProvenanceError("resource_limit")
    for char in text:
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
            continue
        if char in " \t\r\n":
            continue
        if (
            (previous == "[" and char != "]")
            or char == ":"
            or (char == "," and stack and stack[-1] == "[")
        ):
            count += 1
            if count > MAX_JSON_NODES or len(stack) > MAX_JSON_DEPTH:
                raise ProvenanceError("resource_limit")
        if char == '"':
            quoted = True
        elif char in "[{":
            if len(stack) > MAX_JSON_DEPTH:
                raise ProvenanceError("resource_limit")
            stack.append(char)
        elif char in "]}":
            expected = "{" if char == "}" else "["
            if not stack or stack.pop() != expected:
                raise ProvenanceError("source_invalid")
        previous = char


def _object(pairs):
    obj = {}
    for key, value in pairs:
        key.encode("utf-8")  # JSON escapes can introduce unpaired surrogates.
        if key in obj:
            raise ProvenanceError("source_invalid")
        obj[key] = value
    return obj


def _finite_number(token):
    value = float(token)
    if not math.isfinite(value):
        raise ProvenanceError("source_invalid")
    return value


def _har_entries(raw):
    try:
        text = raw.decode("utf-8").removeprefix("\ufeff")
        _json_budget(text)
        root = json.loads(
            text,
            object_pairs_hook=_object,
            parse_constant=_finite_number,
            parse_float=_finite_number,
            # Only node existence matters. Avoid unbounded integer conversion;
            # the decoder already validated the grammar of the integer token.
            parse_int=lambda _: 0,
        )
        log = root.get("log") if type(root) is dict else None
        if type(log) is not dict or log.get("version") != "1.2":
            raise ProvenanceError("source_invalid")
        entries = log.get("entries")
        if type(entries) is not list:
            raise ProvenanceError("source_invalid")
        if len(entries) > MAX_HAR_ENTRIES:
            raise ProvenanceError("resource_limit")
        # Check string values throughout the document, including unrelated
        # entries. Iterators keep auxiliary traversal space bounded by depth.
        stack = [iter((root,))]
        while stack:
            for value in stack[-1]:
                if type(value) is dict:
                    stack.append(iter(value.values()))
                    break
                if type(value) is list:
                    stack.append(iter(value))
                    break
                if type(value) is str:
                    value.encode("utf-8")
            else:
                stack.pop()
        return entries
    except ProvenanceError:
        raise
    except (RecursionError, MemoryError):
        code = "resource_limit"
    except (ValueError, OverflowError):
        code = "source_invalid"
    raise ProvenanceError(code)


def _pointer(entry, position: int, selector: str) -> ProvenanceDiagnostic:
    if selector.count("/") > MAX_POINTER_TOKENS:
        raise ProvenanceError("resource_limit")
    tokens = selector[1:].split("/")
    for i, token in enumerate(tokens):
        if "~" in token:
            if any(part[:1] not in ("0", "1") for part in token.split("~")[1:]):
                return "SELECTOR_INVALID"
            # Decode escaped slashes first so "~01" remains the literal "~1".
            tokens[i] = token.replace("~1", "/").replace("~0", "~")
    if (
        len(tokens) < 4
        or tokens[:3] != ["log", "entries", str(position)]
        or tokens[3] not in ("request", "response")
    ):
        return "SELECTOR_INVALID"
    node = entry.get(tokens[3])
    if type(node) is not dict:
        return "SELECTOR_NOT_FOUND"
    for token in tokens[4:]:
        if type(node) is dict:
            if token not in node:
                return "SELECTOR_NOT_FOUND"
            node = node[token]
        elif type(node) is list:
            if (
                not token.isascii()
                or not token.isdecimal()
                or (len(token) > 1 and token.startswith("0"))
            ):
                return "SELECTOR_INVALID"
            if len(token) > len(str(len(node))):
                return "SELECTOR_NOT_FOUND"
            index = int(token)
            if index >= len(node):
                return "SELECTOR_NOT_FOUND"
            node = node[index]
        else:
            return "SELECTOR_NOT_FOUND"
    return "RAW_LOCATOR_RESOLVED"


def _locate(ev, position, entries) -> ProvenanceDiagnostic:
    if position >= len(entries) or type(entries[position]) is not dict:
        return "OCCURRENCE_OUT_OF_RANGE"
    if ev.representation != "raw" or ev.transformations:
        return "DERIVED_EVIDENCE"
    if not ev.selector.startswith("/") or "#" in ev.selector:
        return "UNSUPPORTED_SELECTOR"
    return _pointer(entries[position], position, ev.selector)


def resolve_evidence_provenance(
    case: ResearchCase,
    query: ProvenanceQuery,
    *,
    raw: bytes,
) -> ProvenanceReport:
    """Verify selected receipt and resolve raw locators without exporting values."""
    if type(case) is not ResearchCase or type(raw) is not bytes:
        raise ProvenanceError("invalid_input")
    _check_query(query)
    if len(raw) > MAX_SOURCE_BYTES:
        raise ProvenanceError("resource_limit")
    try:
        blob, rows, selected_rows, evidence = _source_graph(case, query.receipt_id)
    except ProvenanceError:
        raise
    except MemoryError:
        error = "resource_limit"
    except (ValueError, TypeError, AttributeError, OverflowError):
        error = "invalid_graph"
    else:
        error = None
    if error is not None:
        raise ProvenanceError(error)
    if hashlib.sha256(raw).hexdigest() != blob.id or len(raw) != blob.size:
        raise ProvenanceError("source_mismatch")

    entries = None
    items = []
    for key in sorted(query.evidence_ids):
        ev = evidence.get(key)
        occurrence_id = descriptor_digest = None
        if ev is None:
            diagnostic = "EVIDENCE_NOT_FOUND"
        elif ev.occurrence_id not in selected_rows:
            diagnostic = "RECEIPT_NOT_LINKED"
        else:
            occurrence_id = ev.occurrence_id
            row = rows[occurrence_id]
            descriptor_digest = identity(
                "evidence-provenance-descriptor",
                key,
                occurrence_id,
                ev.selector,
                ev.representation,
                *ev.transformations,
            )
            if row.locator_profile != PROFILE:
                diagnostic = "UNSUPPORTED_PROFILE"
            else:
                if entries is None:
                    entries = _har_entries(raw)
                diagnostic = _locate(ev, row.position, entries)
        if diagnostic == "RAW_LOCATOR_RESOLVED":
            status = "RAW_LOCATOR_RESOLVED"
        elif diagnostic in (
            "UNSUPPORTED_PROFILE",
            "DERIVED_EVIDENCE",
            "UNSUPPORTED_SELECTOR",
        ):
            status = "SOURCE_BOUND_ONLY"
        else:
            status = "UNRESOLVED"
        items.append(
            EvidenceProvenanceItem(
                evidence_id=key,
                occurrence_id=occurrence_id,
                descriptor_digest=descriptor_digest,
                status=status,
                diagnostic=diagnostic,
            )
        )
    return ProvenanceReport(
        case_digest=identity("scope-case", case.case),
        receipt_id=query.receipt_id,
        blob_id=blob.id,
        items=tuple(items),
        blob_integrity_verified=True,
    )
