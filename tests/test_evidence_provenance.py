"""Independent acceptance of the bounded offline source provenance resolver."""

import io
import json
import socket
import subprocess

import pytest

from srf.core.models import ArtifactBlob, Evidence, identity
from srf.core.validation import ResearchCase
from srf.integrations.http.har import PROFILE, import_artifact
from srf.integrations.http.models import ImportOptions
from srf.knowledge.evidence_provenance import resolve_evidence_provenance
from srf.knowledge.provenance_models import ProvenanceError, ProvenanceQuery

MISSING = "f" * 64
RAW = json.dumps(
    {
        "log": {
            "version": "1.2",
            "entries": [
                {
                    "startedDateTime": "2026-01-01T00:00:00Z",
                    "time": 1,
                    "timings": {"send": 0, "wait": 1, "receive": 0},
                    "request": {
                        "method": "GET",
                        "url": "https://example.invalid/a",
                        "httpVersion": "HTTP/1.1",
                        "headers": [],
                    },
                    "response": {
                        "status": 200,
                        "statusText": "OK",
                        "httpVersion": "HTTP/1.1",
                        "headers": [],
                        "content": {
                            "size": 0,
                            "text": "synthetic-private-marker",
                            "a/b": {"~key": None},
                            "array": [0, False],
                        },
                    },
                },
                {
                    "request": {
                        "method": "POST",
                        "url": "https://example.invalid/b",
                        "httpVersion": "HTTP/1.1",
                        "headers": [],
                    },
                    "response": {
                        "status": 403,
                        "httpVersion": "HTTP/1.1",
                        "headers": [],
                    },
                },
            ],
        }
    }
).encode("utf-8")


def setup(
    raw=RAW,
    *,
    profile=PROFILE,
    case_label="synthetic",
    position=0,
    selector="/log/entries/0/request/method",
    representation="raw",
    transformations=(),
):
    case, receipt = ResearchCase(case=case_label).register(raw, "fixture", "receipt-a")
    case, row = case.record_occurrence(receipt.id, profile, position)
    evidence = Evidence(
        id=identity("test-evidence", "one"),
        occurrence_id=row.id,
        selector=selector,
        representation=representation,
        transformations=transformations,
    )
    case = ResearchCase(**(dict(case) | {"evidence": (evidence,)}))
    return case, receipt, row, evidence


def resolve(case, receipt, raw, *ids):
    return resolve_evidence_provenance(
        case, ProvenanceQuery(receipt_id=receipt.id, evidence_ids=ids), raw=raw
    )


def one(*, raw=RAW, **kwargs):
    case, receipt, row, ev = setup(raw, **kwargs)
    return resolve(case, receipt, raw, ev.id).items[0]


def test_imported_har_locator_and_all_trust_flags():
    imported = import_artifact(
        ResearchCase(case="actual-import"),
        io.BytesIO(RAW),
        ImportOptions(registration_key="import"),
    )
    row = imported.case.occurrences[0]
    ev = Evidence(
        occurrence_id=row.id,
        selector="/log/entries/0/response/content/text",
        representation="raw",
    )
    case = ResearchCase(**(dict(imported.case) | {"evidence": (ev,)}))
    report = resolve(case, imported.receipt, RAW, ev.id)
    (item,) = report.items
    assert item.status == item.diagnostic == "RAW_LOCATOR_RESOLVED"
    assert item.occurrence_id == row.id
    assert item.descriptor_digest == identity(
        "evidence-provenance-descriptor",
        ev.id,
        row.id,
        ev.selector,
        ev.representation,
        *ev.transformations,
    )
    assert report.case_digest == identity("scope-case", case.case)
    assert report.receipt_id == imported.receipt.id
    assert report.blob_id == ArtifactBlob.from_bytes(RAW).id
    assert report.blob_integrity_verified
    assert not report.assertion_truth_verified
    assert not report.authorization_verified
    assert not report.context_verified
    assert not report.finding_created
    assert not report.dispatch_enabled
    serialized = report.model_dump_json()
    for secret in ("synthetic-private-marker", "example.invalid", ev.selector):
        assert secret not in serialized


@pytest.mark.parametrize(
    "selector",
    [
        "/log/entries/0/response/content/a~1b/~0key",
        "/log/entries/0/response/content/array/0",
        "/log/entries/0/response/content/array/1",
        "/log/entries/0/response",
    ],
)
def test_exact_pointer_resolves_null_false_zero_and_containers(selector):
    assert one(selector=selector).status == "RAW_LOCATOR_RESOLVED"


@pytest.mark.parametrize(
    "selector,reason",
    [
        ("/log/entries/1/request/method", "SELECTOR_INVALID"),
        ("/log/entries/00/request/method", "SELECTOR_INVALID"),
        ("/log/entries/0/response/content/a~2b", "SELECTOR_INVALID"),
        ("/log/entries/0/response/content/array/01", "SELECTOR_INVALID"),
        ("/log/entries/0/response/content/array/-", "SELECTOR_INVALID"),
        ("/log/entries/0/response/content/array/9", "SELECTOR_NOT_FOUND"),
        ("/log/entries/0/request/no-such-key", "SELECTOR_NOT_FOUND"),
        ("/log/entries/0/request/method/child", "SELECTOR_NOT_FOUND"),
        ("/log/entries/0/startedDateTime", "SELECTOR_INVALID"),
        ("/log/entries/0/response/content/a%2Fb", "SELECTOR_NOT_FOUND"),
    ],
)
def test_bad_or_unresolvable_pointer(selector, reason):
    item = one(selector=selector)
    assert item.status == "UNRESOLVED"
    assert item.diagnostic == reason


@pytest.mark.parametrize(
    "representation,transformations",
    [
        ("normalized", ("HAR normalized representation",)),
        ("redacted", ("redaction",)),
        ("raw", ("unverified transform",)),
    ],
)
def test_derived_evidence_is_never_resolved_as_raw(representation, transformations):
    item = one(representation=representation, transformations=transformations)
    assert (item.status, item.diagnostic) == ("SOURCE_BOUND_ONLY", "DERIVED_EVIDENCE")


def test_native_selector_not_guessed():
    item = one(selector="request[0].method+url")
    assert (item.status, item.diagnostic) == (
        "SOURCE_BOUND_ONLY",
        "UNSUPPORTED_SELECTOR",
    )


def test_other_source_profile_only_has_byte_linkage():
    item = one(
        raw=b"fixture context document",
        profile="relationship-context.v1",
        selector="relationship-context.v1",
    )
    assert (item.status, item.diagnostic) == (
        "SOURCE_BOUND_ONLY",
        "UNSUPPORTED_PROFILE",
    )


def test_out_of_range_occurrence_never_resolves():
    item = one(position=2, selector="/log/entries/2/request/method")
    assert (item.status, item.diagnostic) == ("UNRESOLVED", "OCCURRENCE_OUT_OF_RANGE")


def test_missing_evidence_has_no_linkage():
    case, receipt, _, _ = setup()
    (item,) = resolve(case, receipt, RAW, MISSING).items
    assert (item.status, item.diagnostic) == ("UNRESOLVED", "EVIDENCE_NOT_FOUND")
    assert item.occurrence_id is item.descriptor_digest is None


def test_equal_blob_different_receipt_does_not_inherit_occurrence_link():
    case, receipt, row, ev = setup()
    case, other = case.register(RAW, "fixture", "receipt-b")
    (item,) = resolve(case, other, RAW, ev.id).items
    assert (item.status, item.diagnostic) == ("UNRESOLVED", "RECEIPT_NOT_LINKED")
    assert item.occurrence_id is item.descriptor_digest is None
    case, same = case.record_occurrence(other.id, PROFILE, 0)
    assert same == row
    assert resolve(case, other, RAW, ev.id).items[0].status == "RAW_LOCATOR_RESOLVED"


def test_changed_source_bytes_rejected_even_same_size():
    case, receipt, _, ev = setup()
    altered = RAW.replace(b"GET", b"PUT")
    assert len(altered) == len(RAW)
    with pytest.raises(ProvenanceError, match="^source_mismatch$"):
        resolve(case, receipt, altered, ev.id)


def test_wrong_blob_size_rejected():
    case, receipt, _, ev = setup()
    wrong_blob = case.blobs[0].model_copy(update={"size": len(RAW) + 1})
    malformed = case.model_copy(update={"blobs": (wrong_blob,)})
    with pytest.raises(ProvenanceError, match="^source_mismatch$"):
        resolve(malformed, receipt, RAW, ev.id)


def test_unknown_receipt_rejected():
    case, _, _, ev = setup()
    with pytest.raises(ProvenanceError, match="^receipt_not_found$"):
        resolve_evidence_provenance(
            case, ProvenanceQuery(receipt_id=MISSING, evidence_ids=(ev.id,)), raw=RAW
        )


@pytest.mark.parametrize(
    "raw",
    [
        b'{"log":{"version":"1.2","entries":[{"request":{"method":"GET","method":"POST"}}]}}',
        b'{"log":{"version":"1.2","entries":[{"request":{"number":NaN}}]}}',
        b'{"log":{"version":"1.2","entries":[{"request":{"number":1e9999}}]}}',
        b'{"log":{"version":"1.2","entries":[{"request":{"x":"\\ud800"}}]}}',
        b'{"log":{"version":"1.1","entries":[]}}',
        b'{"log":{"version":"1.2","entries":{}}}',
        b"\xff",
    ],
)
def test_ambiguous_or_invalid_har_is_never_resolved(raw):
    case, receipt, _, ev = setup(raw)
    with pytest.raises(ProvenanceError, match="^source_invalid$") as exc:
        resolve(case, receipt, raw, ev.id)
    assert exc.value.__cause__ is exc.value.__context__ is None


def test_utf8_bom_is_supported():
    assert one(raw=b"\xef\xbb\xbf" + RAW).status == "RAW_LOCATOR_RESOLVED"


@pytest.mark.parametrize(
    "field",
    ["evidence", "blobs", "receipts", "occurrences", "receipt_occurrence_links"],
)
def test_duplicate_graph_identity_rejected(field):
    case, receipt, _, ev = setup()
    values = getattr(case, field)
    forged = case.model_copy(update={field: (*values, values[0])})
    with pytest.raises(ProvenanceError, match="^invalid_graph$"):
        resolve(forged, receipt, RAW, ev.id)


@pytest.mark.parametrize(
    "field,value",
    [
        ("receipt_occurrence_links", ()),
        ("blobs", ()),
        ("occurrences", ()),
        ("case", "foreign"),
    ],
)
def test_broken_graph_is_not_a_valid_source_binding(field, value):
    case, receipt, _, ev = setup()
    forged = case.model_copy(update={field: value})
    with pytest.raises(ProvenanceError, match="^invalid_graph$"):
        resolve(forged, receipt, RAW, ev.id)


def test_invalid_nested_type_is_rejected():
    case, receipt, _, ev = setup()
    forged = case.model_copy(update={"evidence": (dict(ev),)})
    with pytest.raises(ProvenanceError, match="^invalid_graph$"):
        resolve(forged, receipt, RAW, ev.id)


def test_invalid_evidence_model_fields_revalidated():
    case, receipt, _, ev = setup()
    forged = case.model_copy(
        update={
            "evidence": (
                ev.model_copy(
                    update={"representation": "normalized", "transformations": ()}
                ),
            )
        }
    )
    with pytest.raises(ProvenanceError, match="^invalid_graph$"):
        resolve(forged, receipt, RAW, ev.id)


def test_query_model_construct_bypass_revalidated():
    case, receipt, _, ev = setup()
    q = ProvenanceQuery.model_construct(
        receipt_id=receipt.id, evidence_ids=(ev.id, ev.id)
    )
    with pytest.raises(ProvenanceError, match="^invalid_input$"):
        resolve_evidence_provenance(case, q, raw=RAW)


def test_source_and_graph_limits(monkeypatch):
    case, receipt, _, ev = setup()
    monkeypatch.setattr("srf.knowledge.evidence_provenance.MAX_SOURCE_BYTES", 1)
    with pytest.raises(ProvenanceError, match="^resource_limit$"):
        resolve(case, receipt, RAW, ev.id)
    monkeypatch.setattr("srf.knowledge.evidence_provenance.MAX_SOURCE_BYTES", len(RAW))
    monkeypatch.setattr("srf.knowledge.evidence_provenance.MAX_GRAPH_ITEMS", 4)
    with pytest.raises(ProvenanceError, match="^resource_limit$"):
        resolve(case, receipt, RAW, ev.id)


def test_descriptor_binding_changes_when_same_evidence_id_is_reused():
    case, receipt, _, ev = setup()
    first = resolve(case, receipt, RAW, ev.id).items[0]
    changed = ev.model_copy(update={"selector": "/log/entries/0/request/url"})
    second_case = case.model_copy(update={"evidence": (changed,)})
    second = resolve(second_case, receipt, RAW, ev.id).items[0]
    assert first.evidence_id == second.evidence_id
    assert first.descriptor_digest != second.descriptor_digest


def test_query_and_graph_order_do_not_affect_result():
    case, receipt, row, ev = setup()
    other = Evidence(
        occurrence_id=row.id,
        selector="/log/entries/0/response/status",
        representation="raw",
    )
    case = case.model_copy(update={"evidence": (ev, other)})
    result = resolve(case, receipt, RAW, ev.id, other.id, MISSING)
    reversed_case = case.model_copy(update={"evidence": (other, ev)})
    assert result == resolve(reversed_case, receipt, RAW, MISSING, other.id, ev.id)
    assert [i.evidence_id for i in result.items] == sorted((ev.id, other.id, MISSING))


def test_no_external_io_or_mutation(monkeypatch):
    case, receipt, _, ev = setup()
    before = case.model_dump()

    def forbidden(*args, **kwargs):
        pytest.fail("unexpected I/O")

    monkeypatch.setattr("builtins.open", forbidden)
    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    assert resolve(case, receipt, RAW, ev.id).items[0].status == "RAW_LOCATOR_RESOLVED"
    assert case.model_dump() == before


def test_graph_text_budget(monkeypatch):
    case, receipt, _, ev = setup()
    monkeypatch.setattr("srf.knowledge.evidence_provenance.MAX_GRAPH_TEXT_CHARS", 1)
    with pytest.raises(ProvenanceError, match="^resource_limit$"):
        resolve(case, receipt, RAW, ev.id)


def test_json_node_budget(monkeypatch):
    case, receipt, _, ev = setup()
    monkeypatch.setattr("srf.knowledge.evidence_provenance.MAX_JSON_NODES", 3)
    with pytest.raises(ProvenanceError, match="^resource_limit$"):
        resolve(case, receipt, RAW, ev.id)


def test_json_depth_budget(monkeypatch):
    case, receipt, _, ev = setup()
    monkeypatch.setattr("srf.knowledge.evidence_provenance.MAX_JSON_DEPTH", 2)
    with pytest.raises(ProvenanceError, match="^resource_limit$"):
        resolve(case, receipt, RAW, ev.id)


def test_entry_count_budget(monkeypatch):
    case, receipt, _, ev = setup()
    monkeypatch.setattr("srf.knowledge.evidence_provenance.MAX_HAR_ENTRIES", 1)
    with pytest.raises(ProvenanceError, match="^resource_limit$"):
        resolve(case, receipt, RAW, ev.id)


def test_pointer_token_budget(monkeypatch):
    case, receipt, _, ev = setup()
    monkeypatch.setattr("srf.knowledge.evidence_provenance.MAX_POINTER_TOKENS", 3)
    with pytest.raises(ProvenanceError, match="^resource_limit$"):
        resolve(case, receipt, RAW, ev.id)


def test_cross_blob_receipt_link_rejected():
    case, receipt, _, ev = setup()
    case, other = case.register(b"another source", "fixture", "receipt-b")
    link = case.receipt_occurrence_links[0].model_copy(update={"receipt_id": other.id})
    forged = case.model_copy(update={"receipt_occurrence_links": (link,)})
    with pytest.raises(ProvenanceError, match="^invalid_graph$"):
        resolve(forged, receipt, RAW, ev.id)


def test_invalid_raw_type_is_rejected():
    case, receipt, _, ev = setup()
    with pytest.raises(ProvenanceError, match="^invalid_input$"):
        resolve(case, receipt, bytearray(RAW), ev.id)


def test_pointer_fragment_is_not_a_supported_raw_selector():
    item = one(selector="/log/entries/0/response/content/text#/secret")
    assert (item.status, item.diagnostic) == (
        "SOURCE_BOUND_ONLY",
        "UNSUPPORTED_SELECTOR",
    )


def test_har_entry_must_be_object():
    item = one(raw=b'{"log":{"version":"1.2","entries":[null]}}')
    assert (item.status, item.diagnostic) == ("UNRESOLVED", "OCCURRENCE_OUT_OF_RANGE")


def test_missing_evidence_does_not_skip_blob_integrity():
    case, receipt, _, _ = setup()
    with pytest.raises(ProvenanceError, match="^source_mismatch$"):
        resolve(case, receipt, b"wrong bytes", MISSING)


def test_wrong_type_message_container_never_resolves():
    item = one(raw=b'{"log":{"version":"1.2","entries":[{"request":true}]}}')
    assert (item.status, item.diagnostic) == ("UNRESOLVED", "SELECTOR_NOT_FOUND")


def test_derived_har_evidence_still_requires_valid_container():
    case, receipt, _, ev = setup(
        b"invalid JSON",
        representation="normalized",
        transformations=("HAR normalized representation",),
    )
    with pytest.raises(ProvenanceError, match="^source_invalid$"):
        resolve(case, receipt, b"invalid JSON", ev.id)


def test_invalid_bool_occurrence_position_is_rejected():
    case, receipt, row, ev = setup()
    forged = case.model_copy(
        update={"occurrences": (row.model_copy(update={"position": False}),)}
    )
    with pytest.raises(ProvenanceError, match="^invalid_graph$"):
        resolve(forged, receipt, RAW, ev.id)


def test_case_label_not_silently_normalized():
    case, receipt, _, ev = setup()
    forged = case.model_copy(update={"case": " " + case.case})
    with pytest.raises(ProvenanceError, match="^invalid_graph$"):
        resolve(forged, receipt, RAW, ev.id)


def test_source_bound_only_never_resolves_raw_values():
    case, receipt, _, ev = setup(
        b"not HAR", profile="context.v1", selector="context.v1"
    )
    result = resolve(case, receipt, b"not HAR", ev.id)
    assert result.items[0].status == "SOURCE_BOUND_ONLY"
    assert result.blob_integrity_verified is True
    assert result.assertion_truth_verified is False
    assert result.context_verified is False
    assert result.authorization_verified is False


def test_empty_non_har_artifact_only_source_bound():
    item = one(raw=b"", profile="context.v1", selector="context.v1")
    assert item.status == "SOURCE_BOUND_ONLY"


@pytest.mark.parametrize("value", ["not-a-tuple", [], None])
def test_unchecked_graph_collection_type(value):
    case, receipt, _, ev = setup()
    forged = case.model_copy(update={"evidence": value})
    with pytest.raises(ProvenanceError, match="^invalid_graph$"):
        resolve(forged, receipt, RAW, ev.id)


@pytest.mark.parametrize(
    "updates",
    [
        {"selector": "x" * 2049},
        {"transformations": ("synthetic",) * 17},
        {"transformations": ("x" * 4097,)},
    ],
)
def test_per_field_graph_resource_bounds(updates):
    case, receipt, _, ev = setup()
    forged = case.model_copy(update={"evidence": (ev.model_copy(update=updates),)})
    with pytest.raises(ProvenanceError, match="^resource_limit$"):
        resolve(forged, receipt, RAW, ev.id)


@pytest.mark.parametrize(
    "updates",
    [
        {"selector": " secret-marker "},
        {"selector": "\ud800"},
        {"id": "invalid"},
        {"transformations": ["synthetic"]},
        {"representation": "unrecognized"},
        {"unexpected": True},
    ],
)
def test_invalid_graph_field_does_not_echo_input(updates):
    case, receipt, _, ev = setup()
    forged = case.model_copy(update={"evidence": (ev.model_copy(update=updates),)})
    with pytest.raises(ProvenanceError, match="^invalid_graph$") as exc:
        resolve(forged, receipt, RAW, ev.id)
    assert exc.value.__cause__ is exc.value.__context__ is None


@pytest.mark.parametrize("value", [True, -1, "1"])
def test_invalid_blob_size_type(value):
    case, receipt, _, ev = setup()
    forged = case.model_copy(
        update={"blobs": (case.blobs[0].model_copy(update={"size": value}),)}
    )
    with pytest.raises(ProvenanceError, match="^invalid_graph$"):
        resolve(forged, receipt, RAW, ev.id)


@pytest.mark.parametrize(
    "selector",
    [
        "/log/entries/0/response/content/array/-1",
        "/log/entries/0/response/content/array/\u0660",
    ],
)
def test_non_ascii_or_negative_array_index_rejected(selector):
    item = one(selector=selector)
    assert item.diagnostic == "SELECTOR_INVALID"


def test_very_long_array_index_is_not_converted_to_big_integer():
    item = one(selector="/log/entries/0/response/content/array/" + "9" * 1000)
    assert item.diagnostic == "SELECTOR_NOT_FOUND"


def test_pointer_decodes_escaped_tilde_exactly_once():
    raw = b'{"log":{"version":"1.2","entries":[{"request":{"~1":1,"":2}}]}}'
    assert (
        one(raw=raw, selector="/log/entries/0/request/~01").status
        == "RAW_LOCATOR_RESOLVED"
    )
    assert (
        one(raw=raw, selector="/log/entries/0/request/").status
        == "RAW_LOCATOR_RESOLVED"
    )


def test_duplicate_escaped_json_key_rejected():
    raw = b'{"log":{"version":"1.2","entries":[{"request":{"a":1,"\\u0061":2}}]}}'
    case, receipt, _, ev = setup(raw)
    with pytest.raises(ProvenanceError, match="^source_invalid$"):
        resolve(case, receipt, raw, ev.id)


def test_invalid_unicode_in_unselected_entry_is_rejected():
    raw = (
        b'{"log":{"version":"1.2","entries":[{"request":{"method":"GET"}},'
        b'{"x":"\\ud800"}]}}'
    )
    case, receipt, _, ev = setup(raw)
    with pytest.raises(ProvenanceError, match="^source_invalid$"):
        resolve(case, receipt, raw, ev.id)


def test_large_json_integer_can_resolve_existence_only():
    raw = (
        b'{"log":{"version":"1.2","entries":[{"request":{"method":'
        + b"9" * 5000
        + b"}}]}}"
    )
    assert one(raw=raw).status == "RAW_LOCATOR_RESOLVED"


def test_exact_json_node_and_depth_boundaries(monkeypatch):
    raw = b'{"log":{"version":"1.2","entries":[{"request":{"method":"GET"}}]}}'
    mod = "srf.knowledge.evidence_provenance."
    # Seven JSON nodes; the selected method is at depth five.
    monkeypatch.setattr(mod + "MAX_JSON_NODES", 7)
    monkeypatch.setattr(mod + "MAX_JSON_DEPTH", 5)
    assert one(raw=raw).status == "RAW_LOCATOR_RESOLVED"
    monkeypatch.setattr(mod + "MAX_JSON_NODES", 6)
    with pytest.raises(ProvenanceError, match="^resource_limit$"):
        one(raw=raw)
    monkeypatch.setattr(mod + "MAX_JSON_NODES", 7)
    monkeypatch.setattr(mod + "MAX_JSON_DEPTH", 4)
    with pytest.raises(ProvenanceError, match="^resource_limit$"):
        one(raw=raw)


def test_source_parse_once_for_multiple_items(monkeypatch):
    import srf.knowledge.evidence_provenance as implementation

    case, receipt, row, ev = setup()
    other = Evidence(
        occurrence_id=row.id,
        selector="/log/entries/0/response/status",
        representation="raw",
    )
    case = case.model_copy(update={"evidence": (ev, other)})
    original = implementation._har_entries
    calls = []

    def spy(raw):
        calls.append(len(raw))
        return original(raw)

    monkeypatch.setattr(implementation, "_har_entries", spy)
    report = resolve(case, receipt, RAW, ev.id, other.id)
    assert all(i.status == "RAW_LOCATOR_RESOLVED" for i in report.items)
    assert calls == [len(RAW)]


def test_public_package_exports():
    from srf import knowledge
    from srf.knowledge.provenance_models import EvidenceProvenanceItem, ProvenanceReport

    assert knowledge.resolve_evidence_provenance is resolve_evidence_provenance
    assert knowledge.ProvenanceError is ProvenanceError
    assert knowledge.ProvenanceQuery is ProvenanceQuery
    assert knowledge.ProvenanceReport is ProvenanceReport
    assert knowledge.EvidenceProvenanceItem is EvidenceProvenanceItem
    for name in (
        "resolve_evidence_provenance",
        "ProvenanceError",
        "ProvenanceQuery",
        "ProvenanceReport",
        "EvidenceProvenanceItem",
    ):
        assert name in knowledge.__all__
