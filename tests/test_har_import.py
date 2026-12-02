import hashlib
import io
import json
import socket
from pathlib import Path

import pytest

from srf.core.validation import ResearchCase
from srf.integrations.http.har import import_artifact
from srf.integrations.http.models import ImportOptions

RAW = (Path(__file__).parent / "fixtures/http/synthetic_har_1_2.json").read_bytes()


def run(raw=RAW, case=None, **options):
    return import_artifact(
        case or ResearchCase(case="demo"), io.BytesIO(raw), ImportOptions(**options)
    )


def test_fixture_and_reimport(monkeypatch):
    def offline(*args, **kwargs):
        pytest.fail("unexpected network operation")

    monkeypatch.setattr(socket, "socket", offline)
    monkeypatch.setattr(socket, "getaddrinfo", offline)
    first = run(registration_key="a")
    assert first.status == "complete"
    assert first.receipt.blob_id == hashlib.sha256(RAW).hexdigest()
    a, b, c, d = first.exchanges
    assert a.occurrence_id != d.occurrence_id
    req, resp = a.messages
    assert req.method == "POST" and req.url.endswith("/api/example")
    assert resp.status == 200 and resp.version == "HTTP/1.1"
    assert [(h.name, h.value) for h in resp.headers[1:]] == [
        ("X-Synthetic", "one"),
        ("X-Synthetic", "two"),
    ]
    assert b.messages[1].body.decoded == bytes([0, 255, 1, 128])
    assert c.messages[1].body.state == "unavailable"
    assert b.messages[0].body.state == "omitted"
    assert a.duration_ms == 6 and dict(a.timings_ms)["wait"] == 4
    replay = run(case=first.case, registration_key="a")
    assert replay.case == first.case
    assert replay.receipt == first.receipt
    assert replay.exchanges == first.exchanges
    assert replay.summary == first.summary
    second = run(case=replay.case, registration_key="b")
    assert second.exchanges == first.exchanges
    assert second.case.messages == first.case.messages
    assert len(second.case.receipt_occurrence_links) == 8


def test_partial_entries_and_body():
    doc = json.loads(RAW)
    entries = doc["log"]["entries"]
    entries[0] = None
    del entries[1]["request"]
    entries[1]["response"]["content"]["text"] = "SECRET!"
    entries[2]["response"]["content"]["text"] = ""
    result = run(json.dumps(doc).encode())
    assert result.status == "partial" and len(result.case.occurrences) == 4
    (msg,) = result.exchanges[0].messages
    assert result.exchanges[0].position == 1 and msg.core.position == 1
    assert msg.body.state == "parse_error"
    assert result.exchanges[1].messages[1].body.state == "empty"
    assert "SECRET!" not in "".join(d.model_dump_json() for d in result.diagnostics)


@pytest.mark.parametrize(
    "raw", [b"{", b'{"log":1,"log":2}', b'{"log":{"version":"1.2"}}']
)
def test_bad_container(raw):
    result = run(raw)
    assert result.status == "failed" and not result.case.occurrences
    assert result.receipt.blob_id == hashlib.sha256(raw).hexdigest()


def test_limits():
    too_large = run(max_bytes=len(RAW) - 1)
    assert too_large.status == "failed" and not too_large.case.blobs
    limited = run(max_entries=1)
    assert limited.status == "partial"
    assert len(limited.case.occurrences) == 4
    assert len(limited.case.receipt_occurrence_links) == 4
    assert [exchange.position for exchange in limited.exchanges] == [0]
    assert limited.summary.discovered_records == 4
    assert limited.summary.processed_records == 1
    assert limited.summary.skipped_records == 3
    assert [(d.code, d.position) for d in limited.diagnostics] == [("entry_limit", 1)]
    assert run(max_depth=2).status == "failed"
    assert run(max_body=2).status == "partial"


def test_absolute_entry_ceiling_fails_before_occurrence_allocation(monkeypatch):
    from srf.integrations.http import har

    monkeypatch.setattr(har, "_MAX_DISCOVERED_ENTRIES", 3)
    result = run()
    assert result.status == "failed"
    assert result.summary.discovered_records == 4
    assert not result.case.occurrences
    assert [d.code for d in result.diagnostics] == ["entry_hard_limit"]


def test_duplicate_entry_member_preserves_other_entries():
    raw = RAW.replace(b'"status": 302', b'"status": 301, "status": 302')
    result = run(raw)
    assert result.status == "partial"
    assert len(result.case.occurrences) == 4
    assert [m.core.position for m in result.exchanges[2].messages] == [0]
    assert result.exchanges[3].position == 3


def test_conflict_retains_previous_interpretation():
    result = run()
    case = result.case
    previous = case.messages[0].model_copy(update={"exchange": "previous"})
    case = ResearchCase(**(dict(case) | {"messages": (previous, *case.messages[1:])}))
    imported = run(case=case)
    assert imported.case.messages[0] == previous
    canonical = {m.id: m for m in imported.case.messages}
    emitted = [m.core for exchange in imported.exchanges for m in exchange.messages]
    assert previous.id not in {m.id for m in emitted}
    assert all(canonical[m.id] == m for m in emitted)
    assert imported.summary.partial_records == 1
    assert imported.summary.extracted_messages == len(emitted) == 7
    assert "message_conflict" in {d.code for d in imported.diagnostics}


@pytest.mark.parametrize(
    ("limits", "index", "reason", "size"),
    [
        ({"max_body": 5}, 0, "text_limit", 11),
        ({"max_encoded_body": 7}, 1, "encoded_limit", 8),
        ({"max_body": 3}, 1, "decoded_limit", 8),
    ],
)
def test_body_limit_metadata(limits, index, reason, size):
    result = run(**limits)
    body = result.exchanges[index].messages[1].body
    assert body.state == "truncated" and body.limit_reason == reason
    assert body.exported_text_bytes == size
    assert body.declared_size == (4 if index else 11)
    assert body.text is None and body.decoded is None
    assert result.exchanges[2].messages[1].body.state == "unavailable"
    assert reason in {d.code for d in result.diagnostics}


def test_deadline_keeps_all_provenance(monkeypatch):
    from srf.integrations.http import har

    now = 0
    original = har._message

    def finish_first(*args):
        nonlocal now
        view = original(*args)
        if view.core.position == 1:
            now = 20
        return view

    monkeypatch.setattr(har, "monotonic", lambda: now)
    monkeypatch.setattr(har, "_message", finish_first)
    result = run()
    assert result.status == result.run.status == "partial"
    assert [r.position for r in result.case.occurrences] == [0, 1, 2, 3]
    assert {r.id for r in result.case.occurrences} == {
        link.occurrence_id
        for link in result.case.receipt_occurrence_links
        if link.receipt_id == result.receipt.id
    }
    assert [e.position for e in result.exchanges] == [0]
    assert len(result.case.messages) == result.summary.extracted_messages == 2
    assert (
        result.summary.processed_records == 1 and result.summary.discovered_records == 4
    )
    assert [(d.code, d.position) for d in result.diagnostics] == [("time_limit", 1)]


def test_run_metadata_is_safe_and_counts_attempts():
    doc = json.loads(RAW)
    doc["log"]["entries"][0] = None
    del doc["log"]["entries"][1]["request"]
    result = run(
        json.dumps(doc).encode(), source="secret-source", registration_key="secret-key"
    )
    assert result.run.timestamp.utcoffset().total_seconds() == 0
    assert result.run.format_profile == "HAR 1.2" and result.run.adapter == "har"
    assert result.run.options.max_body == ImportOptions().max_body
    assert "secret" not in result.run.model_dump_json()
    assert "secret" not in "".join(d.model_dump_json() for d in result.diagnostics)
    assert result.summary.model_dump() == dict(
        discovered_records=4,
        processed_records=4,
        partial_records=1,
        failed_records=1,
        unsupported_records=0,
        skipped_records=0,
        extracted_messages=5,
    )
    body = result.exchanges[0].messages[0].body
    assert body.transformations == ("base64_decode",)
    assert body.decoded_size == 4 and body.exported_text_bytes == 8


def test_structured_post_data_params_are_separate_from_body():
    doc = json.loads(RAW)
    request = doc["log"]["entries"][0]["request"]
    request["postData"].pop("text")
    request["postData"]["params"] = [
        {
            "name": "search",
            "value": "INJECTION_MARKER",
            "contentType": "text/plain",
            "comment": "synthetic parameter",
        },
        {
            "name": "upload",
            "fileName": "sample.txt",
            "contentType": "text/plain",
        },
    ]
    result = run(json.dumps(doc).encode())
    message = result.exchanges[0].messages[0]
    assert message.body.state == "unavailable"
    assert message.body.text is None and message.body.decoded is None
    assert [
        (p.ordinal, p.name, p.value, p.file_name, p.content_type, p.comment)
        for p in message.post_data_params
    ] == [
        (0, "search", "INJECTION_MARKER", None, "text/plain", "synthetic parameter"),
        (1, "upload", None, "sample.txt", "text/plain", None),
    ]


def test_structured_post_data_params_coexist_with_text():
    doc = json.loads(RAW)
    request = doc["log"]["entries"][0]["request"]
    request["postData"]["params"] = [
        {"name": "id", "value": "42"},
        {"name": "id", "value": "43"},
    ]
    result = run(json.dumps(doc).encode())
    message = result.exchanges[0].messages[0]
    assert message.body.state == "present"
    assert message.body.text == '{"id":1}'
    assert [(p.ordinal, p.name, p.value) for p in message.post_data_params] == [
        (0, "id", "42"),
        (1, "id", "43"),
    ]


def test_request_response_cookies_and_attributes_are_preserved():
    doc = json.loads(RAW)
    request = doc["log"]["entries"][0]["request"]
    response = doc["log"]["entries"][0]["response"]
    request["cookies"] = [
        {
            "name": "session",
            "value": "REQUEST_COOKIE_SECRET",
            "path": "/",
            "domain": "example.invalid",
            "expires": "2027-01-01T00:00:00Z",
            "httpOnly": True,
            "secure": True,
            "comment": "request cookie",
        }
    ]
    response["cookies"] = [
        {
            "name": "sid",
            "value": "RESPONSE_COOKIE_SECRET",
            "path": "/api",
            "domain": "example.invalid",
            "httpOnly": False,
            "secure": True,
        }
    ]
    result = run(json.dumps(doc).encode())
    req_cookie = result.exchanges[0].messages[0].cookies[0]
    resp_cookie = result.exchanges[0].messages[1].cookies[0]
    assert (
        req_cookie.ordinal,
        req_cookie.name,
        req_cookie.value,
        req_cookie.path,
        req_cookie.domain,
        req_cookie.expires,
        req_cookie.http_only,
        req_cookie.secure,
        req_cookie.comment,
    ) == (
        0,
        "session",
        "REQUEST_COOKIE_SECRET",
        "/",
        "example.invalid",
        "2027-01-01T00:00:00Z",
        True,
        True,
        "request cookie",
    )
    assert (
        resp_cookie.name,
        resp_cookie.value,
        resp_cookie.path,
        resp_cookie.domain,
        resp_cookie.http_only,
        resp_cookie.secure,
    ) == ("sid", "RESPONSE_COOKIE_SECRET", "/api", "example.invalid", False, True)
    diagnostics = "".join(d.model_dump_json() for d in result.diagnostics)
    assert "REQUEST_COOKIE_SECRET" not in diagnostics
    assert "RESPONSE_COOKIE_SECRET" not in diagnostics


def test_compression_metadata_is_preserved_without_wire_claim():
    doc = json.loads(RAW)
    content = doc["log"]["entries"][0]["response"]["content"]
    content["compression"] = 123
    result = run(json.dumps(doc).encode())
    body = result.exchanges[0].messages[1].body
    assert body.compression == 123
    assert body.transformations == ()


def test_structured_fields_are_stable_across_reimports():
    doc = json.loads(RAW)
    request = doc["log"]["entries"][0]["request"]
    request["postData"]["params"] = [{"name": "id", "value": "42"}]
    request["cookies"] = [{"name": "session", "value": "synthetic-cookie"}]
    response = doc["log"]["entries"][0]["response"]
    response["cookies"] = [{"name": "sid", "value": "synthetic-response-cookie"}]
    response["content"]["compression"] = 7
    raw = json.dumps(doc).encode()

    first = run(raw, registration_key="structured-a")
    replay = run(raw, case=first.case, registration_key="structured-a")
    second = run(raw, case=replay.case, registration_key="structured-b")

    assert replay.case == first.case
    assert replay.exchanges == first.exchanges
    assert second.exchanges == first.exchanges
    assert second.case.messages == first.case.messages
    assert len(second.case.receipt_occurrence_links) == 8


def test_invalid_structured_fields_do_not_leak_values_to_diagnostics():
    doc = json.loads(RAW)
    request = doc["log"]["entries"][0]["request"]
    request["postData"]["params"] = [
        {"name": 7, "value": "PARAM_SECRET_VALUE"}
    ]
    request["cookies"] = [{"name": 8, "value": "COOKIE_SECRET_VALUE"}]
    result = run(json.dumps(doc).encode())
    codes = {d.code for d in result.diagnostics}
    assert {"invalid_post_data_param", "invalid_cookie"} <= codes
    diagnostic_text = "".join(d.model_dump_json() for d in result.diagnostics)
    assert "PARAM_SECRET_VALUE" not in diagnostic_text
    assert "COOKIE_SECRET_VALUE" not in diagnostic_text
