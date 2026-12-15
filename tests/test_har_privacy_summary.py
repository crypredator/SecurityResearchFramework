"""Synthetic privacy field-presence tests; never use actual captures."""

import json
import subprocess
import sys

import pytest

from srf.integrations import har_privacy_summary as har


def _payload(*entries):
    return json.dumps({"log": {"entries": entries}}).encode("utf-8")


def test_only_field_presence_not_values():
    secret = "SYNTHETIC-PRIVATE-DO-NOT-SHARE"
    data = _payload(
        {
            "request": {
                "url": "https://example.invalid/" + secret,
                "headers": [{"name": "Authorization", "value": secret}],
                "cookies": [],
                "queryString": [],
                "postData": {"text": secret},
                "_extension": secret,
            },
            "response": {
                "headers": [],
                "cookies": [],
                "content": {"text": secret},
            },
        },
        {"request": {"url": secret}, "response": {"content": {}}},
        {"request": {}, "response": {}},
    )
    result = har.summarize_har_fields(data)
    assert result["entry_count"] == 3
    assert result["entries_with_field"] == {
        "request_url": 2,
        "request_headers": 1,
        "request_cookies": 1,
        "request_query": 1,
        "request_body": 1,
        "response_headers": 1,
        "response_cookies": 1,
        "response_content": 2,
        "response_text": 1,
    }
    encoded = json.dumps(result)
    assert secret not in encoded
    assert "Authorization" not in encoded
    assert "example.invalid" not in encoded
    assert "_extension" not in encoded


def test_empty_entries():
    result = har.summarize_har_fields(_payload())
    assert result["entry_count"] == 0
    assert all(value == 0 for value in result["entries_with_field"].values())


def test_presence_is_not_value_validation():
    result = har.summarize_har_fields(
        _payload({"request": {"url": None, "headers": []}, "response": {}})
    )
    assert result["entries_with_field"]["request_url"] == 1
    assert result["entries_with_field"]["request_headers"] == 1


@pytest.mark.parametrize(
    "payload",
    [
        b"",
        b"\xff",
        b"{",
        b"[]",
        b"{}",
        b'{"log":[]}',
        b'{"log":{}}',
        b'{"log":{"entries":null}}',
        b'{"log":{"entries":[null]}}',
        _payload({"response": {}}),
        _payload({"request": {}, "response": None}),
        _payload({"request": {}, "response": {"content": None}}),
        b'{"log":{"entries":[]},"log":{"entries":[]}}',
        b'{"log":{"entries":[{"request":{"url":"a","url":"b"},"response":{}}]}}',
        b"[" * 1500 + b"]" * 1500,
    ],
)
def test_invalid_input(payload):
    with pytest.raises(har.HarPrivacyError) as caught:
        har.summarize_har_fields(payload)
    assert caught.value.__context__ is None


@pytest.mark.parametrize("payload", [None, "{}", bytearray(b"{}")])
def test_exact_bytes(payload):
    with pytest.raises(har.HarPrivacyError):
        har.summarize_har_fields(payload)


def test_byte_budget_boundary():
    data = _payload()
    data += b" " * (har.MAX_HAR_BYTES - len(data))
    assert har.summarize_har_fields(data)["entry_count"] == 0
    with pytest.raises(har.HarPrivacyError):
        har.summarize_har_fields(data + b" ")


def test_entry_limit():
    entry = {"request": {}, "response": {}}
    assert (
        har.summarize_har_fields(_payload(*([entry] * har.MAX_ENTRIES)))["entry_count"]
        == har.MAX_ENTRIES
    )
    with pytest.raises(har.HarPrivacyError):
        har.summarize_har_fields(_payload(*([entry] * (har.MAX_ENTRIES + 1))))


@pytest.mark.parametrize("kind", ["missing", "directory", "invalid"])
def test_cli_fail_closed(tmp_path, capsys, kind):
    path = tmp_path / "synthetic-private-name"
    if kind == "directory":
        path.mkdir()
    elif kind == "invalid":
        path.write_bytes(b"synthetic-private-data")
    with pytest.raises(SystemExit) as caught:
        har.main([str(path)])
    assert caught.value.code == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "synthetic-private" not in captured.err


def test_argument_error(capsys):
    with pytest.raises(SystemExit) as caught:
        har.main(["--synthetic-private-option"])
    assert caught.value.code == 2
    assert "synthetic-private" not in capsys.readouterr().err


def test_cli_subprocess(tmp_path):
    path = tmp_path / "synthetic.har"
    path.write_bytes(
        _payload({"request": {"url": "synthetic-private"}, "response": {}})
    )
    result = subprocess.run(
        [sys.executable, "-m", "srf.integrations.har_privacy_summary", str(path)],
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
    )
    assert json.loads(result.stdout)["entry_count"] == 1
    assert "synthetic-private" not in result.stdout
    assert result.stderr == ""


def test_loader_os_error_does_not_retain_private_context(tmp_path, monkeypatch):
    path = tmp_path / "synthetic.har"
    path.write_bytes(_payload())

    def unavailable(*args, **kwargs):
        raise OSError("synthetic-private-path")

    monkeypatch.setattr(type(path), "open", unavailable)
    with pytest.raises(har.HarPrivacyError) as caught:
        har.load_selected_har_summary(path)
    assert caught.value.__context__ is None
    assert "synthetic-private" not in str(caught.value)
