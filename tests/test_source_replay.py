"""Synthetic tests of raw integrity and exact normalized import reproduction."""

import io
import json
import socket
import subprocess
from datetime import timedelta

import pytest
from pydantic import ValidationError
from test_scope_import import RAW, change_message, imported, manifest

from srf.core.models import identity
from srf.core.validation import ResearchCase
from srf.integrations.http.har import import_artifact
from srf.integrations.http.models import ImportOptions
from srf.knowledge import source_replay as sr
from srf.knowledge.scope_import import accept_import_scope, classify_import_scope


def verify(source=None, raw=RAW):
    return sr.verify_import_replay(imported(raw) if source is None else source, raw=raw)


def test_real_import_exact_replay_and_privacy():
    source = imported()
    report = verify(source)
    assert report.case_digest == identity("scope-case", source.case.case)
    assert report.receipt_id == source.receipt.id
    assert report.blob_id == source.receipt.blob_id
    assert report.exchange_count == len(source.exchanges)
    assert report.message_count == source.summary.extracted_messages
    assert report.blob_integrity_verified and report.normalized_projection_matched
    for flag in (
        "wire_authenticity_verified",
        "assertion_truth_verified",
        "authorization_verified",
        "context_verified",
        "finding_created",
        "dispatch_enabled",
    ):
        assert getattr(report, flag) is False
    assert "example.invalid" not in report.model_dump_json()
    assert verify(source) == report


def test_run_clock_is_not_evidence():
    source = imported()
    moved = source.model_copy(
        update={
            "run": source.run.model_copy(
                update={"timestamp": source.run.timestamp + timedelta(days=1)}
            )
        }
    )
    assert verify(moved) == verify(source)


def test_body_mutation_not_covered_by_scope_but_replay_detects_it():
    source = imported()
    m = manifest()
    acceptance = accept_import_scope(m, source, analyst_accepted=True)
    response = source.exchanges[0].messages[1]
    changed = change_message(
        source,
        1,
        body=response.body.model_copy(update={"text": "synthetic-private-marker"}),
    )
    assert classify_import_scope(m, changed, acceptance).acceptance == acceptance
    with pytest.raises(sr.SourceReplayError, match="^normalized_mismatch$") as exc:
        verify(changed)
    assert exc.value.__context__ is None


@pytest.mark.parametrize(
    "kind",
    [
        "headers",
        "status",
        "reason",
        "decoded",
        "cookie",
        "form_param",
        "selector",
        "exchange_position",
        "duration",
        "timings",
        "message_order",
        "exchange_order",
        "summary",
        "graph",
        "adapter",
        "bool_number",
        "list_exchanges",
        "extra_field",
    ],
)
def test_normalized_fields_are_compared_exactly(kind):
    source = imported()
    ex = source.exchanges[0]
    response = ex.messages[1]
    if kind == "headers":
        changed = change_message(source, 1, headers=response.headers[::-1])
    elif kind == "decoded":
        changed = change_message(
            source, 1, body=response.body.model_copy(update={"decoded": b"x"})
        )
    elif kind in ("cookie", "form_param"):
        from srf.integrations.http.models import FormParam, HarCookie

        fields = (
            {"cookies": (HarCookie(ordinal=0, name="x", value="y"),)}
            if kind == "cookie"
            else {"post_data_params": (FormParam(ordinal=0, name="x", value="y"),)}
        )
        changed = change_message(source, 1, **fields)
    elif kind in ("status", "reason", "selector"):
        changed = change_message(
            source,
            1,
            **{
                "status": {"status": 201},
                "reason": {"reason": "other"},
                "selector": {"selector": "other"},
            }[kind],
        )
    elif kind in (
        "exchange_position",
        "duration",
        "timings",
        "message_order",
        "bool_number",
    ):
        updates = {
            "exchange_position": {"position": 999},
            "duration": {"duration_ms": 123},
            "timings": {"timings_ms": ()},
            "message_order": {"messages": ex.messages[::-1]},
            "bool_number": {"position": False},
        }
        changed = source.model_copy(
            update={
                "exchanges": (
                    ex.model_copy(update=updates[kind]),
                    *source.exchanges[1:],
                )
            }
        )
    elif kind == "exchange_order":
        changed = source.model_copy(update={"exchanges": source.exchanges[::-1]})
    elif kind == "summary":
        changed = source.model_copy(
            update={"summary": source.summary.model_copy(update={"partial_records": 1})}
        )
    elif kind == "graph":
        changed = source.model_copy(
            update={
                "case": source.case.model_copy(update={"receipt_occurrence_links": ()})
            }
        )
    elif kind == "adapter":
        changed = source.model_copy(update={"adapter": "other"})
    elif kind == "list_exchanges":
        changed = source.model_copy(update={"exchanges": list(source.exchanges)})
    else:
        changed = source.model_copy(update={"extra": "private-marker"})
    with pytest.raises(
        sr.SourceReplayError, match="^(normalized_mismatch|invalid_input)$"
    ):
        verify(changed)


def test_bytes_and_blob_size_are_checked_before_replay(monkeypatch):
    source = imported()

    def forbidden(*args, **kwargs):
        pytest.fail("unbound source dispatched")

    monkeypatch.setattr(sr, "import_artifact", forbidden)
    with pytest.raises(sr.SourceReplayError, match="^source_mismatch$"):
        verify(source, RAW + b" ")
    blob = source.case.blobs[0].model_copy(update={"size": len(RAW) + 1})
    changed = source.model_copy(
        update={"case": source.case.model_copy(update={"blobs": (blob,)})}
    )
    with pytest.raises(sr.SourceReplayError, match="^source_mismatch$"):
        verify(changed)


def test_partial_capture_rejected():
    doc = json.loads(RAW)
    del doc["log"]["entries"][0]["request"]
    raw = json.dumps(doc).encode()
    with pytest.raises(sr.SourceReplayError, match="^incomplete_import$"):
        verify(imported(raw), raw)


def test_empty_import_rejected():
    raw = b'{"log":{"version":"1.2","entries":[]}}'
    with pytest.raises(sr.SourceReplayError, match="^unsupported_import$"):
        verify(imported(raw), raw)


def test_explicit_receipt_binding_and_single_receipt():
    source = imported()
    case, other = source.case.register(RAW, "synthetic", "other")
    changed = source.model_copy(update={"case": case, "receipt": other})
    with pytest.raises(sr.SourceReplayError, match="^unsupported_import$"):
        verify(changed)
    assert verify(imported(key="other")).receipt_id != verify(source).receipt_id


def test_budget_and_invalid_limits(monkeypatch):
    source = imported()
    monkeypatch.setattr(sr, "MAX_REPLAY_EXCHANGES", 1)
    with pytest.raises(sr.SourceReplayError, match="^resource_limit$"):
        verify(source)
    monkeypatch.setattr(sr, "MAX_REPLAY_EXCHANGES", 2048)
    monkeypatch.setattr(sr, "MAX_SOURCE_BYTES", 1)
    with pytest.raises(sr.SourceReplayError, match="^resource_limit$"):
        verify(source)


@pytest.mark.parametrize(
    "updates",
    [{"max_entries": True}, {"max_seconds": -1.0}, {"max_body": 0}, {"max_entries": 1}],
)
def test_limits_are_revalidated(updates):
    source = imported()
    changed = source.model_copy(
        update={
            "run": source.run.model_copy(
                update={"options": source.run.options.model_copy(update=updates)}
            )
        }
    )
    with pytest.raises(
        sr.SourceReplayError, match="^(invalid_input|replay_incomplete)$"
    ):
        verify(changed)


def test_altered_valid_limits_can_replay_but_not_authenticate_history():
    source = import_artifact(
        ResearchCase(case="limits"),
        io.BytesIO(RAW),
        ImportOptions(registration_key="synthetic", max_entries=5),
    )
    assert verify(source).normalized_projection_matched


def test_no_io_no_mutation_and_exports(monkeypatch):
    from srf.knowledge import SourceReplayReport, verify_import_replay

    source = imported()
    before = source.case.model_dump()

    def forbidden(*args, **kwargs):
        pytest.fail("unexpected I/O")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr("builtins.open", forbidden)
    assert isinstance(verify(source), SourceReplayReport)
    assert verify_import_replay is sr.verify_import_replay
    assert source.case.model_dump() == before


def test_report_rejects_nonboolean_flags():
    report = verify()
    for changes in (
        {"authorization_verified": True},
        {"blob_integrity_verified": 1},
        {"assertion_truth_verified": 0},
    ):
        with pytest.raises(ValidationError):
            sr.SourceReplayReport(**(dict(report) | changes))


@pytest.mark.parametrize(
    "kind",
    [
        "raw_type",
        "long_receipt",
        "bad_blob",
        "receipt_list",
        "different_receipt",
        "blob_list",
        "case_label",
    ],
)
def test_registration_boundary(kind):
    source = imported()
    raw = RAW
    receipt = source.receipt
    if kind == "raw_type":
        raw = bytearray(raw)
    elif kind in ("long_receipt", "bad_blob"):
        source = source.model_copy(
            update={
                "receipt": receipt.model_copy(
                    update={"source": "a" * 8193}
                    if kind == "long_receipt"
                    else {"blob_id": "bad"}
                )
            }
        )
    else:
        changes = {
            "receipt_list": {"receipts": list(source.case.receipts)},
            "different_receipt": {
                "receipts": (receipt.model_copy(update={"source": "other"}),)
            },
            "blob_list": {"blobs": list(source.case.blobs)},
            "case_label": {"case": "other"},
        }
        source = source.model_copy(
            update={"case": source.case.model_copy(update=changes[kind])}
        )
    with pytest.raises(
        sr.SourceReplayError, match="^(invalid_input|unsupported_import)$"
    ):
        verify(source, raw)


def test_memory_failure_safe_diagnostic(monkeypatch):
    source = imported()

    def exhausted(*args, **kwargs):
        raise MemoryError("private-marker")

    monkeypatch.setattr(sr, "import_artifact", exhausted)
    with pytest.raises(sr.SourceReplayError, match="^resource_limit$") as exc:
        verify(source)
    assert exc.value.__context__ is None


def test_report_count_consistency():
    with pytest.raises(ValidationError):
        sr.SourceReplayReport(**(dict(verify()) | {"message_count": 1}))
