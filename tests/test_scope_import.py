"""Independent scope binding tests with synthetic HAR only."""

import io
import json
import socket
import subprocess
from pathlib import Path

import pytest

from srf.core.validation import ResearchCase
from srf.integrations.http.har import import_artifact
from srf.integrations.http.models import ImportOptions
from srf.knowledge import (
    ScopeError,
    ScopeManifest,
    ScopeRule,
    accept_import_scope,
    classify_import_scope,
)

RAW = (Path(__file__).parent / "fixtures/http/synthetic_har_1_2.json").read_bytes()


def imported(raw=RAW, *, case="scope-test", key="receipt"):
    return import_artifact(
        ResearchCase(case=case), io.BytesIO(raw), ImportOptions(registration_key=key)
    )


def manifest(**updates):
    values = dict(
        program="Synthetic",
        source_reference="local",
        includes=(
            ScopeRule(scheme="https", host="example.invalid", methods=("GET", "POST")),
        ),
    )
    return ScopeManifest(**(values | updates))


def accepted(m, result):
    return accept_import_scope(m, result, analyst_accepted=True)


def report(m, result):
    return classify_import_scope(m, result, accepted(m, result))


def change_message(result, slot, **updates):
    ex = result.exchanges[0]
    messages = list(ex.messages)
    messages[slot] = messages[slot].model_copy(update=updates)
    return result.model_copy(
        update={
            "exchanges": (
                ex.model_copy(update={"messages": tuple(messages)}),
                *result.exchanges[1:],
            )
        }
    )


def test_actual_har_import_scope_and_redirect_is_not_inherited():
    result = imported()
    m = manifest()
    r = report(m, result)
    assert r.import_complete
    assert r.all_observed_requests_match
    assert len(r.exchanges) == 4
    assert all(x.request.status == "IN_SCOPE" for x in r.exchanges)
    redirects = [x.redirect for x in r.exchanges if x.redirect is not None]
    assert len(redirects) == 1
    assert redirects[0].status == "UNKNOWN"
    assert redirects[0].diagnostic == "MISSING_METHOD"
    assert r.acceptance.receipt_id == result.receipt.id
    assert r.acceptance.blob_id == result.receipt.blob_id
    assert not r.active_requests_enabled
    assert not r.evidence_provenance_verified
    assert not r.acceptance.authorization_verified
    assert "example.invalid" not in r.model_dump_json()
    assert report(m, result) == r


@pytest.mark.parametrize("value", [False, None, 1, "yes"])
def test_acceptance_must_be_explicit_boolean(value):
    with pytest.raises(ScopeError, match="^scope_not_accepted$"):
        accept_import_scope(manifest(), imported(), analyst_accepted=value)


@pytest.mark.parametrize(
    "field,value",
    [
        ("url", "https://example.invalid/api/example?synthetic=changed"),
        ("url", "https://other.invalid/"),
        ("method", "GET"),
        ("method", None),
    ],
)
def test_changed_request_rejects_previous_acceptance(field, value):
    result = imported()
    m = manifest()
    a = accepted(m, result)
    with pytest.raises(ScopeError, match="^scope_not_accepted$"):
        classify_import_scope(m, change_message(result, 0, **{field: value}), a)


def test_changed_redirect_rejects_previous_acceptance():
    result = imported()
    m = manifest()
    with pytest.raises(ScopeError, match="^scope_not_accepted$"):
        classify_import_scope(
            m,
            change_message(result, 1, redirect_url="https://other.invalid/"),
            accepted(m, result),
        )


@pytest.mark.parametrize("kind", ["case", "receipt", "manifest", "counter", "order"])
def test_cross_binding_rejected(kind):
    result = imported()
    m = manifest()
    a = accepted(m, result)
    if kind == "case":
        result = imported(case="other-case")
    elif kind == "receipt":
        result = imported(key="another-receipt")
    elif kind == "manifest":
        m = manifest(program="Changed")
    elif kind == "counter":
        result = result.model_copy(
            update={"summary": result.summary.model_copy(update={"partial_records": 1})}
        )
    else:
        result = result.model_copy(update={"exchanges": result.exchanges[::-1]})
    with pytest.raises(ScopeError, match="^scope_not_accepted$"):
        classify_import_scope(m, result, a)


def test_exclusion_and_method_limits_are_per_request():
    m = manifest(
        excludes=(
            ScopeRule(
                scheme="https",
                host="example.invalid",
                path_prefix="/api",
                methods=("POST",),
            ),
        )
    )
    r = report(m, imported())
    assert r.import_complete and not r.all_observed_requests_match
    assert r.exchanges[0].request.diagnostic == "EXCLUDED_SCOPE_MATCH"
    assert r.exchanges[1].request.status == "IN_SCOPE"


def test_partial_capture_is_not_complete():
    doc = json.loads(RAW)
    del doc["log"]["entries"][0]["request"]
    result = imported(json.dumps(doc).encode())
    r = report(manifest(), result)
    assert not r.import_complete
    assert not r.all_observed_requests_match
    assert r.exchanges[0].request.status == "UNKNOWN"
    assert r.exchanges[0].request_message_id is None


def test_missing_exchange_does_not_count_as_complete():
    result = imported()
    result = result.model_copy(update={"exchanges": result.exchanges[1:]})
    assert not report(manifest(), result).import_complete


def test_missing_response_does_not_count_as_complete():
    result = imported()
    ex = result.exchanges[0]
    result = result.model_copy(
        update={
            "exchanges": (
                ex.model_copy(update={"messages": ex.messages[:1]}),
                *result.exchanges[1:],
            )
        }
    )
    assert not report(manifest(), result).import_complete


@pytest.mark.parametrize(
    "kind",
    [
        "duplicate",
        "foreign",
        "bad_position",
        "missing_receipt",
        "missing_links",
        "foreign_core",
        "failed",
    ],
)
def test_invalid_import_graph_rejected(kind):
    result = imported()
    ex = result.exchanges[0]
    if kind == "duplicate":
        result = result.model_copy(update={"exchanges": (ex, *result.exchanges)})
    elif kind == "foreign":
        result = result.model_copy(
            update={"exchanges": imported(case="foreign").exchanges}
        )
    elif kind == "bad_position":
        result = result.model_copy(
            update={
                "exchanges": (
                    ex.model_copy(update={"position": 999}),
                    *result.exchanges[1:],
                )
            }
        )
    elif kind == "missing_receipt":
        result = result.model_copy(update={"receipt": None})
    elif kind == "missing_links":
        result = result.model_copy(
            update={
                "case": result.case.model_copy(update={"receipt_occurrence_links": ()})
            }
        )
    elif kind == "foreign_core":
        result = change_message(
            result, 0, core=imported(case="foreign").exchanges[0].messages[0].core
        )
    else:
        result = result.model_copy(update={"status": "failed"})
    with pytest.raises(ScopeError, match="^invalid_import$"):
        accepted(manifest(), result)


def test_scope_work_limit(monkeypatch):
    monkeypatch.setattr("srf.knowledge.scope_import.MAX_RULE_PAIRS", 3)
    with pytest.raises(ScopeError, match="^scope_limit$"):
        accepted(manifest(), imported())


def test_exchange_limit(monkeypatch):
    monkeypatch.setattr("srf.knowledge.scope_import.MAX_EXCHANGES", 3)
    with pytest.raises(ScopeError, match="^scope_limit$"):
        accepted(manifest(), imported())


def test_forged_authorization_flag_rejected():
    m, result = manifest(), imported()
    a = accepted(m, result).model_copy(update={"authorization_verified": True})
    with pytest.raises(ScopeError, match="^scope_not_accepted$"):
        classify_import_scope(m, result, a)


def test_no_io_after_import(monkeypatch):
    m, result = manifest(), imported()

    def forbidden(*args, **kwargs):
        pytest.fail("unexpected I/O")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr("builtins.open", forbidden)
    assert report(m, result).import_complete
