"""Synthetic integration checks for the scope/registry/native evaluation bridge."""

import hashlib
import socket

import pytest
from pydantic import ValidationError
from test_guided_verification import OWNER, RULE_IDS, fixture, reencode

from srf.engines import scoped_reasoning as sr
from srf.knowledge import (
    RuleRegistry,
    ScopeError,
    ScopeManifest,
    ScopeRule,
    accept_import_scope,
)


def setup(rule=OWNER, host="api.invalid"):
    source, args = fixture(rule)
    record = RuleRegistry().latest(rule)
    selection = sr.ReasoningSelection(
        rule_id=rule,
        revision=record.descriptor.revision,
        descriptor_digest=record.digest,
        positions=args["positions"],
        member_ordinals=args["member_ordinals"],
    )
    manifest = ScopeManifest(
        program="Synthetic",
        source_reference="local fixture",
        includes=(ScopeRule(scheme="https", host=host, methods=("GET", "PATCH")),),
    )
    acceptance = accept_import_scope(manifest, source, analyst_accepted=True)
    return source, args, selection, manifest, acceptance


def evaluate(data, **changes):
    source, args, selection, manifest, acceptance = data
    kwargs = dict(
        selection=selection,
        manifest=manifest,
        acceptance=acceptance,
        context_bytes=args["context_bytes"],
        accepted_context=args["accepted_context"],
    )
    return sr.evaluate_scoped(source, **(kwargs | changes))


@pytest.mark.parametrize("rule", RULE_IDS)
def test_all_existing_native_gates_preserve_potential_only(rule):
    data = setup(rule)
    result = evaluate(data)
    assert result.gate == "NATIVE_EVALUATION"
    native = result.native_result
    assert native.status == "evidence_satisfied", native.diagnostic
    assert native.finding_count == 1 and native.confirmed_count == 0
    assert native.case.findings[0].status == "Potential Finding"
    assert not data[0].case.findings
    assert not result.authorization_verified
    assert not result.source_bytes_verified
    assert not result.semantic_assertions_independently_verified
    assert not result.confirmed_finding_created
    assert not result.active_requests_enabled
    assert (
        result.submitted_context_digest
        == hashlib.sha256(data[1]["context_bytes"]).hexdigest()
    )
    assert "api.invalid" not in result.model_dump_json()


def test_excluded_scope_blocks_native_dispatch(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("out-of-scope native invocation")

    monkeypatch.setattr(sr, "evaluate_guided", forbidden)
    result = evaluate(setup(host="other.invalid"))
    assert result.gate == "SCOPE_NOT_FULLY_MATCHED"
    assert result.native_result is None


def test_stale_scope_acceptance_rejected(monkeypatch):
    data = setup()
    other = setup(host="other.invalid")
    with pytest.raises(ScopeError, match="scope_not_accepted"):
        evaluate(data, manifest=other[3])


def test_rule_digest_and_revision_rejected():
    data = setup()
    for changes in (
        {"descriptor_digest": "0" * 64},
        {"revision": 1},
        {"rule_id": "unreviewed.rule"},
    ):
        with pytest.raises(sr.ReasoningError, match="^untrusted_rule$"):
            evaluate(data, selection=data[2].model_copy(update=changes))


@pytest.mark.parametrize(
    "changes",
    [
        {"positions": (True,)},
        {"positions": [0]},
        {"positions": ()},
        {"positions": (0, 0)},
        {"revision": True},
        {"extra": "private-marker"},
        {"member_ordinals": (0, 0)},
        {"descriptor_digest": "bad"},
    ],
)
def test_unchecked_selection_rejected(changes):
    data = setup()
    with pytest.raises(sr.ReasoningError, match="^invalid_selection$") as exc:
        evaluate(data, selection=data[2].model_copy(update=changes))
    assert exc.value.__context__ is None


def test_wrong_position_blocked():
    data = setup()
    result = evaluate(data, selection=data[2].model_copy(update={"positions": (999,)}))
    assert result.gate == "SELECTION_MISMATCH"
    assert result.native_result is None


def test_context_missing_and_stale_remain_native_abstentions():
    data = setup()
    result = evaluate(data, context_bytes=None, accepted_context=None)
    assert result.native_result.status == "context_required"
    result = evaluate(data, context_bytes=data[1]["context_bytes"] + b" ")
    assert result.native_result.diagnostic == "context_unaccepted"
    assert result.native_result.finding_count == 0


def test_owner_refutation_remains_refutation():
    import json

    data = setup()
    doc = json.loads(data[1]["context_bytes"])
    doc["effective_subject"] = doc["owner"]
    args = reencode(data[0], data[1], doc)
    result = evaluate(
        data,
        context_bytes=args["context_bytes"],
        accepted_context=args["accepted_context"],
    )
    assert result.native_result.status == "refuted"
    assert result.native_result.finding_count == 0


def test_no_io_no_mutation_and_public_exports(monkeypatch):
    from srf.engines import evaluate_scoped

    data = setup()
    before = data[0].case.model_dump()

    def forbidden(*args, **kwargs):
        pytest.fail("unexpected network operation")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    assert evaluate(data).native_result.status == "evidence_satisfied"
    assert data[0].case.model_dump() == before
    assert evaluate_scoped is sr.evaluate_scoped


def test_incomplete_capture_blocks_even_if_context_is_available(monkeypatch):
    import json

    from test_scope_import import RAW, imported, manifest

    doc = json.loads(RAW)
    del doc["log"]["entries"][0]["request"]
    source = imported(json.dumps(doc).encode())
    m = manifest()
    acceptance = accept_import_scope(m, source, analyst_accepted=True)
    data = setup()

    def forbidden(*args, **kwargs):
        pytest.fail("partial capture dispatched")

    monkeypatch.setattr(sr, "evaluate_guided", forbidden)
    result = sr.evaluate_scoped(
        source,
        manifest=m,
        acceptance=acceptance,
        selection=data[2],
        context_bytes=data[1]["context_bytes"],
        accepted_context=data[1]["accepted_context"],
    )
    assert result.gate == "INCOMPLETE_IMPORT"
    assert result.native_result is result.submitted_context_digest is None


def test_wrong_exchange_count_blocks_before_native(monkeypatch):
    data = setup()
    selected = data[2].model_copy(update={"positions": (0, 1)})

    def forbidden(*args, **kwargs):
        pytest.fail("shape mismatch dispatched")

    monkeypatch.setattr(sr, "evaluate_guided", forbidden)
    result = evaluate(data, selection=selected)
    assert result.gate == "SELECTION_MISMATCH"


@pytest.mark.parametrize("positions", [(-1,), (2**31,)])
def test_selection_rejects_out_of_range_indices(positions):
    data = setup()
    with pytest.raises(ValidationError):
        sr.ReasoningSelection(**(dict(data[2]) | {"positions": positions}))


@pytest.mark.parametrize(
    "updates",
    [
        {"authorization_verified": 0},
        {"source_bytes_verified": True},
        {"gate": "INCOMPLETE_IMPORT"},
        {"native_result": None},
        {"occurrence_ids": ()},
    ],
)
def test_report_rejects_inconsistent_or_authority_fields(updates):
    result = evaluate(setup())
    with pytest.raises(ValidationError):
        sr.ScopedEvaluation(**(dict(result) | updates))


@pytest.mark.parametrize(
    "kind", ["wrong_type", "wrong_rule", "confirmed", "bool_count"]
)
def test_invalid_native_dependency_is_rejected(monkeypatch, kind):
    data = setup()
    native = evaluate(data).native_result
    if kind == "wrong_type":
        forged = dict(native)
    else:
        changes = {
            "wrong_rule": {"rule": RULE_IDS[1]},
            "confirmed": {"confirmed_count": 1},
            "bool_count": {"confirmed_count": False},
        }
        forged = native.model_copy(update=changes[kind])
    monkeypatch.setattr(sr, "evaluate_guided", lambda *a, **kw: forged)
    with pytest.raises(sr.ReasoningError, match="^invalid_native_result$"):
        evaluate(data)


def test_blocked_report_cannot_carry_context_or_occurrences():
    result = evaluate(setup(host="other.invalid"))
    for updates in (
        {"submitted_context_digest": "a" * 64},
        {"occurrence_ids": ("a" * 64,)},
    ):
        with pytest.raises(ValidationError):
            sr.ScopedEvaluation(**(dict(result) | updates))
