"""Independent H13f1 acceptance tests, no real captures or network."""

import hashlib
import json
from copy import deepcopy

import pytest

from scripts import benchmark_controlled_application_v12 as v12
from scripts.benchmark_discovery_diversity_v10 import capture
from srf.analyzers import AcceptedIdentitySchema, review_schema_bound_identity
from srf.knowledge import SourceReplayError


def prepared(anchor=None, target=None, mutate=None, mutate_har=None):
    corpus = v12.load_corpus()
    case = next(c for c in corpus["cases"] if c["id"] == "nested_owner-faulty")
    entries = v12.execute_case(case).visible()
    if anchor is not None:
        entries[0]["body"] = anchor
    if target is not None:
        entries[1]["body"] = target
    if mutate is not None:
        mutate(entries)
    host = corpus["host"]
    raw = capture({"host": host, "entries": entries})
    if mutate_har is not None:
        har = json.loads(raw)
        mutate_har(har["log"]["entries"])
        raw = json.dumps(har).encode()
    source, args, _, _ = v12.discover(raw, host)

    def member(pos, ordinal, name, namespace="principals", scalar="string"):
        e = source.exchanges[pos]
        return dict(
            occurrence_id=e.occurrence_id,
            request_id=e.messages[0].core.id,
            response_id=e.messages[1].core.id,
            object_path=[0],
            member_ordinal=ordinal,
            field_name=name,
            scalar_type=scalar,
            namespace=namespace,
        )

    doc = dict(
        schema_version="schema-bound-identity.h13f1.v1",
        scope=args["acceptance"].model_dump(),
        subject=member(0, 0, "subject"),
        owner=member(1, 1, "owner"),
        resource=member(1, 0, "record", "documents"),
    )
    return source, args, doc


def accepted(args, doc):
    raw = json.dumps(doc, sort_keys=True).encode()
    return dict(
        schema_bytes=raw,
        accepted_schema=AcceptedIdentitySchema(
            scope=args["acceptance"],
            document_digest=hashlib.sha256(raw).hexdigest(),
            authority="analyst_accepted_schema_mapping",
        ),
    )


def invoke(source, args, doc):
    return review_schema_bound_identity(source, **args, **accepted(args, doc))


def test_exact_bound_contrast_is_not_identity_or_policy(monkeypatch):
    def offline(*a, **kw):
        pytest.fail("network forbidden")

    monkeypatch.setattr("socket.socket", offline)
    monkeypatch.setattr("socket.getaddrinfo", offline)
    source, args, doc = prepared()
    before = source.case.model_dump()
    out = invoke(source, args, doc)
    assert out.status == "CONTRAST_REVIEW_ONLY"
    assert out == invoke(source, args, doc)
    assert (
        out.replay.normalized_projection_matched
        and out.acceptance == args["acceptance"]
    )
    assert (
        out.schema_digest
        == hashlib.sha256(accepted(args, doc)["schema_bytes"]).hexdigest()
    )
    assert tuple(x.object_path for x in out.locators) == ((0,), (0,), (0,))
    assert tuple(x.member_ordinal for x in out.locators) == (0, 1, 0)
    assert tuple(x.response_id for x in out.locators) == (
        source.exchanges[0].messages[1].core.id,
        source.exchanges[1].messages[1].core.id,
        source.exchanges[1].messages[1].core.id,
    )
    assert "applicable_policy" in out.unverified_premises
    assert "shared_or_delegated_access" in out.unassessed_alternatives
    assert not any(
        (
            out.schema_truth_verified,
            out.identity_verified,
            out.authorization_verified,
            out.finding_created,
            out.dispatch_enabled,
            out.suppression_allowed,
        )
    )
    assert source.case.model_dump() == before and not source.case.findings
    serialized = out.model_dump_json() + repr(out)
    for value in (
        "p71",
        "p82",
        "d82",
        "principals",
        "documents",
        "/lab/",
        "field_name",
    ):
        assert value not in serialized


def test_equal_values_not_refutation():
    source, args, doc = prepared(
        target={"data": {"record": "d82", "owner": "p71", "status": "settled"}}
    )
    out = invoke(source, args, doc)
    assert out.status == "NO_CONTRAST" and not out.authorization_verified


def test_no_schema_no_inference():
    source, args, doc = prepared()
    assert review_schema_bound_identity(source, **args).status == "UNRESOLVED"
    raw = accepted(args, doc)["schema_bytes"]
    assert (
        review_schema_bound_identity(source, **args, schema_bytes=raw).diagnostic
        == "schema_unaccepted"
    )
    wrong = accepted(args, doc)
    wrong["schema_bytes"] += b" "
    assert (
        review_schema_bound_identity(source, **args, **wrong).diagnostic
        == "schema_unaccepted"
    )


@pytest.mark.parametrize(
    "role,field,value",
    [
        ("owner", "namespace", "different"),
        ("owner", "scalar_type", "integer"),
        ("owner", "object_path", [1]),
        ("owner", "field_name", "different"),
        ("owner", "member_ordinal", 0),
        ("owner", "response_id", "f" * 64),
        ("owner", "request_id", "f" * 64),
        ("subject", "object_path", [True]),
        ("owner", "member_ordinal", True),
        ("owner", "scalar_type", "boolean"),
    ],
)
def test_wrong_semantics_and_exact_locators_abstain(role, field, value):
    source, args, doc = prepared()
    doc[role][field] = value
    out = invoke(source, args, doc)
    assert out.status == "UNRESOLVED" and not out.locators


@pytest.mark.parametrize(
    "target",
    [
        {"data": {"record": "d82", "owner": True}},
        {"data": {"record": "d82", "owner": "p82", "ok": False}},
        {"data": {"record": "d82", "owner": "p82", "success": True, "ok": False}},
        {"data": {"record": "d82", "owner": "p82", "success": "true"}},
        {"data": [{"record": "d82", "owner": "p82"}]},
        {"data": {"record": "d82", "owner": "p82"}, "ok": False},
        {"data": {"record": "d82", "owner": "x" * 129}},
    ],
)
def test_no_array_flatten_or_failed_application_assertion(target):
    source, args, doc = prepared(target=target)
    assert invoke(source, args, doc).status == "UNRESOLVED"


def test_duplicate_json_keys_and_extra_fields():
    source, args, doc = prepared()
    bad = accepted(args, doc)
    raw = bad["schema_bytes"].replace(
        b'"subject": {', b'"subject": {}, "subject": {', 1
    )
    assert raw != bad["schema_bytes"]
    bad["schema_bytes"] = raw
    bad["accepted_schema"] = bad["accepted_schema"].model_copy(
        update={"document_digest": hashlib.sha256(raw).hexdigest()}
    )
    assert review_schema_bound_identity(source, **args, **bad).status == "UNRESOLVED"
    assert invoke(source, args, doc | {"extra": "not_allowed"}).status == "UNRESOLVED"


def test_exact_scope_and_source_replay():
    source, args, doc = prepared()
    with pytest.raises(SourceReplayError):
        review_schema_bound_identity(
            source, **(args | {"raw": args["raw"] + b" "}), **accepted(args, doc)
        )
    doc["scope"]["snapshot_digest"] = "f" * 64
    assert invoke(source, args, doc).status == "UNRESOLVED"


def test_integer_assertions_preserve_exact_type():
    source, args, doc = prepared(
        anchor={"identity": {"subject": 71, "organization": "t19"}},
        target={"data": {"record": "d82", "owner": 82}},
    )
    for role in ("subject", "owner"):
        doc[role]["scalar_type"] = "integer"
    assert invoke(source, args, doc).status == "CONTRAST_REVIEW_ONLY"
    doc["owner"]["scalar_type"] = "string"
    assert invoke(source, args, doc).status == "UNRESOLVED"


def test_different_context_order_and_status():
    source, args, doc = prepared(mutate=lambda rows: rows[1].update(status=403))
    assert invoke(source, args, doc).status == "UNRESOLVED"
    source, args, doc = prepared()
    old = deepcopy(doc)
    for field in ("occurrence_id", "request_id", "response_id"):
        doc["subject"][field] = old["owner"][field]
        doc["owner"][field] = old["subject"][field]
        doc["resource"][field] = old["subject"][field]
    assert invoke(source, args, doc).diagnostic == "context_or_order_unavailable"


def test_different_request_metadata_abstains():
    def change(rows):
        rows[1]["request"]["headers"].append(
            {"name": "X-Context", "value": "different"}
        )

    source, args, doc = prepared(mutate_har=change)
    assert invoke(source, args, doc).diagnostic == "context_or_order_unavailable"


def test_scope_and_normalized_body_tamper():
    from test_scope_import import change_message

    from srf.knowledge import ScopeManifest, ScopeRule, accept_import_scope

    source, args, doc = prepared()
    with pytest.raises(SourceReplayError):
        review_schema_bound_identity(
            change_message(source, 1, status=404), **args, **accepted(args, doc)
        )
    manifest = ScopeManifest(
        program="test",
        source_reference="test",
        includes=(ScopeRule(scheme="https", host="outside.invalid", methods=("GET",)),),
    )
    scope = accept_import_scope(manifest, source, analyst_accepted=True)
    with pytest.raises(ValueError, match="schema_identity_scope_not_fully_matched"):
        review_schema_bound_identity(
            source, **(args | {"manifest": manifest, "acceptance": scope})
        )


def test_authority_flags_require_exact_false():
    from pydantic import ValidationError

    from srf.analyzers import SchemaIdentityReport

    source, args, doc = prepared()
    out = invoke(source, args, doc)
    for field in (
        "identity_verified",
        "schema_truth_verified",
        "authorization_verified",
        "suppression_allowed",
        "dispatch_enabled",
        "finding_created",
    ):
        for bad in (True, 0):
            with pytest.raises(ValidationError):
                SchemaIdentityReport.model_validate(out.model_dump() | {field: bad})


def test_frozen_schema_extension_and_integrity(tmp_path, monkeypatch):
    from scripts import benchmark_schema_identity_v12_extension as ext

    result = ext.run()
    assert result["metrics"] == dict(
        cases=16,
        correct=16,
        statuses={"CONTRAST_REVIEW_ONLY": 3, "NO_CONTRAST": 1, "UNRESOLVED": 12},
        unique_captures=4,
        baseline_candidates=0,
        hidden_pair_equal=True,
    )
    path = tmp_path / "changed.json"
    path.write_bytes(ext.CORPUS.read_bytes() + b" ")
    monkeypatch.setattr(ext, "CORPUS", path)
    with pytest.raises(ValueError, match="frozen_corpus_mismatch"):
        ext.load_corpus()
