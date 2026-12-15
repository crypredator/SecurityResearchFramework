"""Frozen explicit-schema extension; not single-HAR discovery or proof."""

import hashlib
import json
import socket
from collections import Counter
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

from scripts import benchmark_controlled_application_v12 as v12
from srf.analyzers import AcceptedIdentitySchema, review_schema_bound_identity

CORPUS = Path(__file__).with_name("schema_identity_v12_extension.json")
DIGEST = "1cb6f1a78902d3b125cc532035772d5ab445728c2d37c134bf5ca9ca0882dc8e"


def load_corpus():
    raw = CORPUS.read_bytes()
    if hashlib.sha256(raw).hexdigest() != DIGEST:
        raise ValueError("frozen_corpus_mismatch")
    doc = json.loads(raw)
    if (
        doc["schema"] != "srf-schema-identity-v12-extension"
        or doc["base_corpus_digest"] != v12.DIGEST
        or len(doc["cases"]) != 16
        or len({c["id"] for c in doc["cases"]}) != 16
    ):
        raise ValueError("invalid_extension")
    return doc


def mapping_document(source, acceptance, mapping):
    document = dict(
        schema_version="schema-bound-identity.h13f1.v1", scope=acceptance.model_dump()
    )
    for role, pos in (("subject", 0), ("owner", 1), ("resource", 1)):
        exchange = source.exchanges[pos]
        document[role] = deepcopy(mapping[role]) | dict(
            occurrence_id=exchange.occurrence_id,
            request_id=exchange.messages[0].core.id,
            response_id=exchange.messages[1].core.id,
        )
    return document


def variant_input(source, args, mapping, variant):
    if variant == "missing":
        return {}
    doc = mapping_document(source, args["acceptance"], mapping)
    if variant == "wrong_namespace":
        doc["owner"]["namespace"] = "other-namespace"
    elif variant == "wrong_type":
        doc["owner"]["scalar_type"] = "integer"
    elif variant == "wrong_path":
        doc["owner"]["object_path"] = [1]
    elif variant == "wrong_name":
        doc["owner"]["field_name"] = "different"
    elif variant == "wrong_message":
        doc["owner"]["response_id"] = "f" * 64
    elif variant == "wrong_order":
        original = deepcopy(doc)
        for k in ("occurrence_id", "request_id", "response_id"):
            doc["subject"][k] = original["owner"][k]
            doc["owner"][k] = original["subject"][k]
            doc["resource"][k] = original["subject"][k]
    elif variant == "duplicate_locator":
        doc["owner"]["member_ordinal"] = doc["resource"]["member_ordinal"]
    elif variant not in ("accepted", "unaccepted", "wrong_digest"):
        raise ValueError("unknown_variant")
    raw = json.dumps(doc, sort_keys=True).encode()
    digest = hashlib.sha256(raw).hexdigest()
    accepted = AcceptedIdentitySchema(
        scope=args["acceptance"],
        document_digest="f" * 64 if variant == "wrong_digest" else digest,
        authority="analyst_accepted_schema_mapping",
    )
    return dict(
        schema_bytes=raw, accepted_schema=None if variant == "unaccepted" else accepted
    )


def run():
    doc = load_corpus()
    base = v12.load_corpus()
    worlds = {c["id"]: c for c in base["cases"]}
    rows = []
    with (
        patch.object(socket, "socket", v12._offline),
        patch.object(socket, "getaddrinfo", v12._offline),
    ):
        for case in doc["cases"]:
            world = worlds[case["world"]]
            execution = v12.execute_case(world)
            raw = v12.capture_execution(base["host"], execution)
            source, args, baseline, projection = v12.discover(raw, base["host"])
            before = source.case.model_dump()
            out = review_schema_bound_identity(
                source,
                **args,
                **variant_input(source, args, doc["mapping"], case["variant"]),
            )
            assert not projection and not baseline.obligations.rows
            assert (
                not out.identity_verified
                and not out.authorization_verified
                and not out.schema_truth_verified
            )
            assert (
                not out.finding_created
                and not out.dispatch_enabled
                and not out.suppression_allowed
            )
            assert source.case.model_dump() == before and not source.case.findings
            rows.append(
                dict(
                    id=case["id"],
                    world=case["world"],
                    variant=case["variant"],
                    expected=case["expected"],
                    actual=out.status,
                    diagnostic=out.diagnostic,
                    correct=case["expected"] == out.status,
                    capture_sha256=hashlib.sha256(raw).hexdigest(),
                    locator_projection=[
                        (
                            source.exchanges[0].position
                            if x.occurrence_id == source.exchanges[0].occurrence_id
                            else source.exchanges[1].position,
                            x.object_path,
                            x.member_ordinal,
                            x.scalar_type,
                        )
                        for x in out.locators
                    ],
                    violation=world["expected_violation"],
                )
            )
    a, b = [
        r
        for r in rows
        if r["variant"] == "accepted"
        and r["world"]
        in ("nested_owner-hidden-faulty", "nested_owner-hidden-authorized")
    ]
    assert a["capture_sha256"] == b["capture_sha256"]
    assert (
        a["actual"] == b["actual"]
        and a["locator_projection"] == b["locator_projection"]
    )
    return dict(
        schema="srf-schema-identity-v12-extension-result",
        corpus_sha256=DIGEST,
        base_corpus_digest=v12.DIGEST,
        schema_assisted=True,
        independent_validation=False,
        cases=rows,
        metrics=dict(
            cases=len(rows),
            correct=sum(r["correct"] for r in rows),
            statuses=dict(Counter(r["actual"] for r in rows)),
            unique_captures=len({r["capture_sha256"] for r in rows}),
            baseline_candidates=0,
            hidden_pair_equal=True,
        ),
    )


if __name__ == "__main__":
    result = run()
    print(json.dumps(result, indent=2))
    if not all(r["correct"] for r in result["cases"]):
        raise SystemExit(1)
