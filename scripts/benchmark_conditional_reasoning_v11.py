"""Frozen authored conditional reasoning diagnostic, offline and non-authoritative."""

import hashlib
import io
import json
import socket
from collections import Counter
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

from scripts.benchmark_discovery_diversity_v10 import capture
from srf.analyzers import SensitiveOptions, analyze_sensitive_data
from srf.core.validation import ResearchCase
from srf.engines import (
    AcceptedContext,
    ReasoningScenario,
    reason_over_question_rule,
    review_question_rule_bindings,
)
from srf.integrations.http.har import import_artifact
from srf.integrations.http.models import ImportOptions
from srf.knowledge import ScopeManifest, ScopeRule, accept_import_scope

CORPUS = Path(__file__).with_name("conditional_reasoning_v11.json")
DIGEST = "7f132683faeea198a4176f82c8b8b8faf36d931cae681bd564b49557d84810f8"
ERRATA = Path(__file__).with_name("conditional_reasoning_v11_errata.json")
ERRATA_DIGEST = "501f9efb96df15f89a5fb043915ce7bffa393ed08e62af40368eb5334bab680f"


def load_errata():
    raw = ERRATA.read_bytes()
    if hashlib.sha256(raw).hexdigest() != ERRATA_DIGEST:
        raise ValueError("frozen_errata_mismatch")
    doc = json.loads(raw)
    if (
        doc["schema"] != "srf-conditional-reasoning-v11-errata"
        or doc["corpus_digest"] != DIGEST
    ):
        raise ValueError("invalid_errata")
    return doc["outcomes"]


def load_corpus():
    raw = CORPUS.read_bytes()
    if hashlib.sha256(raw).hexdigest() != DIGEST:
        raise ValueError("frozen_corpus_mismatch")
    doc = json.loads(raw)
    if doc["schema"] != "srf-conditional-reasoning-v11":
        raise ValueError("invalid_corpus")
    ids = [r["id"] for r in doc["cases"] + doc["controls"]]
    if len(ids) != len(set(ids)) or len(ids) != 45:
        raise ValueError("invalid_case_accounting")
    return doc


def _offline(*args, **kwargs):
    raise AssertionError("network_forbidden")


def _entries(profile, action):
    entries = deepcopy(profile["entries"])
    if action == "nested":
        entries[-1]["body"] = {"data": entries[-1]["body"]}
    elif action == "noncredential":
        entries[-1]["body"] = {"id": "41", "email": "synthetic@example.invalid"}
    elif action == "business":
        entries = [
            {
                "path": "/ledger/8",
                "body": {"amount": 17, "entries": 7, "currency": "EUR"},
            },
            {
                "path": "/ledger/8",
                "method": "POST",
                "data": {"amount": 13, "record_id": "v11-resource"},
                "body": {"ok": True},
            },
            {
                "path": "/ledger/8",
                "body": {"amount": 30, "entries": 8, "currency": "EUR"},
            },
            {"path": "/ledger/context", "body": {"label": "v11-context"}},
            {
                "path": "/ledger/8",
                "method": "POST",
                "data": {"amount": 13, "record_id": "v11-resource"},
                "body": {"ok": True},
            },
            {
                "path": "/ledger/8",
                "body": {"amount": 43, "entries": 9, "currency": "EUR"},
            },
        ]
    return [
        dict(method="GET", status=200, headers={}, **e)
        if "method" not in e
        else dict(status=200, headers={}, **e)
        for e in entries
    ]


def _prepare(host, profile, action=None):
    raw = capture({"host": host, "entries": _entries(profile, action)})
    source = import_artifact(
        ResearchCase(case="v11-" + hashlib.sha256(raw).hexdigest()),
        io.BytesIO(raw),
        ImportOptions(source="frozen synthetic HAR", registration_key="v11-fixture"),
    )
    manifest = ScopeManifest(
        program="Offline V11 fixture",
        source_reference="V11",
        includes=(
            ScopeRule(
                scheme="https",
                host="outside.invalid" if action == "wrong_scope" else host,
                methods=("GET", "POST", "PATCH"),
            ),
        ),
    )
    acceptance = accept_import_scope(manifest, source, analyst_accepted=True)
    assert source.status == "complete"
    return source, dict(raw=raw, manifest=manifest, acceptance=acceptance)


def _select(report, family, kind):
    (question,) = [
        q for q in report.obligations.rows if (q.family, q.kind) == (family, kind)
    ]
    (binding,) = [b for b in report.bindings if b.question_id == question.question_id]
    return question, binding


def _check_report(report, source):
    assert report.replay.normalized_projection_matched
    assert not report.semantic_equivalence_verified and not report.suppression_allowed
    assert len(report.bindings) == len(report.obligations.rows)
    assert tuple(b.question_id for b in report.bindings) == tuple(
        q.question_id for q in report.obligations.rows
    )
    for q, b in zip(report.obligations.rows, report.bindings, strict=True):
        assert (
            q.target_occurrence_id
            == b.target_occurrence_id
            == source.exchanges[b.target_position].occurrence_id
        )
        assert b.original_members == q.occurrence_ids + q.intervening_ids
        assert b.excluded_members == (
            b.original_members
            if b.status == "UNSUPPORTED"
            else tuple(x for x in b.original_members if x != b.target_occurrence_id)
        )
        assert all(o.status == "UNVERIFIED" for o in q.obligations)
        assert q.alternatives_status == "UNASSESSED"
        by_id = {e.occurrence_id: e for e in source.exchanges}
        assert q.messages == tuple(
            (ref, by_id[ref].messages[0].core.id, by_id[ref].messages[1].core.id)
            for ref in b.original_members
        )


def _document(source, host, profile):
    row = source.exchanges[profile["target"]]
    doc = (
        dict(
            case=source.case.case,
            blob_id=source.receipt.blob_id,
            receipt_id=source.receipt.id,
            occurrence_id=row.occurrence_id,
            request_id=row.messages[0].core.id,
            response_id=row.messages[1].core.id,
            origin="https://" + host,
            path=profile["entries"][profile["target"]]["path"],
            tenant="tenant-v11",
            subject_tenant="tenant-v11",
            resource_tenant="tenant-v11",
            effective_subject="account-beta",
            delegation="absent",
            policy_version="v11-policy",
            resource_field="id",
        )
        | profile["policy"]
    )
    if profile["rule"].startswith("D01."):
        # Resolve only the exact receipt-bound locator for the authored
        # credential marker. Policy labels and outcome oracle are frozen.
        native = analyze_sensitive_data(
            source,
            options=SensitiveOptions(
                max_exchanges=1000, max_total_evidence=2048, max_diagnostics=64
            ),
        )
        (evidence,) = [
            e
            for e in native.evidence
            if e.occurrence_id == row.occurrence_id
            and e.message_id == row.messages[1].core.id
            and e.json_pointer == "/authorization"
            and e.detector_code == "bearer_credential"
        ]
        doc.update(
            sensitive_evidence_id=evidence.id, sensitive_ordinal=evidence.ordinal
        )
    return doc


def _scenario(source, doc, overrides):
    if overrides is None:
        return ReasoningScenario()
    payload = doc | {k: v for k, v in overrides.items() if k != "_accept"}
    raw = json.dumps(payload, sort_keys=True).encode()
    accepted = (
        AcceptedContext(
            case=source.case.case,
            document_digest=hashlib.sha256(raw).hexdigest(),
            authority="accepted_fixture_owner",
        )
        if overrides.get("_accept", True)
        else None
    )
    return ReasoningScenario(context_bytes=raw, accepted_context=accepted)


def evaluate_case(host, profile, case, corrected=None):
    source, args = _prepare(host, profile)
    before = source.case.model_dump()
    report = review_question_rule_bindings(source, **args)
    _check_report(report, source)
    question, binding = _select(report, profile["family"], profile["kind"])
    assert (
        binding.status == "RELATED_TARGET_ONLY" and binding.rule_id == profile["rule"]
    )
    assert binding.target_position == profile["target"]
    doc = _document(source, host, profile)
    scenarios = tuple(_scenario(source, doc, override) for override in case["contexts"])
    result = reason_over_question_rule(
        source,
        **args,
        question_id=question.question_id,
        rule_id=profile["rule"],
        member_ordinals=tuple(profile["ordinals"]),
        scenarios=scenarios,
    )
    native = result.native.context_reasoning
    assert result.report == report and result.binding == binding
    assert result.conclusion_scope == "NATIVE_TARGET_PROPOSITION_ONLY"
    assert native.occurrence_ids == (question.target_occurrence_id,)
    assert native.selection.positions == (profile["target"],)
    assert not native.policy_truth_verified and not native.authorization_verified
    assert not native.confirmed_finding_created and not native.active_requests_enabled
    assert not result.native.premise_report.semantic_causation_verified
    assert source.case.model_dump() == before and not source.case.findings
    expected_by_digest = {
        hashlib.sha256(s.context_bytes).hexdigest()
        if s.context_bytes
        else None: outcome
        for s, outcome in zip(scenarios, case["outcomes"], strict=True)
    }
    observed = {o.submitted_context_digest: o.status for o in native.outcomes}
    corrected_by_digest = {
        hashlib.sha256(s.context_bytes).hexdigest()
        if s.context_bytes
        else None: outcome
        for s, outcome in zip(
            scenarios, case["outcomes"] if corrected is None else corrected, strict=True
        )
    }
    assert len(observed) == len(scenarios)
    assert sorted(expected_by_digest.values()) == sorted(corrected_by_digest.values())
    if case["expected"] == "CONTEXT_DEPENDENT":
        (comparison,) = result.native.premise_report.comparisons
        field = (
            "effective_subject"
            if profile["rule"].startswith(("I01.", "D01."))
            else "effective_role"
        )
        assert comparison.changed_fields == (field,)
        assert not comparison.causality_verified
        reversed_result = reason_over_question_rule(
            source,
            **args,
            question_id=question.question_id,
            rule_id=profile["rule"],
            member_ordinals=tuple(profile["ordinals"]),
            scenarios=scenarios[::-1],
        )
        assert reversed_result == result
    return dict(
        id=case["id"],
        profile=case["profile"],
        expected=case["expected"],
        actual=native.conclusion,
        original_correct=native.conclusion == case["expected"]
        and observed == expected_by_digest,
        correct=native.conclusion == case["expected"]
        and observed == corrected_by_digest,
        outcomes=sorted(observed.values()),
        diagnostics=sorted(o.diagnostic for o in native.outcomes),
        question_count=len(report.bindings),
        raw_digest=report.replay.blob_id,
    )


def evaluate_control(host, profile, control):
    action = control["action"]
    source, args = _prepare(host, profile, action)
    before = source.case.model_dump()
    actual = "unexpected_success"
    try:
        if action == "wrong_scope":
            review_question_rule_bindings(source, **args)
        elif action == "wrong_raw":
            review_question_rule_bindings(
                source, **(args | {"raw": args["raw"] + b" "})
            )
        else:
            report = review_question_rule_bindings(source, **args)
            _check_report(report, source)
            q, b = _select(
                report,
                control.get("family", profile["family"]),
                control.get("kind", profile["kind"]),
            )
            if action in ("unsupported", "nested", "noncredential", "business"):
                assert b.status == "UNSUPPORTED" and b.rule_id is None
                if action == "business":
                    assert len(b.original_members) == 6 and len(q.intervening_ids) == 1
                actual = b.diagnostic
            else:
                reason_over_question_rule(
                    source,
                    **args,
                    question_id="0" * 64
                    if action == "wrong_question"
                    else q.question_id,
                    rule_id="I03.protected-field-read.v1"
                    if action == "wrong_rule"
                    else profile["rule"],
                    member_ordinals=(1, 2)
                    if action == "wrong_locator"
                    else tuple(profile["ordinals"]),
                )
    except ValueError as exc:
        actual = str(exc)
    assert source.case.model_dump() == before and not source.case.findings
    return dict(
        id=control["id"],
        expected=control["expected"],
        actual=actual,
        correct=actual == control["expected"],
    )


def run():
    doc = load_corpus()
    errata = load_errata()
    assert set(errata) == {
        c["id"] for c in doc["cases"] if c["id"].endswith("-support-and-missing")
    }
    with (
        patch.object(socket, "socket", _offline),
        patch.object(socket, "getaddrinfo", _offline),
    ):
        rows = [
            evaluate_case(
                doc["host"], doc["profiles"][c["profile"]], c, errata.get(c["id"])
            )
            for c in doc["cases"]
        ]
        controls = [
            evaluate_control(doc["host"], doc["profiles"][c["profile"]], c)
            for c in doc["controls"]
        ]
    for profile in doc["profiles"]:
        assert len({r["raw_digest"] for r in rows if r["profile"] == profile}) == 1
    return dict(
        schema="srf-conditional-reasoning-v11-result",
        corpus_digest=DIGEST,
        errata_digest=ERRATA_DIGEST,
        cases=rows,
        controls=controls,
        metrics=dict(
            cases=len(rows),
            original_correct=sum(r["original_correct"] for r in rows),
            correct=sum(r["correct"] for r in rows),
            conclusion_correct=sum(r["actual"] == r["expected"] for r in rows),
            controls=len(controls),
            controls_correct=sum(r["correct"] for r in controls),
            conclusions=dict(Counter(r["actual"] for r in rows)),
            outcomes=dict(Counter(x for r in rows for x in r["outcomes"])),
            visible_captures=len({r["raw_digest"] for r in rows}),
        ),
    )


if __name__ == "__main__":
    result = run()
    print(json.dumps(result, indent=2))
    if not all(r["correct"] for r in result["cases"] + result["controls"]):
        raise SystemExit(1)
