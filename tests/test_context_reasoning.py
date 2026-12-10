"""Synthetic tests of conditional native outcomes, not external policy proof."""

import hashlib
import json
import socket

import pytest
from pydantic import ValidationError
from test_guided_verification import RULE_IDS, reencode
from test_replayed_reasoning import capture
from test_scope_import import change_message

from srf.engines import context_reasoning as cr
from srf.knowledge import RuleRegistry, ScopeError, SourceReplayError


def scenario(args):
    return cr.ReasoningScenario(
        context_bytes=args["context_bytes"], accepted_context=args["accepted_context"]
    )


def compare(data, raw, scenarios=None, **changes):
    source, args, selection, manifest, acceptance = data
    kwargs = dict(
        raw=raw,
        manifest=manifest,
        acceptance=acceptance,
        selection=selection,
        scenarios=(scenario(args),) if scenarios is None else scenarios,
    )
    return cr.reason_over_contexts(source, **(kwargs | changes))


@pytest.mark.parametrize("rule", RULE_IDS)
def test_every_rule_reports_only_conditional_support(monkeypatch, rule):
    data, raw = capture(monkeypatch, rule)
    report = compare(data, raw)
    (row,) = report.outcomes
    assert row.status == "evidence_satisfied"
    assert row.native_claim_id and row.native_evidence_ids
    assert row.context_receipt_id != report.replay.receipt_id
    assert row.har_evidence_ids and row.context_evidence_ids
    assert set(row.har_evidence_ids).isdisjoint(row.context_evidence_ids)
    assert set(row.native_evidence_ids) == set(row.har_evidence_ids) | set(
        row.context_evidence_ids
    )
    assert report.conclusion == "CONDITIONAL_SUPPORT"
    descriptor = RuleRegistry().latest(rule).descriptor
    assert report.independently_unverified_requirements == descriptor.requirements
    assert report.independently_unassessed_alternatives == descriptor.alternatives
    assert report.post_readiness_gates == descriptor.post_readiness_gates
    assert report.replay.normalized_projection_matched
    for name in (
        "policy_truth_verified",
        "semantic_contradiction_verified",
        "authorization_verified",
        "confirmed_finding_created",
        "active_requests_enabled",
    ):
        assert getattr(report, name) is False
    assert not data[0].case.findings
    assert "api.invalid" not in report.model_dump_json()


def owner_alternative(data):
    doc = json.loads(data[1]["context_bytes"])
    doc["effective_subject"] = doc["owner"]
    return scenario(reencode(data[0], data[1], doc))


def test_opposing_context_outcomes_retained_without_claiming_truth(monkeypatch):
    data, raw = capture(monkeypatch)
    scenarios = (scenario(data[1]), owner_alternative(data))
    original = cr._replay_verified
    calls = []

    def spy(*args, **kwargs):
        calls.append(1)
        return original(*args, **kwargs)

    monkeypatch.setattr(cr, "_replay_verified", spy)
    report = compare(data, raw, scenarios)
    assert calls == [1]
    assert report.conclusion == "CONTEXT_DEPENDENT"
    assert {row.status for row in report.outcomes} == {"evidence_satisfied", "refuted"}
    (negative,) = (r for r in report.outcomes if r.status == "refuted")
    assert negative.diagnostic == "owner_authorized"
    assert not negative.native_evidence_ids
    assert negative.native_claim_id is None
    assert report == compare(data, raw, scenarios[::-1])
    assert not report.semantic_contradiction_verified
    assert not report.policy_truth_verified


def test_refutation_is_conditional_not_global_security(monkeypatch):
    data, raw = capture(monkeypatch)
    result = compare(data, raw, (owner_alternative(data),))
    assert result.conclusion == "CONDITIONAL_REFUTATION"
    assert result.outcomes[0].status == "refuted"
    assert result.independently_unassessed_alternatives


def test_missing_context_does_not_get_outvoted(monkeypatch):
    data, raw = capture(monkeypatch)
    original = scenario(data[1])
    missing = cr.ReasoningScenario()
    result = compare(data, raw, (original, missing))
    assert result.conclusion == "UNRESOLVED"
    assert result.outcomes[0].status == "context_required"
    assert result.outcomes[0].diagnostic == "context_missing"
    result = compare(data, raw, (missing, owner_alternative(data)))
    assert result.conclusion == "UNRESOLVED"
    result = compare(data, raw, (missing, original, owner_alternative(data)))
    assert result.conclusion == "CONTEXT_DEPENDENT"


def test_default_missing_context_and_unaccepted_context(monkeypatch):
    data, raw = capture(monkeypatch)
    source, _, selection, manifest, acceptance = data
    result = cr.reason_over_contexts(
        source, raw=raw, selection=selection, manifest=manifest, acceptance=acceptance
    )
    assert result.conclusion == "UNRESOLVED"
    result = compare(
        data, raw, (cr.ReasoningScenario(context_bytes=data[1]["context_bytes"]),)
    )
    assert result.outcomes[0].diagnostic == "context_unaccepted"
    assert result.conclusion == "UNRESOLVED"


def test_excluded_scope_and_wrong_selection_block_all_scenarios(monkeypatch):
    data, raw = capture(monkeypatch, host="other.invalid")
    result = compare(data, raw, (scenario(data[1]), cr.ReasoningScenario()))
    assert result.conclusion == "BLOCKED"
    assert result.occurrence_ids == ()
    assert {r.diagnostic for r in result.outcomes} == {"SCOPE_NOT_FULLY_MATCHED"}
    data, raw = capture(monkeypatch)
    result = compare(
        data, raw, selection=data[2].model_copy(update={"positions": (999,)})
    )
    assert result.conclusion == "BLOCKED"
    assert result.outcomes[0].diagnostic == "SELECTION_MISMATCH"


@pytest.mark.parametrize(
    "kind",
    [
        "empty",
        "list",
        "duplicate",
        "oversize",
        "wrong_type",
        "unchecked_bytes",
        "unchecked_context",
        "extra",
        "invalid_context_digest",
        "missing_document",
    ],
)
def test_bad_scenarios_stop_before_replay(monkeypatch, kind):
    data, raw = capture(monkeypatch)
    item = scenario(data[1])
    variants = {
        "empty": (),
        "list": [item],
        "duplicate": (item, item),
        "oversize": (item,) * 9,
        "wrong_type": ({},),
        "unchecked_bytes": (item.model_copy(update={"context_bytes": b"x" * 16385}),),
        "unchecked_context": (item.model_copy(update={"accepted_context": {}}),),
        "extra": (item.model_copy(update={"extra": "synthetic"}),),
        "invalid_context_digest": (
            item.model_copy(
                update={
                    "accepted_context": item.accepted_context.model_copy(
                        update={"document_digest": "bad"}
                    )
                }
            ),
        ),
        "missing_document": (item.model_copy(update={"context_bytes": None}),),
    }

    def forbidden(*args, **kwargs):
        pytest.fail("invalid scenario reached replay")

    monkeypatch.setattr(cr, "_replay_verified", forbidden)
    with pytest.raises(cr.ReasoningError, match="^invalid_scenarios$") as exc:
        compare(data, raw, variants[kind])
    assert exc.value.__context__ is None


def test_mutation_and_stale_scope_are_not_ignored(monkeypatch):
    data, raw = capture(monkeypatch)
    source = data[0]
    body = source.exchanges[0].messages[1].body
    changed = change_message(
        source, 1, body=body.model_copy(update={"text": "synthetic"})
    )
    with pytest.raises(SourceReplayError, match="^normalized_mismatch$"):
        compare((changed, *data[1:]), raw)
    with pytest.raises(ScopeError, match="scope_not_accepted"):
        compare(
            data, raw, acceptance=data[4].model_copy(update={"scope_digest": "a" * 64})
        )


def test_report_validation_and_private_context_fields(monkeypatch):
    data, raw = capture(monkeypatch)
    item = scenario(data[1])
    assert item.model_dump() == {}
    report = compare(data, raw)
    row = report.outcomes[0]
    assert (
        row.submitted_context_digest == hashlib.sha256(item.context_bytes).hexdigest()
    )
    for updates in (
        {"conclusion": "CONDITIONAL_REFUTATION"},
        {"outcomes": (row, row)},
        {"authorization_verified": 0},
        {"semantic_contradiction_verified": True},
        {"occurrence_ids": ()},
        {"replay": report.replay.model_copy(update={"blob_id": "a" * 64})},
    ):
        with pytest.raises(ValidationError):
            cr.ContextReasoningReport(**(dict(report) | updates))
    for updates in (
        {"native_claim_id": None},
        {"native_evidence_ids": ()},
        {"status": "refuted"},
        {"native_evidence_ids": row.native_evidence_ids * 2},
    ):
        with pytest.raises(ValidationError):
            cr.ContextOutcome(**(dict(row) | updates))


def test_no_network_no_mutation_and_public_exports(monkeypatch):
    from srf.engines import ContextReasoningReport, reason_over_contexts

    data, raw = capture(monkeypatch)
    before = data[0].case.model_dump()

    def forbidden(*args, **kwargs):
        pytest.fail("unexpected network operation")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    assert isinstance(compare(data, raw), ContextReasoningReport)
    assert reason_over_contexts is cr.reason_over_contexts
    assert data[0].case.model_dump() == before


def test_idempotency_keeps_all_native_references(monkeypatch):
    from test_guided_verification import IDEMPOTENCY

    data, raw = capture(monkeypatch, IDEMPOTENCY)
    expected = cr.evaluate_scoped(
        data[0],
        manifest=data[3],
        acceptance=data[4],
        selection=data[2],
        context_bytes=data[1]["context_bytes"],
        accepted_context=data[1]["accepted_context"],
    ).native_result.case.claims[0]
    (row,) = compare(data, raw).outcomes
    assert len(row.native_evidence_ids) == 41
    assert row.native_evidence_ids == tuple(sorted(expected.evidence_ids))


@pytest.mark.parametrize(
    "kind",
    [
        "type",
        "diagnostic",
        "confirmation",
        "missing_case",
        "foreign_claim",
        "evidence_cap",
        "refutation_with_case",
        "binding",
        "gate",
    ],
)
def test_corrupt_dependency_is_not_promoted(monkeypatch, kind):
    data, raw = capture(monkeypatch)
    original = cr.evaluate_scoped
    calls = []

    def corrupt(*args, **kwargs):
        result = original(*args, **kwargs)
        calls.append(1)
        if kind == "type":
            return {}
        if kind == "binding":
            if len(calls) == 1:
                return result
            return result.model_copy(update={"occurrence_ids": ("a" * 64,)})
        if kind == "gate":
            return result.model_copy(update={"gate": "SCOPE_NOT_FULLY_MATCHED"})
        native = result.native_result
        changes = {
            "diagnostic": {"diagnostic": "private-marker"},
            "confirmation": {"confirmed_count": 1},
            "missing_case": {"case": None},
            "refutation_with_case": {
                "status": "refuted",
                "diagnostic": "owner_authorized",
            },
        }
        if kind == "foreign_claim":
            claim = native.case.claims[0].model_copy(
                update={"evidence_ids": ("a" * 64,)}
            )
            changes[kind] = {
                "case": native.case.model_copy(update={"claims": (claim,)})
            }
        if kind == "evidence_cap":
            changes[kind] = {
                "case": native.case.model_copy(
                    update={"evidence": native.case.evidence * 17}
                )
            }
        return result.model_copy(
            update={"native_result": native.model_copy(update=changes[kind])}
        )

    monkeypatch.setattr(cr, "evaluate_scoped", corrupt)
    inputs = (scenario(data[1]), owner_alternative(data)) if kind == "binding" else None
    with pytest.raises(
        cr.ReasoningError,
        match="^(invalid_native_result|inconsistent_reasoning_binding)$",
    ):
        compare(data, raw, inputs)


def test_descriptor_and_diagnostics_cannot_be_removed(monkeypatch):
    data, raw = capture(monkeypatch)
    report = compare(data, raw)
    with pytest.raises(ValidationError):
        cr.ContextReasoningReport(
            **(dict(report) | {"independently_unassessed_alternatives": ()})
        )
    with pytest.raises(ValidationError):
        cr.ContextOutcome(
            **(dict(report.outcomes[0]) | {"diagnostic": "private-marker"})
        )
    with pytest.raises(ValidationError):
        cr.ContextOutcome(
            **(dict(report.outcomes[0]) | {"submitted_context_digest": None})
        )


def test_byte_distinct_equivalent_documents_are_not_independent_votes(monkeypatch):
    data, raw = capture(monkeypatch)
    doc = json.loads(data[1]["context_bytes"])
    alternate = scenario(reencode(data[0], data[1], dict(reversed(tuple(doc.items())))))
    result = compare(data, raw, (scenario(data[1]), alternate))
    assert len(result.outcomes) == 2
    assert result.conclusion == "CONDITIONAL_SUPPORT"
    assert result.independently_unverified_requirements
    assert not result.policy_truth_verified


def test_context_graph_tampering_is_rejected(monkeypatch):
    data, raw = capture(monkeypatch)
    original = cr.evaluate_scoped

    def corrupt(*args, **kwargs):
        result = original(*args, **kwargs)
        native = result.native_result
        case = native.case
        altered = case.blobs[-1].model_copy(update={"size": case.blobs[-1].size + 1})
        case = case.model_copy(update={"blobs": (*case.blobs[:-1], altered)})
        return result.model_copy(
            update={"native_result": native.model_copy(update={"case": case})}
        )

    monkeypatch.setattr(cr, "evaluate_scoped", corrupt)
    with pytest.raises(cr.ReasoningError, match="^invalid_native_result$"):
        compare(data, raw)


def test_native_abstention_remains_visible(monkeypatch):
    data, raw = capture(monkeypatch)
    item = scenario(data[1])
    doc = json.loads(item.context_bytes)
    doc["schema_version"] = "unsupported"
    invalid = scenario(reencode(data[0], data[1], doc))
    report = compare(data, raw, (item, invalid))
    assert report.conclusion == "UNRESOLVED"
    assert {row.status for row in report.outcomes} == {
        "evidence_satisfied",
        "inconclusive",
    }
    (abstained,) = (r for r in report.outcomes if r.status == "inconclusive")
    assert not abstained.native_evidence_ids


def test_evidence_partition_is_not_interchangeable(monkeypatch):
    data, raw = capture(monkeypatch)
    (row,) = compare(data, raw).outcomes
    for changes in (
        {"har_evidence_ids": row.native_evidence_ids},
        {"context_evidence_ids": ()},
        {"context_receipt_id": None},
    ):
        with pytest.raises(ValidationError):
            cr.ContextOutcome(**(dict(row) | changes))


def test_eight_contexts_bounded_and_no_votes(monkeypatch):
    data, raw = capture(monkeypatch)
    base = scenario(data[1])
    # Different byte encodings of the same submitted premises do not create
    # independent proof or a higher confidence score.
    scenarios = tuple(
        cr.ReasoningScenario(
            context_bytes=base.context_bytes + b" " * i,
            accepted_context=base.accepted_context.model_copy(
                update={
                    "document_digest": hashlib.sha256(
                        base.context_bytes + b" " * i
                    ).hexdigest(),
                }
            ),
        )
        for i in range(8)
    )
    result = compare(data, raw, scenarios)
    assert len(result.outcomes) == 8
    assert len({x.submitted_context_digest for x in result.outcomes}) == 8
    assert result.conclusion == "CONDITIONAL_SUPPORT"
    assert not result.policy_truth_verified
    assert result.independently_unverified_requirements


@pytest.mark.parametrize("rule", RULE_IDS)
def test_local_evidence_matches_native_descriptors_and_is_not_serialized(
    monkeypatch, rule
):
    data, raw = capture(monkeypatch, rule)
    report = compare(data, raw)
    (row,) = report.outcomes
    native = cr.evaluate_scoped(
        data[0],
        manifest=data[3],
        acceptance=data[4],
        selection=data[2],
        context_bytes=data[1]["context_bytes"],
        accepted_context=data[1]["accepted_context"],
    ).native_result
    expected = {e.id: e for e in native.case.evidence}
    assert row.local_evidence == tuple(expected[key] for key in row.native_evidence_ids)
    assert "local_evidence" not in row.model_dump()
    assert "local_evidence" not in row.model_dump_json()
    assert "local_evidence" not in repr(row)
    assert all(
        (e.occurrence_id in report.occurrence_ids) == (e.id in row.har_evidence_ids)
        for e in row.local_evidence
    )


def test_local_evidence_validation_and_metadata_roundtrip(monkeypatch):
    data, raw = capture(monkeypatch)
    report = compare(data, raw)
    (row,) = report.outcomes
    decoded = cr.ContextReasoningReport.model_validate_json(report.model_dump_json())
    assert decoded.outcomes[0].local_evidence == ()
    assert decoded.model_dump() == report.model_dump()
    first = row.local_evidence[0]
    for evidence in (
        row.local_evidence[::-1],
        (first.model_copy(update={"selector": "x" * 4097}), *row.local_evidence[1:]),
        (
            first.model_copy(update={"transformations": ("x",) * 17}),
            *row.local_evidence[1:],
        ),
    ):
        with pytest.raises(ValidationError):
            cr.ContextOutcome(**(dict(row) | {"local_evidence": evidence}))
    changed = tuple(
        e.model_copy(update={"occurrence_id": "a" * 64})
        if e.id in row.har_evidence_ids
        else e
        for e in row.local_evidence
    )
    altered = cr.ContextOutcome(**(dict(row) | {"local_evidence": changed}))
    with pytest.raises(ValidationError):
        cr.ContextReasoningReport(**(dict(report) | {"outcomes": (altered,)}))


def test_nonpositive_results_do_not_materialize_local_evidence(monkeypatch):
    data, raw = capture(monkeypatch)
    report = compare(data, raw, (owner_alternative(data), cr.ReasoningScenario()))
    assert all(row.local_evidence == () for row in report.outcomes)
