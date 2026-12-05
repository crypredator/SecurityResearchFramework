"""Public Stage C integration: synthetic evidence only."""

import socket
from contextlib import contextmanager

import pytest
from test_idempotency_attempts import attempt_fixture, capture_fixture
from test_idempotency_profiles import profile_fixture
from test_source_coverage import MARKER

from srf.analyzers import idempotency as idem
from srf.analyzers.analysis_foundation import FoundationOptions


def analyze(c, **kw):
    return idem.analyze_idempotency(
        c[0], c[1], profiles=(c[2],), profile=c[3], policy=c[4], **kw
    )


def duplicate():
    return capture_fixture(
        [
            attempt_fixture(),
            attempt_fixture(attempt="attempt-two", effect="effect-two", admission=1020),
        ]
    )


def test_public_candidate_proof_resolves_to_exact_current_coverage():
    c = duplicate()
    r = analyze(c)
    assert r.summary.candidates == 1 and r.summary.evaluations == 1
    assert (
        r.status == "partial"
    )  # isolated legacy unknown_interval, not TTL uncertainty
    assert (
        r.foundation_summary.upstream_calls == 3
        and r.foundation_summary.coverage_calls == 1
    )
    candidate = r.candidates[0]
    proof = r.window_proofs[0]
    assert candidate.window_proof_id == proof.id
    assert candidate.semantic_profile_id == r.profiles[0].semantic_id
    assert candidate.kind == "idempotency" and candidate.confidence == "limited"
    assert len(proof.members) == 2 and len(candidate.supporting) == 34
    assert proof.ttl_ms == c[2].ttl_ms
    assert proof.start_uncertainty_ms == proof.admission_uncertainty_ms == 0
    records = {rec.request_slot: rec for rec in r.coverage.records}
    for member in proof.members:
        assert len(member.evidence) == 17
        row = next(
            row for row in c[0].exchanges if row.occurrence_id == member.occurrence_id
        )
        assert member.request_message_id == row.messages[0].core.id
        assert member.response_message_id == row.messages[1].core.id
        assert member.route_selector.endswith("/request/url")
        assert member.method_selector.endswith("/request/method")
        assert member.status_selector.endswith("/response/status")
        for ev in member.evidence:
            record = records[ev.operand.coverage_request_slot]
            assert record.decision == "allow" and record.complete and record.proof
            assert record.binding == ev.operand.binding
            assert record.binding.locator.occurrence_id == member.occurrence_id
            assert record.binding.receipt_id == r.manifest.source_receipt_id
            assert ev.id in candidate.supporting
            assert ev.operation_intent_id and ev.upstream_resource_id
    assert r.evaluations[0].candidate_id == candidate.id
    assert not r.evaluations[0].supporting
    assert r.summary.evidence_references == 108


def test_same_canonical_effect_produces_proof_bearing_consistency():
    c = capture_fixture(
        [attempt_fixture(count=1), attempt_fixture(attempt="attempt-two", count=1)]
    )
    r = analyze(c)
    assert not r.candidates
    assert r.summary.consistent == 1
    assert r.evaluations[0].reason == "same_canonical_effect"
    assert len(r.evaluations[0].supporting) == 34
    assert r.evaluations[0].window_proof_id == r.window_proofs[0].id


@pytest.mark.parametrize(
    "changes",
    [
        {"count": 1},
        {"reversed": True},
        {"canonical": False},
        {"terminal": "pending"},
        {"status": 202},
        {"quantity": 3},
        {"clock": "clock-two"},
        {"start": 999},
        {"key": None},
        {"key": MARKER},
        {"echo": "different-attempt"},
    ],
)
def test_third_relevant_or_unresolved_observation_blocks_public_candidate(changes):
    c = capture_fixture(
        [
            attempt_fixture(complete=False),
            attempt_fixture(attempt="attempt-two", effect="effect-two", complete=False),
            attempt_fixture(**({"attempt": "attempt-three"} | changes)),
        ]
    )
    r = analyze(c)
    assert r.status == "partial" and not r.candidates
    assert r.summary.indeterminate > 0 and not r.window_proofs


def test_third_known_distinct_key_does_not_refute_other_group():
    c = capture_fixture(
        [
            attempt_fixture(),
            attempt_fixture(attempt="attempt-two", effect="effect-two"),
            attempt_fixture(attempt="attempt-three", key="different-key", count=1),
        ]
    )
    r = analyze(c)
    assert r.summary.candidates == 1 and r.summary.indeterminate == 1
    assert len(r.window_proofs[0].members) == 2


def test_dense_group_proof_is_shared_by_representative_pairs():
    c = capture_fixture(
        [
            attempt_fixture(complete=False),
            attempt_fixture(attempt="attempt-two", effect="effect-two", complete=False),
            attempt_fixture(
                attempt="attempt-three", effect="effect-two", complete=False
            ),
        ]
    )
    r = analyze(c)
    assert r.summary.candidates == r.summary.consistent == 1
    assert r.summary.evaluations == 2 and len(r.window_proofs) == 1
    assert len(r.window_proofs[0].members) == 3
    assert r.candidates[0].window_proof_id == r.evaluations[1].window_proof_id
    assert r.summary.evidence_references == 179
    assert r == analyze(c)


@pytest.mark.parametrize(
    "limits,exhausted",
    [
        ({"max_candidates": 0}, "candidates"),
        ({"max_group_members": 1}, "group_members"),
        ({"max_groups": 0}, "groups"),
        ({"max_evaluations": 0}, "evaluations"),
    ],
)
def test_stage_c_caps_never_publish_incomplete_group(limits, exhausted):
    r = analyze(duplicate(), limits=idem.IdempotencyLimits(**limits))
    assert r.status == "partial"
    assert not r.candidates and not r.window_proofs
    assert exhausted in r.summary.exhausted


def test_evidence_budget_includes_foundation_group_and_pair_refs():
    c = duplicate()
    denied = analyze(c, options=FoundationOptions(max_evidence=107))
    assert not denied.candidates and not denied.window_proofs
    assert denied.summary.suppressed_candidates == 1
    assert denied.summary.evidence_references == 34
    allowed = analyze(c, options=FoundationOptions(max_evidence=108))
    assert allowed.summary.candidates == 1
    assert allowed.summary.evidence_references == 108


def test_aggregate_reservation_denied_before_foundation(monkeypatch):
    c = duplicate()
    r = analyze(c)
    options = FoundationOptions(
        aggregate=FoundationOptions().aggregate.model_copy(
            update={"max_exchange_visits": r.manifest.reservation.exchange_visits}
        )
    )

    def denied(*a, **kw):
        pytest.fail("Foundation must not be dispatched")

    monkeypatch.setattr(idem, "_own_run", denied)
    limited = analyze(c, options=options)
    assert limited.status == "partial"
    assert limited.summary.exhausted == ("aggregate",)
    assert not limited.candidates


def test_missing_required_locator_cannot_be_filled_from_another_attempt():
    c = duplicate()
    requests = tuple(
        r
        for r in c[1]
        if not (
            r.locator.occurrence_id == c[0].exchanges[1].occurrence_id
            and r.mapping_ref == 3
        )
    )
    r = analyze((c[0], requests, *c[2:]))
    assert r.status == "partial" and not r.candidates


def test_stable_candidate_identity_across_reimport_and_changed_config():
    items = [
        attempt_fixture(),
        attempt_fixture(attempt="attempt-two", effect="effect-two"),
    ]
    a = analyze(capture_fixture(items, registration="synthetic-receipt-a"))
    b = analyze(capture_fixture(items, registration="synthetic-receipt-b"))
    assert a.manifest.source_receipt_id != b.manifest.source_receipt_id
    assert a.candidates[0].id == b.candidates[0].id
    assert a.window_proofs[0].id == b.window_proofs[0].id
    p, _, _ = profile_fixture()
    changed = analyze(
        capture_fixture(items, profile=p.model_copy(update={"ttl_ms": 500}))
    )
    assert changed.candidates[0].id != a.candidates[0].id


def test_owned_configuration_mismatch_fails_closed(monkeypatch):
    c = duplicate()
    original = idem._own_run

    @contextmanager
    def changed(*a, **kw):
        workflow = kw["profile"]
        life = workflow.lifecycle_profile
        kw["profile"] = workflow.model_copy(
            update={
                "lifecycle_profile": life.model_copy(
                    update={"state_fields": tuple(reversed(life.state_fields))}
                )
            }
        )
        with original(*a, **kw) as run:
            yield run

    monkeypatch.setattr(idem, "_own_run", changed)
    r = analyze(c)
    assert r.status == "failed" and not r.candidates and not r.window_proofs


def test_invalid_profile_and_zero_diagnostic_budget_never_echo_metadata(monkeypatch):
    c = duplicate()
    bad = c[2].model_copy(update={"operation_basis": MARKER})

    def denied(*a, **kw):
        pytest.fail("invalid profile dispatched Foundation")

    monkeypatch.setattr(idem, "_own_run", denied)
    r = analyze((*c[:2], bad, *c[3:]), options=FoundationOptions(max_diagnostics=0))
    assert r.status == "failed" and not r.diagnostics
    assert r.summary.suppressed_diagnostics == 1
    assert MARKER not in r.model_dump_json()


def test_public_output_has_no_raw_operands_and_no_network_or_mutation(
    monkeypatch, caplog
):
    c = duplicate()
    before = c[0].model_dump(mode="json")

    def denied(*a, **kw):
        pytest.fail("network forbidden")

    monkeypatch.setattr(socket, "socket", denied)
    monkeypatch.setattr(socket, "getaddrinfo", denied)
    r = analyze(c)
    assert r.candidates
    for output in (r.model_dump_json(), repr(r), str(r), caplog.text):
        for value in (
            "repeat-safe",
            "effect-one",
            "effect-two",
            "attempt-one",
            "attempt-two",
            "clock-one",
            "window-one",
            "api.invalid",
        ):
            assert value not in output
    assert c[0].model_dump(mode="json") == before
    assert r == analyze(c)


def test_same_attempt_in_two_claimed_windows_taints_profile():
    c = capture_fixture(
        [
            attempt_fixture(),
            attempt_fixture(attempt="attempt-two", effect="effect-two"),
            attempt_fixture(
                attempt="attempt-two", window="window-two", effect="effect-three"
            ),
        ]
    )
    report = analyze(c)
    assert not report.candidates
    assert any(e.reason == "group_membership_unknown" for e in report.evaluations)


@pytest.mark.parametrize(
    "changes,reason",
    [
        ({"method": "PUT"}, "different_method"),
        ({"url": "https://api.invalid/orders/7"}, "different_route"),
        ({"admission": 2000}, "outside_window"),
    ],
)
def test_not_applicable_has_source_proof(changes, reason):
    c = capture_fixture([attempt_fixture(**changes)])
    report = analyze(c)
    assert report.evaluations[0].outcome == "not_applicable"
    verdict = report.evaluations[0]
    assert verdict.reason == reason
    if reason == "outside_window":
        assert {e.role for e in verdict.local_evidence} >= {
            "window",
            "window_start",
            "admission",
            "clock",
            "attempt",
            "attempt_echo",
        }
    else:
        assert (
            verdict.operation_request_message_id
            == c[0].exchanges[0].messages[0].core.id
        )
        assert verdict.operation_selector.endswith(
            "/method" if reason == "different_method" else "/url"
        )


def test_budget_during_membership_scan_cannot_leave_candidate():
    c = duplicate()
    for cap in (0, 10, 20, 50):
        report = analyze(c, options=FoundationOptions(max_comparisons=cap))
        assert not report.candidates
        assert report.status == "partial"
        assert report.summary.comparisons <= cap


def test_upstream_unknown_interval_is_only_supported_partial_exception(monkeypatch):
    c = duplicate()
    original = idem._own_run

    @contextmanager
    def changed(*args, **kwargs):
        from dataclasses import replace

        with original(*args, **kwargs) as run:
            business = run.bundle.business
            diag = business.diagnostics[0].model_copy(
                update={"code": "diagnostic_limit"}
            )
            run.bundle = replace(
                run.bundle,
                business=business.model_copy(
                    update={
                        "diagnostics": (diag, *business.diagnostics[1:]),
                    }
                ),
            )
            yield run

    monkeypatch.setattr(idem, "_own_run", changed)
    report = analyze(c)
    assert report.status == "partial" and not report.candidates
    assert report.evaluations[0].reason == "incomplete_observation_set"


def test_public_package_exports():
    from srf.analyzers import IdempotencyProfile, analyze_idempotency

    assert IdempotencyProfile is idem.IdempotencyProfile
    assert analyze_idempotency is idem.analyze_idempotency
