"""Independent tests of bounded business-policy questions, not violation proof."""

import json

import pytest
from pydantic import ValidationError
from test_business_effect_context import capture, setup
from test_cross_evidence_review import session_for

from srf.analyzers import build_research_review
from srf.analyzers.business_invariant_review import (
    BusinessInvariantReport,
    _question_id,
)
from srf.analyzers.cross_evidence_review import project_cross_evidence
from srf.gui.cross_evidence_view import cross_evidence_rows


def read(body, second, path="/fixture/aggregate", **kwargs):
    return capture(path, json.dumps(body), second=second, **kwargs)


def mutation(data, second, path="/fixture/aggregate", method="POST", response=None):
    entry = capture(
        path,
        json.dumps({"ok": True} if response is None else response),
        method=method,
        second=second,
    )
    raw = json.dumps(data, separators=(",", ":"))
    request = entry["request"]
    request["headers"].append({"name": "Content-Type", "value": "application/json"})
    request["postData"] = {"mimeType": "application/json", "text": raw}
    request["bodySize"] = len(raw.encode())
    return entry


def ledger(amount, entries, currency="EUR"):
    return {"amount": amount, "entries": entries, "currency": currency}


def repeated():
    request = {"amount": 13, "record_id": "SYNTHETIC_RESOURCE"}
    return [
        read(ledger(17, 7), 1),
        mutation(request, 2),
        read(ledger(30, 8), 3),
        mutation(request, 4),
        read(ledger(43, 9), 5),
    ]


def workflow(allowed=("ready",)):
    return [
        read({"state": "initial", "allowed_next_states": list(allowed)}, 1),
        mutation({"state": "complete"}, 2, method="PATCH"),
        read({"state": "complete"}, 3),
    ]


def build(entries):
    source, args = setup(entries)
    return source, args, build_research_review(source, **args)


def report(entries):
    return build(entries)[2].inventory.invariants


def test_repeated_increment_exact_window_and_no_authority(monkeypatch):
    def offline(*a, **kw):
        pytest.fail("unexpected network operation")

    monkeypatch.setattr("socket.socket", offline)
    monkeypatch.setattr("socket.getaddrinfo", offline)
    source, args, review = build(repeated())
    r = review.inventory.invariants
    (q,) = r.questions
    assert q.relation == "repeated_equal_request_observed_increment"
    assert q.kind == "business_policy" and q.state == "REVIEW_ONLY"
    assert q.rule_applicability == "UNKNOWN"
    assert q.occurrence_ids == tuple(e.occurrence_id for e in source.exchanges)
    assert q.request_ids == tuple(e.messages[0].core.id for e in source.exchanges)
    assert q.response_ids == tuple(e.messages[1].core.id for e in source.exchanges)
    assert q.target_occurrence_id == source.exchanges[3].occurrence_id
    assert "legitimate_repeat_or_transition" in q.unassessed_alternatives
    assert not any(
        getattr(r, f)
        for f in (
            "applicability_verified",
            "authorization_verified",
            "backend_effect_verified",
            "causality_verified",
            "evidence_provenance_verified",
            "independent_corroboration_verified",
            "finding_created",
            "dispatch_enabled",
        )
    )
    assert not source.case.findings
    assert review == build_research_review(source, **args)
    assert "SYNTHETIC_RESOURCE" not in review.model_dump_json() + repr(review)
    groups = [g for g in project_cross_evidence(review) if q.id in g.contrast_ids]
    assert len(groups) == 1
    assert set(groups[0].occurrence_ids) == set(q.occurrence_ids)
    assert not groups[0].signal_ids
    rows = dict(cross_evidence_rows(session_for(source, args, review)))
    assert q.id in rows[(0, 1, 2, 3, 4)].contrast_ids


@pytest.mark.parametrize(
    "final",
    [
        ledger(30, 8),
        ledger(43, 8),
        ledger(44, 9),
        ledger(43, 9, "USD"),
        ledger(43.0, 9),
        ledger(43, True),
        ledger(-1, 9),
        ledger(10**13, 9),
        ledger(43, 9, "eur"),
        {"amount": 43, "currency": "EUR"},
        ledger(43, 9) | {"success": False},
    ],
)
def test_repeat_negative_snapshot_controls(final):
    entries = repeated()
    entries[-1] = read(final, 5)
    assert not report(entries).questions


@pytest.mark.parametrize(
    "data",
    [
        {"amount": 14, "record_id": "SYNTHETIC_RESOURCE"},
        {"amount": 13, "record_id": "OTHER_RESOURCE"},
        {"record_id": "SYNTHETIC_RESOURCE", "amount": 13},
        {"amount": True, "record_id": "SYNTHETIC_RESOURCE"},
    ],
)
def test_request_bytes_must_match(data):
    entries = repeated()
    entries[3] = mutation(data, 4)
    assert not report(entries).questions


def test_equal_requests_without_matching_increment_or_currency():
    entries = repeated()
    for data in ({"amount": 0}, {"amount": 13.0}, {"amount": 13, "currency": "USD"}):
        entries[1] = mutation(data, 2)
        entries[3] = mutation(data, 4)
        assert not report(entries).questions


@pytest.mark.parametrize(
    "response",
    [
        {"ok": False},
        {"error": "denied", "ok": True},
        {"ok": "true"},
        {"message": "accepted"},
    ],
)
def test_mutation_requires_explicit_positive_application_signal(response):
    entries = repeated()
    entries[3] = mutation(
        {"amount": 13, "record_id": "SYNTHETIC_RESOURCE"}, 4, response=response
    )
    r = report(entries)
    assert r.unassessed_mutations == 1 and r.incomplete and not r.questions


def test_mutation_body_unavailable_or_malformed():
    entries = repeated()
    del entries[3]["request"]["postData"]
    r = report(entries)
    assert r.unassessed_mutations == 1 and not r.questions
    entries = repeated()
    entries[3]["request"]["postData"]["text"] = '{"amount":13,"amount":13}'
    assert not report(entries).questions


def test_context_scope_and_order_gates():
    entries = repeated()
    entries[3]["request"]["headers"].append({"name": "X-Context", "value": "different"})
    assert not report(entries).questions
    entries = repeated()
    entries[3]["request"]["url"] += "?variant=other"
    assert not report(entries).questions
    entries = repeated() + [read({"ok": True}, 6, host="outside.invalid")]
    r = report(entries)
    assert r.scope_gap and r.incomplete and not r.questions
    entries = repeated()
    entries[3]["startedDateTime"] = entries[2]["startedDateTime"]
    r = report(entries)
    assert r.order_unavailable and r.incomplete and not r.questions
    entries = repeated()
    del entries[3]["startedDateTime"]
    assert report(entries).order_unavailable
    entries = repeated() + [read({"ok": False}, 0, path="/fixture/background")]
    entries[-1]["startedDateTime"] = "2026-01-01T00:00:03.500Z"
    assert not report(entries).questions


def test_observed_denied_transition_and_allowed_control():
    source, _, review = build(workflow())
    (q,) = review.inventory.invariants.questions
    assert q.relation == "transition_outside_advertised_set"
    assert q.target_occurrence_id == source.exchanges[1].occurrence_id
    assert len(q.occurrence_ids) == 3
    assert "advertised_policy_not_authoritative" in q.unassessed_alternatives
    assert not report(workflow(("complete",))).questions
    assert len(report(workflow(())).questions) == 1


@pytest.mark.parametrize(
    "before",
    [
        {"state": "initial"},
        {"state": "initial", "allowed_next_states": None},
        {"state": "initial", "allowed_next_states": ["ready", "ready"]},
        {"state": "initial", "allowed_next_states": [True]},
        {"state": "initial", "allowed_next_states": ["x" * 65]},
        {"state": "complete", "allowed_next_states": ["ready"]},
        {"state": True, "allowed_next_states": ["ready"]},
    ],
)
def test_no_guessed_workflow_policy(before):
    entries = workflow()
    entries[0] = read(before, 1)
    assert not report(entries).questions


def test_transition_request_and_observed_state_must_agree():
    entries = workflow()
    entries[1] = mutation({"state": "different"}, 2, method="PATCH")
    assert not report(entries).questions
    entries = workflow()
    entries[1] = mutation({"state": "complete"}, 2, method="POST")
    assert not report(entries).questions


def test_model_nested_and_cross_report_binding_guards():
    source, args, review = build(repeated())
    r = review.inventory.invariants
    q = r.questions[0]
    for updates in (
        {"state": "CONFIRMED"},
        {"target_occurrence_id": q.occurrence_ids[0]},
        {"id": "f" * 64},
        {"request_ids": q.response_ids},
        {"occurrence_ids": q.occurrence_ids[:3]},
    ):
        if "request_ids" in updates:
            # This duplicates all request/response message IDs.
            assert updates["request_ids"] == q.response_ids
        with pytest.raises(ValidationError):
            BusinessInvariantReport(
                **(dict(r) | {"questions": (q.model_copy(update=updates),)})
            )
    for changes in (
        {"authorization_verified": 0},
        {"questions": (q, q)},
        {"scope_gap": True},
    ):
        with pytest.raises(ValidationError):
            BusinessInvariantReport(**(dict(r) | changes))
    altered = q.model_copy(update={"response_ids": ("f" * 64,) + q.response_ids[1:]})
    replacement = BusinessInvariantReport(**(dict(r) | {"questions": (altered,)}))
    with pytest.raises(ValidationError, match="invalid_invariant_membership"):
        type(review.inventory)(**(dict(review.inventory) | {"invariants": replacement}))
    members = tuple(reversed(q.occurrence_ids))
    reordered = q.model_copy(
        update={
            "occurrence_ids": members,
            "request_ids": tuple(reversed(q.request_ids)),
            "response_ids": tuple(reversed(q.response_ids)),
            "target_occurrence_id": members[-2],
            "id": _question_id(r.acceptance, members, q.relation),
        }
    )
    replacement = BusinessInvariantReport(**(dict(r) | {"questions": (reordered,)}))
    with pytest.raises(ValidationError, match="invalid_invariant_membership"):
        type(review.inventory)(**(dict(review.inventory) | {"invariants": replacement}))
    assert not source.case.findings and review == build_research_review(source, **args)


def test_frozen_v9_gain_and_prior_preservation():
    from scripts.evaluate_business_invariants_v9 import run
    from scripts.evaluate_capability_contrasts_v9 import run as run_h8

    result = run()
    assert result["metrics"]["before"] == run_h8()["metrics"]["after"]
    assert result["metrics"]["after"] == {
        "exact_positive_questions": 5,
        "positive_targets_marked": 5,
        "negative_targets_marked": 0,
        "all_marked": 7,
        "background_marked": 2,
    }
    assert result["contrast_count"] == result["window_count"] == 1
    extra = [r for r in result["results"] if r["contrast_count"]]
    assert len(extra) == 1
    assert (extra[0]["family"], extra[0]["variant"]) == ("billing", "faulty")
    assert extra[0]["windows"] == [(1, 2, 3, 4, 5)]
