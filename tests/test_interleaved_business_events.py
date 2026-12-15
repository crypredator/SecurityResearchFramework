"""Independent tests for retained intervening-read context, never proof of safety."""

import pytest
from pydantic import ValidationError
from test_business_invariant_review import (
    build,
    mutation,
    read,
    repeated,
    report,
    workflow,
)
from test_cross_evidence_review import session_for

from srf.analyzers import build_research_review
from srf.analyzers.business_invariant_review import (
    MAX_INTERVENING,
    BusinessInvariantReport,
    _question_id,
)
from srf.analyzers.cross_evidence_review import project_cross_evidence
from srf.gui.cross_evidence_view import scheduled_rows


def intervening(body=None, **kw):
    event = read(
        {"ok": True} if body is None else body,
        0,
        path=kw.pop("path", "/fixture/context"),
        **kw,
    )
    event["startedDateTime"] = "2026-01-01T00:00:03.500Z"
    return event


def test_read_retained_in_full_group(monkeypatch):
    def offline(*a, **kw):
        pytest.fail("unexpected network operation")

    monkeypatch.setattr("socket.socket", offline)
    monkeypatch.setattr("socket.getaddrinfo", offline)
    entries = repeated()
    entries.insert(3, intervening({"label": "SYNTHETIC_CONTEXT"}))
    source, args, review = build(entries)
    (q,) = review.inventory.invariants.questions
    refs = tuple(e.occurrence_id for e in source.exchanges)
    assert q.occurrence_ids == refs[:3] + refs[4:]
    assert q.intervening_ids == (refs[3],)
    assert q.intervening_request_ids == (source.exchanges[3].messages[0].core.id,)
    assert q.intervening_response_ids == (source.exchanges[3].messages[1].core.id,)
    assert q.target_occurrence_id == refs[4]
    assert q.state == "REVIEW_ONLY" and q.rule_applicability == "UNKNOWN"
    assert not q.interference_verified
    assert not review.inventory.invariants.causality_verified
    assert not review.inventory.invariants.finding_created
    assert not review.inventory.invariants.dispatch_enabled
    assert review == build_research_review(source, **args)
    assert not source.case.findings
    assert "SYNTHETIC_CONTEXT" not in review.model_dump_json()
    (g,) = [g for g in project_cross_evidence(review) if q.id in g.contrast_ids]
    assert g.occurrence_ids == tuple(sorted(refs))
    assert "intervening_event_influence" in g.open_questions
    assert "intervening_read_may_have_side_effects" in g.alternatives
    (positions, item, windows) = next(
        x
        for x in scheduled_rows(session_for(source, args, review))
        if q.id in x[1].group.contrast_ids
    )
    assert positions == (0, 1, 2, 3, 4, 5)
    assert item.windows[0].intervening_ids == q.intervening_ids
    assert windows[0][1:] == ((0, 1, 2, 4, 5), 4)
    assert "intervening positions: 3; influence unverified" in windows[0][0]


@pytest.mark.parametrize(
    "event",
    [
        intervening({"ok": False}),
        intervening({"data": {"success": False}}),
        intervening({"ok": True, "error": "denied"}),
        intervening(status=403),
        intervening(include_text=False),
        intervening(method="HEAD"),
        intervening(method="POST"),
        intervening(host="outside.invalid"),
        intervening(path="/fixture/aggregate"),
        intervening(redirect="https://example.invalid/else"),
    ],
)
def test_intervening_barriers(event):
    assert not report(repeated() + [event]).questions


def test_changed_context_and_missing_response():
    event = intervening()
    event["request"]["headers"].append({"name": "X-Context", "value": "different"})
    assert not report(repeated() + [event]).questions
    event = intervening()
    del event["response"]
    assert not report(repeated() + [event]).questions


def test_intervening_mutation_and_unknown_order():
    event = mutation({"value": 7}, 0, path="/fixture/other")
    event["startedDateTime"] = "2026-01-01T00:00:03.500Z"
    assert not report(repeated() + [event]).questions
    event = intervening()
    del event["startedDateTime"]
    assert report(repeated() + [event]).order_unavailable
    assert not report(repeated() + [event]).questions


def test_bounded_intervening_reads():
    events = []
    for i in range(MAX_INTERVENING + 1):
        event = intervening(path=f"/fixture/context/{i}")
        event["startedDateTime"] = f"2026-01-01T00:00:03.{100 + i * 80:03d}Z"
        events.append(event)
    (q,) = report(repeated() + events[:-1]).questions
    assert len(q.intervening_ids) == MAX_INTERVENING
    assert not report(repeated() + events).questions


def test_workflow_and_legitimate_repeat_controls():
    event = intervening()
    event["startedDateTime"] = "2026-01-01T00:00:01.500Z"
    (q,) = report(workflow() + [event]).questions
    assert q.relation == "transition_outside_advertised_set"
    assert len(q.intervening_ids) == 1
    assert not report(workflow(("complete",)) + [event]).questions
    entries = repeated()
    entries[-1] = read({"amount": 30, "entries": 8, "currency": "EUR"}, 5)
    assert not report(entries + [intervening()]).questions


def test_intervening_binding_cannot_hide_event():
    _, _, review = build(repeated() + [intervening()])
    r = review.inventory.invariants
    (q,) = r.questions
    for changes in (
        {"interference_verified": True},
        {"interference_verified": 0},
        {"intervening_ids": q.occurrence_ids[:1]},
        {"intervening_response_ids": q.response_ids[:1]},
        {"intervening_request_ids": ()},
    ):
        with pytest.raises(ValidationError):
            BusinessInvariantReport(
                **(dict(r) | {"questions": (q.model_copy(update=changes),)})
            )
    for changes in (
        {"intervening_response_ids": ("f" * 64,)},
        {
            "intervening_ids": (),
            "intervening_request_ids": (),
            "intervening_response_ids": (),
            "id": _question_id(r.acceptance, q.occurrence_ids, q.relation),
        },
    ):
        changed = BusinessInvariantReport(
            **(dict(r) | {"questions": (q.model_copy(update=changes),)})
        )
        with pytest.raises(ValidationError, match="invalid_invariant_membership"):
            type(review.inventory)(**(dict(review.inventory) | {"invariants": changed}))


def test_v10_improvement_and_prior_preservation():
    from scripts.benchmark_discovery_diversity_v10 import run
    from scripts.evaluate_business_invariants_v9 import run as v9

    result = run()
    assert result["visible"]["invariant"]["exact_positive"] == 6
    assert result["visible"]["invariant"]["negative_marked"] == 0
    assert result["hidden"]["invariant"]["negative_marked"] == 4
    assert result["hidden"]["invariant"]["exact_positive"] == 4
    assert v9()["metrics"]["after"]["exact_positive_questions"] == 5
