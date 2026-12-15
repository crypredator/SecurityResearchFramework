"""Independent tests of H13a obligation coverage and non-authority."""

from dataclasses import asdict

import pytest
from test_business_effect_context import capture
from test_business_invariant_review import build as build_business
from test_business_invariant_review import repeated
from test_capability_contrasts import CAP, OP
from test_interleaved_business_events import intervening
from test_response_identity_contrasts import ANCHOR, TARGET, build, row

from srf.analyzers.cross_evidence_review import project_cross_evidence
from srf.analyzers.question_obligations import _route, project_question_obligations


@pytest.mark.parametrize(
    ("entries", "families"),
    [
        (
            [
                capture(
                    "/api/loans?user_id=OTHER",
                    '{"password":"SYNTHETIC_OFFLINE_MARKER"}',
                )
            ],
            {"identity_policy", "delivery"},
        ),
        ([row(ANCHOR, 0), row(TARGET, 1, "/data/entry")], {"response_identity"}),
        ([row(CAP, 0), row(OP, 1, "/data/entry")], {"capability"}),
        (repeated(), {"business_invariant"}),
    ],
)
def test_exact_coverage_and_no_authority(entries, families, monkeypatch):
    def offline(*args, **kwargs):
        pytest.fail("unexpected network operation")

    monkeypatch.setattr("socket.socket", offline)
    monkeypatch.setattr("socket.getaddrinfo", offline)
    source, args, review = build(*entries)
    before = source.case.model_dump()
    result = project_question_obligations(review)
    assert families <= {r.family for r in result.rows}
    assert result.acceptance == args["acceptance"]
    assert result.incomplete == review.incomplete
    assert result == project_question_obligations(review)
    expected = {
        qid: g.occurrence_ids
        for g in project_cross_evidence(review)
        for qid in g.question_ids + g.contrast_ids
    }
    assert tuple(r.question_id for r in result.rows) == tuple(sorted(expected))
    by_id = {e.occurrence_id: e for e in source.exchanges}
    for r in result.rows:
        assert (
            tuple(sorted(r.occurrence_ids + r.intervening_ids))
            == expected[r.question_id]
        )
        assert r.target_occurrence_id in r.occurrence_ids
        assert r.messages == tuple(
            (ref, by_id[ref].messages[0].core.id, by_id[ref].messages[1].core.id)
            for ref in r.occurrence_ids + r.intervening_ids
        )
        assert r.alternatives and r.alternatives_status == "UNASSESSED"
        assert all(o.status == "UNVERIFIED" for o in r.obligations)
        assert any(o.route == "INDEPENDENT_CONTEXT_REQUIRED" for o in r.obligations)
        assert not any(o.route == "UNKNOWN_ROUTE" for o in r.obligations)
    assert source.case.model_dump() == before and not source.case.findings
    assert "SYNTHETIC_OFFLINE_MARKER" not in repr(asdict(result))


def test_intervening_context_not_resolved():
    entries = repeated()
    entries.insert(3, intervening())
    _, _, review = build_business(entries)
    q = review.inventory.invariants.questions[0]
    r = next(
        r for r in project_question_obligations(review).rows if r.question_id == q.id
    )
    assert r.occurrence_ids == q.occurrence_ids
    assert r.intervening_ids == q.intervening_ids
    obligations = {o.token: o.route for o in r.obligations}
    assert obligations["intervening_event_influence"] == "LOCAL_REVIEW_AND_CONTEXT"
    assert obligations["business_policy"] == "INDEPENDENT_CONTEXT_REQUIRED"
    assert set(obligations) == set(q.unverified_premises) | {
        "intervening_event_influence"
    }
    assert set(r.alternatives) == set(q.unassessed_alternatives) | {
        "intervening_read_may_have_side_effects"
    }


def test_empty_and_unknown_routes():
    _, _, review = build(capture(body='{"ok":true}'))
    assert project_question_obligations(review).rows == ()
    assert _route("new_future_token") == "UNKNOWN_ROUTE"
    assert _route("applicable_policy") == "INDEPENDENT_CONTEXT_REQUIRED"
    assert _route("capture_completeness") == "LOCAL_REVIEW_AND_CONTEXT"
    with pytest.raises(ValueError, match="invalid_obligation_report"):
        project_question_obligations(None)


def test_tampered_membership_rejected():
    _, _, review = build(row(ANCHOR, 0), row(TARGET, 1, "/data/entry"))
    inv = review.inventory
    contrast = inv.response_identity
    q = contrast.questions[0]
    bad = q.model_copy(update={"target_response_id": q.anchor_response_id})
    bad_contrast = contrast.model_copy(
        update={"questions": (bad, *contrast.questions[1:])}
    )
    bad_review = review.model_copy(
        update={"inventory": inv.model_copy(update={"response_identity": bad_contrast})}
    )
    with pytest.raises(ValueError):
        project_question_obligations(bad_review)


@pytest.mark.parametrize(
    "entries",
    [
        [
            capture(
                "/api/loans?user_id=OTHER", '{"password":"SYNTHETIC_OFFLINE_MARKER"}'
            )
        ],
        [row(ANCHOR, 0), row(TARGET, 1, "/data/entry")],
        [row(CAP, 0), row(OP, 1, "/data/entry")],
        repeated(),
    ],
)
def test_all_original_obligations_preserved(entries):
    from srf.analyzers import QuestionObligationReport, project_question_obligations

    _, _, review = build(*entries)
    expected = {}
    inv = review.inventory
    for q in (
        *(q for e in review.policy.base.evaluations for q in e.questions),
        *review.policy.questions,
        *inv.response_identity.questions,
        *inv.capabilities.questions,
        *inv.invariants.questions,
    ):
        tokens = set(q.unverified_premises)
        if hasattr(q, "evidence_gap"):
            tokens.add(q.evidence_gap)
        expected[q.id] = (tokens, set(q.unassessed_alternatives))
    result = project_question_obligations(review)
    assert type(result) is QuestionObligationReport
    assert {r.question_id for r in result.rows} == expected.keys()
    for r in result.rows:
        assert ({o.token for o in r.obligations}, set(r.alternatives)) == expected[
            r.question_id
        ]


def test_transport_metadata_tampering_rejected():
    _, _, review = build(row(ANCHOR, 0), row(TARGET, 1, "/data/entry"))
    base = review.policy.base
    ctx = base.context
    row0 = ctx.rows[0]
    bad_transport = row0.transport.model_copy(update={"response_status": 403})
    bad_row = row0.model_copy(update={"transport": bad_transport})
    bad_ctx = ctx.model_copy(update={"rows": (bad_row, *ctx.rows[1:])})
    bad_base = base.model_copy(update={"context": bad_ctx})
    bad_policy = review.policy.model_copy(update={"base": bad_base})
    with pytest.raises(ValueError):
        project_question_obligations(review.model_copy(update={"policy": bad_policy}))
