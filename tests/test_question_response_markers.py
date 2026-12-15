"""H13b1 acceptance: marker propositions, not business or policy truth."""

from dataclasses import asdict

import pytest
from test_business_effect_context import capture, setup
from test_business_invariant_review import repeated
from test_interleaved_business_events import intervening
from test_scope_import import change_message
from test_semantic_response import raw_har

from srf.analyzers import build_research_review
from srf.analyzers.question_obligations import project_question_obligations
from srf.analyzers.question_response_markers import (
    _marker_state,
    review_question_response_markers,
)
from srf.knowledge import SourceReplayError


@pytest.mark.parametrize(
    ("root", "expected", "diagnostic", "markers"),
    [
        (
            {"ok": True},
            "CONDITIONALLY_SUPPORTED",
            "positive_markers",
            (("ok", 0, True),),
        ),
        (
            {"success": False},
            "CONDITIONALLY_REFUTED",
            "negative_markers",
            (("success", 0, False),),
        ),
        (
            {"ok": False, "success": False},
            "CONDITIONALLY_REFUTED",
            "negative_markers",
            (("ok", 0, False), ("success", 1, False)),
        ),
        (
            {"ok": True, "success": True},
            "CONDITIONALLY_SUPPORTED",
            "positive_markers",
            (("ok", 0, True), ("success", 1, True)),
        ),
        (
            {"other": 1, "success": True, "ok": False},
            "CONTRADICTORY",
            "mixed_marker_polarity",
            (("success", 1, True), ("ok", 2, False)),
        ),
        (
            {"ok": 1, "success": True},
            "UNKNOWN",
            "non_boolean_marker",
            (("success", 1, True),),
        ),
        ({"ok": 0}, "UNKNOWN", "non_boolean_marker", ()),
        ({"success": "false"}, "UNKNOWN", "non_boolean_marker", ()),
        ({"success": None}, "UNKNOWN", "non_boolean_marker", ()),
        ({"data": {"success": False}}, "UNKNOWN", "no_root_marker", ()),
        ({"error": "denied", "OK": True}, "UNKNOWN", "no_root_marker", ()),
        ([{"ok": True}], "UNKNOWN", "non_object", ()),
    ],
)
def test_literal_truth_table(root, expected, diagnostic, markers):
    observed, status, reason = _marker_state(root)
    assert (status, reason) == (expected, diagnostic)
    assert tuple((x.name, x.ordinal, x.value) for x in observed) == markers


def run(entries):
    source, args = setup(entries)
    return (
        source,
        args,
        review_question_response_markers(source, raw=raw_har(entries), **args),
    )


@pytest.mark.parametrize(
    ("flags", "expected"),
    [
        ('"ok":true', "CONDITIONALLY_SUPPORTED"),
        ('"ok":false', "CONDITIONALLY_REFUTED"),
        ('"ok":true,"success":false', "CONTRADICTORY"),
        ('"ok":1', "UNKNOWN"),
        ('"ok":true,"ok":false', "UNKNOWN"),
    ],
)
def test_delivery_never_refuted_by_marker(flags, expected, monkeypatch):
    def offline(*args, **kwargs):
        pytest.fail("unexpected network operation")

    monkeypatch.setattr("socket.socket", offline)
    monkeypatch.setattr("socket.getaddrinfo", offline)
    entries = [
        capture(
            "/api/loans?user_id=OTHER",
            '{"password":"SYNTHETIC_OFFLINE_MARKER",' + flags + "}",
        )
    ]
    source, args = setup(entries)
    before = source.case.model_dump()
    report = review_question_response_markers(source, raw=raw_har(entries), **args)
    assert report.obligations == project_question_obligations(
        build_research_review(source, **args)
    )
    # Duplicate-key representations may be rejected upstream; never invent a row.
    if flags == '"ok":true,"ok":false' and not report.obligations.rows:
        assert not report.responses
        return
    assert report.obligations.rows
    (assessment,) = report.responses
    assert assessment.status == expected
    assert assessment.response_message_id == source.exchanges[0].messages[1].core.id
    assert report.replay.normalized_projection_matched
    assert not report.replay.assertion_truth_verified
    assert not report.replay.authorization_verified
    assert not report.replay.finding_created
    assert all(
        o.status == "UNVERIFIED" for q in report.obligations.rows for o in q.obligations
    )
    assert all(q.alternatives_status == "UNASSESSED" for q in report.obligations.rows)
    assert source.case.model_dump() == before and not source.case.findings
    assert report == review_question_response_markers(
        source, raw=raw_har(entries), **args
    )
    assert "SYNTHETIC_OFFLINE_MARKER" not in repr(asdict(report))


def test_h12_all_members_retained_no_cross_message_conflict():
    entries = repeated()
    entries.insert(3, intervening({"ok": True}))
    source, _, report = run(entries)
    q = next(q for q in report.obligations.rows if q.family == "business_invariant")
    expected = {ref: msg for ref, _, msg in q.messages}
    actual = {r.occurrence_id: r.response_message_id for r in report.responses}
    assert expected == actual
    assert len(actual) == 6 and len(q.intervening_ids) == 1
    assert all(r.status != "CONTRADICTORY" for r in report.responses)
    assert {r.status for r in report.responses} == {
        "UNKNOWN",
        "CONDITIONALLY_SUPPORTED",
    }
    assert report.replay.receipt_id == source.receipt.id


def test_replay_rejects_raw_and_normalized_mutation():
    entries = [capture("/api/loans?user_id=OTHER", '{"ok":false}')]
    source, args = setup(entries)
    with pytest.raises(SourceReplayError, match="source_mismatch"):
        review_question_response_markers(source, raw=raw_har(entries) + b" ", **args)
    response = source.exchanges[0].messages[1]
    changed = change_message(
        source, 1, body=response.body.model_copy(update={"text": '{"ok":true}'})
    )
    with pytest.raises(SourceReplayError, match="normalized_mismatch"):
        review_question_response_markers(changed, raw=raw_har(entries), **args)


def test_scope_and_empty():
    entries = [capture(host="outside.invalid")]
    source, args = setup(entries)
    with pytest.raises(ValueError, match="marker_scope_not_fully_matched"):
        review_question_response_markers(source, raw=raw_har(entries), **args)
    _, _, report = run([capture(body='{"ok":true}')])
    assert not report.obligations.rows and not report.responses


def test_distinct_responses_not_combined_and_parsed_once(monkeypatch):
    from srf.analyzers import question_response_markers as module

    entries = [
        capture(
            "/api/loans?user_id=OTHER",
            '{"password":"SYNTHETIC_OFFLINE_MARKER","ok":true}',
            second=1,
        ),
        capture(
            "/api/notes?user_id=OTHER",
            '{"password":"SYNTHETIC_OFFLINE_MARKER","ok":false}',
            second=2,
        ),
    ]
    original = module._json_body
    seen = []

    def spy(message, *args):
        seen.append(message.core.id)
        return original(message, *args)

    monkeypatch.setattr(module, "_json_body", spy)
    source, _, report = run(entries)
    assert report.proposition == "positive_root_application_markers"
    assert report.interpretation == "conditional_shared_success_meaning"
    assert (
        report.premise_truth_verified is False and report.suppression_allowed is False
    )
    assert len(report.obligations.rows) > 2
    assert len(report.responses) == len(set(seen)) == len(seen) == 2
    by_id = {r.response_message_id: r.status for r in report.responses}
    assert by_id == {
        source.exchanges[0].messages[1].core.id: "CONDITIONALLY_SUPPORTED",
        source.exchanges[1].messages[1].core.id: "CONDITIONALLY_REFUTED",
    }


def test_body_budget_unknown_not_refutation(monkeypatch):
    from srf.analyzers import question_response_markers as module

    monkeypatch.setattr(
        module,
        "_OPTIONS",
        module._OPTIONS.model_copy(update={"max_total_json_bytes": 1}),
    )
    _, _, report = run(
        [
            capture(
                "/api/loans?user_id=OTHER",
                '{"password":"SYNTHETIC_OFFLINE_MARKER","ok":true}',
            )
        ]
    )
    (assessment,) = report.responses
    assert assessment.status == "UNKNOWN"
    assert assessment.diagnostic == "total_body_limit"
    assert assessment.markers == ()
