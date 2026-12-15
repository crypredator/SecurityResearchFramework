"""Independent tests for review ordering, not vulnerability scoring."""

from dataclasses import replace
from tkinter import ttk

import pytest
from test_business_effect_context import capture
from test_business_invariant_review import repeated
from test_cross_evidence_review import build, session_for
from test_gui import _tk_root
from test_response_identity_contrasts import row

from srf.analyzers import hypothesis_review_order as ordering
from srf.analyzers.cross_evidence_review import project_cross_evidence
from srf.gui.cross_evidence_view import scheduled_rows
from srf.gui.scoped_inventory_view import scoped_inventory_view


def fixture():
    # A target is supported by both H1 and H7; other singletons remain
    # separate topics. No application-policy labels supplied to scheduling.
    return [
        row(
            {"user_id": "self", "tenant_id": "team", "role": "reader"}, 1, "/fixture/me"
        ),
        row({"id": 29, "owner_id": "other"}, 2, "/fixture/records?user_id=other"),
        row({"password": "SYNTHETIC_OFFLINE_MARKER"}, 3, "/fixture/example"),
        row({"amount": 19, "currency": "EUR"}, 4, "/fixture/totals"),
    ]


def test_specific_questions_and_repeat_topics_preserve_all_groups(monkeypatch):
    def offline(*a, **kw):
        pytest.fail("unexpected network operation")

    monkeypatch.setattr("socket.socket", offline)
    monkeypatch.setattr("socket.getaddrinfo", offline)
    source, args, review = build(fixture())
    before = source.case.model_dump()
    groups = project_cross_evidence(review)
    ranked = ordering.schedule_hypothesis_review(review)
    assert len(ranked) == len(groups)
    assert {x.group for x in ranked} == set(groups)
    assert ranked == ordering.schedule_hypothesis_review(review)
    assert source.case.model_dump() == before and not source.case.findings
    target = source.exchanges[1].occurrence_id
    pair = next(x for x in ranked if x.windows)
    singleton = next(x for x in ranked if x.group.occurrence_ids == (target,))
    assert ranked[0] == pair and pair.tier == "specific_source_group"
    assert pair.new_topics == ((target, "object_policy"),)
    assert singleton.tier == "related_question"
    assert singleton.repeated_topics == ((target, "object_policy"),)
    assert not singleton.new_topics
    assert ranked[-1].tier == "inventory_only"
    seen = set()
    for item in ranked:
        assert not seen.intersection(item.new_topics)
        assert set(item.repeated_topics) <= seen
        seen.update(item.new_topics)
    assert (target, "object_policy") in seen
    assert not any("SYNTHETIC_OFFLINE_MARKER" in repr(x) for x in ranked)
    session = session_for(source, args, review)
    assert len(scheduled_rows(session)) == len(groups)
    assert scheduled_rows(replace(session, policy_review=None)) == ()


def test_order_not_influenced_by_signal_or_alternative_counts(monkeypatch):
    _, _, review = build(fixture())
    baseline = ordering.schedule_hypothesis_review(review)
    groups = project_cross_evidence(review)
    expanded = tuple(
        replace(
            g,
            signal_ids=g.signal_ids + ("x" * 64,) * 100,
            alternatives=g.alternatives + ("synthetic alternative",) * 30,
        )
        for g in groups
    )
    monkeypatch.setattr(ordering, "project_cross_evidence", lambda r: expanded)
    after = ordering.schedule_hypothesis_review(review)
    assert [
        (x.group.occurrence_ids, x.tier, x.new_topics, x.repeated_topics)
        for x in baseline
    ] == [
        (x.group.occurrence_ids, x.tier, x.new_topics, x.repeated_topics) for x in after
    ]


def test_native_only_before_inventory_and_empty():
    _, _, review = build(
        [
            capture(
                "/fixture/mutation",
                '{"password":"SYNTHETIC_OFFLINE_MARKER"}',
                method="POST",
            ),
            capture("/fixture/total", '{"amount":3,"currency":"EUR"}', second=1),
        ]
    )
    ordered = ordering.schedule_hypothesis_review(review)
    assert [x.tier for x in ordered] == ["native_review", "inventory_only"]
    _, _, empty = build([capture(body='{"ok":true}')])
    assert ordering.schedule_hypothesis_review(empty) == ()
    with pytest.raises(ValueError, match="invalid_cross_evidence_report"):
        ordering.schedule_hypothesis_review(None)


def test_full_window_preserved_even_if_import_order_differs():
    entries = repeated()
    source, args, review = build([entries[i] for i in (4, 2, 0, 3, 1)])
    (q,) = review.inventory.invariants.questions
    ordered = ordering.schedule_hypothesis_review(review)
    assert ordered[0].tier == "specific_source_group"
    (window,) = ordered[0].windows
    assert window.occurrence_ids == q.occurrence_ids
    assert window.target_occurrence_id == q.target_occurrence_id
    positions, item, windows = scheduled_rows(session_for(source, args, review))[0]
    assert positions == (0, 1, 2, 3, 4)
    assert windows == ((q.relation, (2, 4, 1, 3, 0), 3),)
    assert item.new_topics == ((q.target_occurrence_id, "business_policy"),)


def test_tk_ranked_group_preserves_full_window():
    source, args, review = build(repeated())
    root = _tk_root()
    try:
        calls = []
        scoped_inventory_view(
            root, session_for(source, args, review), False, calls.append
        )
        tabs = next(w for w in root.winfo_children() if isinstance(w, ttk.Notebook))
        frame = next(
            tabs.nametowidget(t)
            for t in tabs.tabs()
            if tabs.tab(t, "text") == "Cross-evidence"
        )
        table = next(
            w
            for box in frame.winfo_children()
            if isinstance(box, ttk.Frame)
            for w in box.winfo_children()
            if isinstance(w, ttk.Treeview)
        )
        assert table.item("0", "values")[:2] == (
            "0, 1, 2, 3, 4",
            "specific_source_group",
        )
        table.selection_set("0")
        root.update()
        labels = [
            str(w.cget("text"))
            for w in frame.winfo_children()
            if isinstance(w, ttk.Label)
        ]
        assert any("0 -> 1 -> 2 -> 3 -> 4 (target 3)" in x for x in labels)
        button = next(w for w in frame.winfo_children() if isinstance(w, ttk.Button))
        button.invoke()
        assert not calls
    finally:
        root.destroy()


def test_frozen_v9_prefix_tradeoff():
    from scripts.evaluate_review_order_v9 import run

    metrics = run()["metrics"]
    a, b = metrics["canonical"], metrics["scheduled"]
    assert a[1] == dict(
        exact_positive=3,
        negative_target_question=0,
        groups=10,
        source_exchanges=12,
        distinct_topics=6,
    )
    assert b[1] == dict(
        exact_positive=5,
        negative_target_question=0,
        groups=10,
        source_exchanges=17,
        distinct_topics=7,
    )
    assert all(a[n] == b[n] for n in (2, 4, 8))
