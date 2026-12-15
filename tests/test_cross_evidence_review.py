"""Independent tests of direct review grouping and shared signal deduplication."""

from dataclasses import replace
from tkinter import ttk

import pytest
from test_business_effect_context import capture, setup
from test_gui import _tk_root
from test_scoped_inventory_review import entries

from srf.analyzers import analyze_research, build_research_review
from srf.analyzers.cross_evidence_review import project_cross_evidence
from srf.gui.controller import Session
from srf.gui.cross_evidence_view import cross_evidence_rows
from srf.gui.scoped_inventory_view import scoped_inventory_view


def build(items):
    source, args = setup(items)
    report = build_research_review(source, **args)
    return source, args, report


def session_for(source, args, report):
    return Session(
        source,
        analyze_research(source),
        scope_acceptance=args["acceptance"],
        review_queue=report.queue,
        policy_review=report.policy,
        inventory_review=report.inventory,
    )


def test_native_and_delivery_share_signals_not_independent_votes(monkeypatch):
    def offline(*a, **kw):
        pytest.fail("unexpected network operation")

    monkeypatch.setattr("socket.socket", offline)
    monkeypatch.setattr("socket.getaddrinfo", offline)
    source, args, report = build(
        [
            capture(
                "/api/loans?user_id=OTHER",
                '{"password":"SYNTHETIC_OFFLINE_MARKER","links":[{"href":"/api/extra","method":"GET"}]}',
            )
        ]
    )
    before = source.case.model_dump()
    (row,) = project_cross_evidence(report)
    native = {
        s for lead in report.queue.discovery.leads for s in lead.anchor_signal_ids
    }
    delivery = {s for q in report.policy.questions for s in q.signal_ids}
    assert native & delivery
    assert row.signal_ids == tuple(sorted(native | delivery))
    assert len(row.signal_ids) < len(native) + sum(
        len(q.signal_ids) for q in report.policy.questions
    )
    assert {
        "sensitive_delivery_review",
        "object_policy",
        "property_policy",
        "sensitive_policy",
        "captured_reference",
        "request_reference",
    } <= set(row.labels)
    assert set(row.question_ids) == {
        q.id for e in report.policy.base.evaluations for q in e.questions
    } | {q.id for q in report.policy.questions}
    assert set(row.link_ids) == {x.id for x in report.inventory.references.links}
    assert set(row.reference_ids) == {
        x.id for x in report.inventory.application.references.observations
    }
    assert "applicable_policy" in row.open_questions
    assert "authorized_or_public_delivery" in row.alternatives
    assert row.open_questions == tuple(sorted(set(row.open_questions)))
    assert project_cross_evidence(report) == (row,)
    assert source.case.model_dump() == before and not source.case.findings
    assert "SYNTHETIC_OFFLINE_MARKER" not in repr(row)


def test_exact_groups_no_transitive_expansion():
    source, args, report = build(entries())
    rows = cross_evidence_rows(session_for(source, args, report))
    grouped = dict(rows)
    assert (0, 1, 2) in grouped and (0,) in grouped and (2,) in grouped
    assert grouped[(0, 1, 2)].labels == ("state_observation:different_snapshot_values",)
    assert grouped[(0, 1, 2)].effect_ids
    assert not grouped[(0, 1, 2)].business_ids
    assert grouped[(0,)].business_ids and not grouped[(0,)].effect_ids
    assert grouped[(2,)].business_ids and not grouped[(2,)].effect_ids
    assert "state_observation:abstained" in grouped[(4,)].labels
    assert not any(len(positions) > 3 for positions, _ in rows)
    assert not report.inventory.effects.backend_effect_verified
    assert not report.policy.base.independent_corroboration_verified


def test_scope_and_empty_session():
    source, args, report = build([capture(body='{"ok":true}')])
    session = session_for(source, args, report)
    assert project_cross_evidence(report) == ()
    assert cross_evidence_rows(replace(session, policy_review=None)) == ()
    other, other_args, _ = build([capture("/api/other")])
    with pytest.raises(ValueError, match="invalid_cross_evidence_binding"):
        cross_evidence_rows(replace(session, scope_acceptance=other_args["acceptance"]))
    with pytest.raises(ValueError, match="invalid_cross_evidence_source"):
        cross_evidence_rows(replace(session, imported=other))
    with pytest.raises(ValueError, match="invalid_cross_evidence_report"):
        project_cross_evidence(None)


def test_same_scope_graph_membership_substitution_rejected():
    _, _, report = build(entries())
    base = report.policy.base
    rows = []
    for r in base.context.rows:
        retained = tuple(g for g in r.graph if g.kind != "effect_evaluation")
        transport = r.transport.model_copy(
            update={"graph_observation_ids": tuple(g.id for g in retained)}
        )
        rows.append(r.model_copy(update={"graph": retained, "transport": transport}))
    context = base.context.model_copy(update={"rows": tuple(rows)})
    changed = report.model_copy(
        update={
            "policy": report.policy.model_copy(
                update={"base": base.model_copy(update={"context": context})}
            )
        }
    )
    with pytest.raises(ValueError, match="invalid_cross_evidence_membership"):
        project_cross_evidence(changed)


def test_tk_group_navigation_and_unresolved_questions():
    source, args, report = build(entries())
    root = _tk_root()
    try:
        calls = []
        session = session_for(source, args, report)
        scoped_inventory_view(root, session, False, calls.append)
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
        button = next(w for w in frame.winfo_children() if isinstance(w, ttk.Button))
        ids = {table.item(i, "values")[0]: i for i in table.get_children()}
        button.invoke()
        assert not calls
        table.selection_set(ids["0, 1, 2"])
        button.invoke()
        assert not calls
        table.selection_set(ids["0"])
        button.invoke()
        assert calls == [(0,)]
        root.update()
        labels = [
            str(w.cget("text"))
            for w in frame.winfo_children()
            if isinstance(w, ttk.Label)
        ]
        assert any(
            "Unresolved:" in t and "Independent corroboration" in t for t in labels
        )
    finally:
        root.destroy()
