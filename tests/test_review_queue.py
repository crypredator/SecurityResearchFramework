"""Synthetic tests for the review queue and its explicit import binding."""

import socket
import subprocess

import pytest
from pydantic import ValidationError
from test_passive_catalog import manifest
from test_review_discovery import A, B, C, fixture
from test_semantic_response import entry, imported

from srf.analyzers import review_queue as rq
from srf.knowledge import ScopeError, accept_import_scope


def build(source, scope=None):
    scope = scope or manifest()
    return rq.build_review_queue(
        source,
        manifest=scope,
        acceptance=accept_import_scope(scope, source, analyst_accepted=True),
    )


def test_real_import_merges_review_work_not_evidence():
    source = imported(
        [entry('{"success":true,"error":"synthetic","password":"private-marker"}')]
    )
    queue = build(source)
    assert len(queue.discovery.leads) == 2
    (task,) = queue.tasks
    assert set(task.lead_ids) == {x.id for x in queue.discovery.leads}
    assert set(task.open_questions) == {
        q for lead in queue.discovery.leads for q in lead.open_questions
    }
    assert task.state == "REVIEW_ONLY"
    assert queue.ordering == "local_review_effort"
    assert not queue.discovery.finding_created
    assert not queue.discovery.dispatch_enabled
    assert "private-marker" not in queue.model_dump_json()
    assert queue == build(source)


def test_empty_capture_signals_do_not_generate_task():
    queue = build(imported([entry()]))
    assert queue.tasks == queue.discovery.leads == ()


def test_scope_acceptance_failure_prevents_discovery(monkeypatch):
    source = imported([entry()])
    acceptance = accept_import_scope(manifest(), source, analyst_accepted=True)

    def forbidden(*args, **kwargs):
        pytest.fail("invalid scope dispatched")

    monkeypatch.setattr(rq, "discover_review_leads", forbidden)
    with pytest.raises(ScopeError, match="scope_not_accepted"):
        rq.build_review_queue(
            source, manifest=manifest(host="other.invalid"), acceptance=acceptance
        )


def test_no_cross_occurrence_merging_and_all_leads_retained(monkeypatch):
    ctx = fixture(
        [
            ("response_conflict", "not_available", (A,)),
            ("response_conflict", "not_available", (B,)),
            ("sensitive_response_pattern", "credential", (A,)),
            ("state_transition_hint", "exporter_interval_ordering_candidate", (A, B)),
            ("workflow_candidate", "not_available", (B, C)),
        ]
    )
    monkeypatch.setattr(rq, "prepare_discovery_context", lambda *a, **kw: ctx)
    queue = build(imported([entry()]))
    assert [t.occurrence_ids for t in queue.tasks] == [(B,), (A,), (A, B)]
    ids = [i for t in queue.tasks for i in t.lead_ids]
    assert len(ids) == len(set(ids)) == len(queue.discovery.leads)
    assert set(ids) == {x.id for x in queue.discovery.leads}
    assert all(C not in t.occurrence_ids for t in queue.tasks)


def test_truncated_context_order_and_global_coverage(monkeypatch):
    from srf.analyzers import review_discovery as rd

    ctx = fixture(
        [
            ("response_conflict", "not_available", (A,)),
            ("response_conflict", "not_available", (B,)),
            ("resource_identity_hint", "not_available", (A,)),
            ("response_failure_signal", "not_available", (A,)),
        ],
        omitted_signals=1,
    )
    monkeypatch.setattr(rd, "MAX_RELATED", 1)
    monkeypatch.setattr(rq, "prepare_discovery_context", lambda *a, **kw: ctx)
    queue = build(imported([entry()]))
    assert queue.discovery.incomplete
    assert queue.tasks[0].occurrence_ids == (B,)
    assert not queue.tasks[0].context_truncated
    assert queue.tasks[1].context_truncated


def test_one_pipeline_call_and_no_io(monkeypatch):
    from srf.analyzers import discovery_context as dc

    source = imported([entry('{"success":true,"error":"synthetic"}')])
    original = dc.analyze_pipeline
    calls = []

    def spy(arg):
        calls.append(arg)
        return original(arg)

    def forbidden(*args, **kwargs):
        pytest.fail("unexpected I/O")

    monkeypatch.setattr(dc, "analyze_pipeline", spy)
    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr("builtins.open", forbidden)
    before = source.case.model_dump()
    assert build(source).tasks
    assert calls == [source]
    assert source.case.model_dump() == before


def test_queue_rejects_missing_or_changed_tasks():
    queue = build(imported([entry('{"success":true,"error":"synthetic"}')]))
    (task,) = queue.tasks
    for tasks in ((), (task, task), (task.model_copy(update={"lead_ids": (A,)}),)):
        with pytest.raises(ValidationError):
            rq.ReviewQueue(discovery=queue.discovery, tasks=tasks)


def test_public_api():
    from srf.analyzers import ReviewQueue, ReviewTask, build_review_queue

    assert ReviewQueue is rq.ReviewQueue
    assert ReviewTask is rq.ReviewTask
    assert build_review_queue is rq.build_review_queue
