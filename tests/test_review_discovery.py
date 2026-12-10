"""Synthetic acceptance cases for the bounded direct review correlation core."""

import socket
import subprocess

import pytest
from test_discovery_context import prepare
from test_semantic_response import entry, imported

from srf.analyzers.discovery_context import (
    DiscoveryContext,
    DiscoveryOccurrence,
    DiscoverySignalDetail,
)
from srf.analyzers.hypothesis_models import HypothesisError
from srf.analyzers.passive_catalog import PassiveCatalog, PassiveSignal
from srf.analyzers.review_discovery import discover_review_leads
from srf.analyzers.review_lead_models import questions_for, review_lead_id
from srf.core.models import identity

A, B, C = ("a" * 64, "b" * 64, "c" * 64)
STAGES = {
    "response_conflict": "semantic",
    "response_failure_signal": "semantic",
    "sensitive_response_pattern": "sensitive",
    "identity_relation": "identity",
    "resource_identity_hint": "business",
    "state_transition_hint": "business",
    "workflow_candidate": "workflow",
    "async_operation_candidate": "workflow",
}


def fixture(rows, **updates):
    # Pure synthetic graph fixture, not a claim about a real import.
    base = prepare(imported([entry()]))
    binding = base.catalog.acceptance
    signals = []
    details = []
    for i, (kind, detail, refs) in enumerate(rows):
        refs = tuple(sorted(refs))
        native = identity("synthetic-native", i)
        signal = PassiveSignal(
            id=identity(
                "passive-signal",
                binding.receipt_id,
                binding.snapshot_digest,
                binding.scope_digest,
                STAGES[kind],
                kind,
                native,
                *refs,
            ),
            native_id=native,
            stage=STAGES[kind],
            kind=kind,
            occurrence_ids=refs,
        )
        signals.append(signal)
        details.append(DiscoverySignalDetail(signal_id=signal.id, detail=detail))
    refs = sorted({ref for item in signals for ref in item.occurrence_ids})
    catalog = PassiveCatalog(
        **(
            dict(base.catalog)
            | {
                "items": tuple(signals),
                "scoped_exchanges": len(refs),
            }
            | updates
        )
    )
    return DiscoveryContext(
        catalog=catalog,
        details=tuple(sorted(details, key=lambda x: x.signal_id)),
        occurrences=tuple(
            DiscoveryOccurrence(occurrence_id=ref, method="GET", response_class="2xx")
            for ref in refs
        ),
    )


def test_real_import_conflict_and_sensitive_review():
    source = imported(
        [
            entry('{"success":true,"error":"synthetic"}'),
            entry('{"password":"synthetic-private-value"}'),
        ]
    )
    context = prepare(source)
    result = discover_review_leads(context)
    assert {x.kind for x in result.leads} == {
        "response_consistency_review",
        "sensitive_delivery_review",
    }
    for lead in result.leads:
        assert lead.open_questions == questions_for(lead.kind)
        assert lead.assessment == "UNASSESSED"
        assert lead.rule_applicability == "UNKNOWN"
        assert lead.id == review_lead_id(
            result.acceptance,
            lead.kind,
            lead.detail,
            lead.occurrence_ids,
            lead.anchor_signal_ids,
        )
    assert not result.finding_created
    assert not result.dispatch_enabled
    assert not result.contradictions_assessed
    assert not result.authorization_verified
    assert not result.evidence_provenance_verified
    assert not result.assertion_truth_verified
    assert not result.source_scope_isolated
    assert "synthetic-private-value" not in result.model_dump_json()


@pytest.mark.parametrize(
    "kind,detail,refs",
    [
        ("response_failure_signal", "not_available", (A,)),
        ("identity_relation", "subject_equals_user_reference", (A,)),
        ("resource_identity_hint", "not_available", (A,)),
        ("state_transition_hint", "exporter_interval_ordering_candidate", (A, B)),
        ("workflow_candidate", "not_available", (A, B)),
        ("async_operation_candidate", "not_available", (A, B)),
        ("sensitive_response_pattern", "not_available", (A,)),
    ],
)
def test_normal_or_unsupported_signal_is_not_an_anchor(kind, detail, refs):
    assert not discover_review_leads(fixture([(kind, detail, refs)])).leads


@pytest.mark.parametrize(
    "category",
    [
        "credential",
        "personal_data",
        "financial_data",
        "cryptographic_material",
    ],
)
def test_sensitive_labels_remain_distinct_review_categories(category):
    context = fixture(
        [
            ("sensitive_response_pattern", category, (A,)),
            ("sensitive_response_pattern", category, (A,)),
            ("identity_relation", "subject_equals_user_reference", (A,)),
        ]
    )
    (lead,) = discover_review_leads(context).leads
    assert lead.kind == "sensitive_delivery_review"
    assert lead.detail == category
    assert len(lead.anchor_signal_ids) == 2
    assert len(lead.related_signal_ids) == 1
    assert "authorized_or_public_delivery" in lead.open_questions


def test_direct_state_review_no_transitive_bridge():
    rows = [
        ("state_transition_hint", "exporter_interval_ordering_candidate", (A, B)),
        ("response_conflict", "not_available", (A,)),
        ("identity_relation", "subject_equals_user_reference", (B,)),
        ("workflow_candidate", "not_available", (B, C)),
        ("state_transition_hint", "exporter_interval_ordering_candidate", (B, C)),
    ]
    ctx = fixture(rows)
    report = discover_review_leads(ctx)
    assert len(report.leads) == 2
    (pair,) = (x for x in report.leads if x.kind == "state_response_review")
    assert pair.occurrence_ids == (A, B)
    assert set(pair.anchor_signal_ids) == {
        ctx.catalog.items[0].id,
        ctx.catalog.items[1].id,
    }
    assert pair.related_signal_ids == (ctx.catalog.items[2].id,)
    assert C not in pair.occurrence_ids


def test_unrelated_conflict_does_not_anchor_state_pair():
    ctx = fixture(
        [
            ("state_transition_hint", "exporter_interval_ordering_candidate", (A, B)),
            ("response_conflict", "not_available", (C,)),
        ]
    )
    report = discover_review_leads(ctx)
    assert [x.kind for x in report.leads] == ["response_consistency_review"]


def test_response_failure_is_context_not_counterproof():
    ctx = fixture(
        [
            ("response_conflict", "not_available", (A,)),
            ("response_failure_signal", "not_available", (A,)),
        ]
    )
    report = discover_review_leads(ctx)
    (lead,) = report.leads
    assert lead.related_signal_ids == (ctx.catalog.items[1].id,)
    assert not report.contradictions_assessed


def test_context_order_does_not_change_results():
    ctx = fixture(
        [
            ("response_conflict", "not_available", (A,)),
            ("response_conflict", "not_available", (B,)),
            ("sensitive_response_pattern", "credential", (B,)),
        ]
    )
    reordered = ctx.model_copy(
        update={
            "catalog": ctx.catalog.model_copy(update={"items": ctx.catalog.items[::-1]})
        }
    )
    assert discover_review_leads(ctx) == discover_review_leads(reordered)


def test_input_incompleteness_propagates_even_without_leads():
    report = discover_review_leads(fixture([], omitted_signals=1))
    assert report.input_incomplete and report.incomplete
    assert not report.leads


def test_caps_are_visible_and_deterministic(monkeypatch):
    from srf.analyzers import review_discovery as rd

    ctx = fixture(
        [
            ("response_conflict", "not_available", (A,)),
            ("response_conflict", "not_available", (B,)),
            ("resource_identity_hint", "not_available", (A,)),
            ("response_failure_signal", "not_available", (A,)),
        ]
    )
    monkeypatch.setattr(rd, "MAX_LEADS", 1)
    monkeypatch.setattr(rd, "MAX_RELATED", 1)
    report = discover_review_leads(ctx)
    assert report.omitted_leads == 1 and report.incomplete
    (lead,) = report.leads
    assert lead.occurrence_ids == (A,)
    assert lead.omitted_related == 1
    assert lead.related_signal_ids == (
        min(ctx.catalog.items[2].id, ctx.catalog.items[3].id),
    )


def test_oversized_anchor_group_not_silently_truncated(monkeypatch):
    from srf.analyzers import review_discovery as rd

    ctx = fixture([("response_conflict", "not_available", (A,))] * 2)
    monkeypatch.setattr(rd, "MAX_ANCHORS", 1)
    report = discover_review_leads(ctx)
    assert report.oversized_groups == 1
    assert report.incomplete and not report.leads


@pytest.mark.parametrize(
    "kind",
    ["missing_detail", "unknown_ref", "forged_id", "authority", "duplicate_signal"],
)
def test_unchecked_context_rejected(kind):
    ctx = fixture([("response_conflict", "not_available", (A,))])
    item = ctx.catalog.items[0]
    if kind == "missing_detail":
        ctx = ctx.model_copy(update={"details": ()})
    elif kind == "unknown_ref":
        ctx = ctx.model_copy(update={"occurrences": ()})
    elif kind == "authority":
        ctx = ctx.model_copy(update={"finding_created": True})
    elif kind == "duplicate_signal":
        ctx = ctx.model_copy(
            update={"catalog": ctx.catalog.model_copy(update={"items": (item, item)})}
        )
    else:
        ctx = ctx.model_copy(
            update={
                "catalog": ctx.catalog.model_copy(
                    update={"items": (item.model_copy(update={"id": B}),)}
                ),
                "details": (ctx.details[0].model_copy(update={"signal_id": B}),),
            }
        )
    with pytest.raises(HypothesisError, match="^invalid_discovery_context$") as exc:
        discover_review_leads(ctx)
    assert exc.value.__context__ is None


def test_no_io_no_mutation(monkeypatch):
    ctx = fixture([("response_conflict", "not_available", (A,))])
    before = ctx.model_dump()

    def forbidden(*args, **kwargs):
        pytest.fail("unexpected I/O")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr("builtins.open", forbidden)
    assert discover_review_leads(ctx).leads
    assert ctx.model_dump() == before


@pytest.mark.parametrize(
    "kind",
    [
        "wrong_type",
        "extra",
        "list",
        "long_label",
        "object",
        "scope_flag",
        "acceptance_int",
        "invalid_ref",
        "count",
        "stage",
        "missing_fields",
        "stage_limit",
        "bool_counter",
    ],
)
def test_nested_validation_boundary(kind):
    ctx = fixture([("response_conflict", "not_available", (A,))])
    cat = ctx.catalog
    item = cat.items[0]
    if kind == "wrong_type":
        ctx = dict(ctx)
    elif kind == "extra":
        ctx = ctx.model_copy(update={"unexpected": "private-marker"})
    elif kind == "list":
        ctx = ctx.model_copy(update={"details": list(ctx.details)})
    elif kind == "long_label":
        ctx = ctx.model_copy(update={"schema_version": "x" * 65})
    elif kind == "object":
        ctx = ctx.model_copy(update={"schema_version": object()})
    elif kind == "scope_flag":
        ctx = ctx.model_copy(
            update={"catalog": cat.model_copy(update={"dispatch_enabled": 0})}
        )
    elif kind == "acceptance_int":
        ctx = ctx.model_copy(
            update={
                "catalog": cat.model_copy(
                    update={
                        "acceptance": cat.acceptance.model_copy(
                            update={"analyst_accepted": 1}
                        )
                    }
                )
            }
        )
    elif kind == "invalid_ref":
        ctx = ctx.model_copy(
            update={
                "catalog": cat.model_copy(
                    update={
                        "items": (item.model_copy(update={"occurrence_ids": ("bad",)}),)
                    }
                )
            }
        )
    elif kind == "count":
        ctx = ctx.model_copy(
            update={"catalog": cat.model_copy(update={"scoped_exchanges": 0})}
        )
    elif kind == "stage":
        bad = cat.stages[0].model_copy(update={"metrics": (object(),)})
        ctx = ctx.model_copy(
            update={"catalog": cat.model_copy(update={"stages": (bad,)})}
        )
    elif kind == "missing_fields":
        ctx = DiscoveryContext.model_construct()
    elif kind == "stage_limit":
        ctx = ctx.model_copy(
            update={"catalog": cat.model_copy(update={"stages": cat.stages * 2})}
        )
    else:
        ctx = ctx.model_copy(
            update={"catalog": cat.model_copy(update={"omitted_signals": True})}
        )
    with pytest.raises(HypothesisError, match="^invalid_discovery_context$") as exc:
        discover_review_leads(ctx)
    assert exc.value.__context__ is exc.value.__cause__ is None


def test_overlarge_pair_does_not_consume_lead_cap(monkeypatch):
    from srf.analyzers import review_discovery as rd

    ctx = fixture(
        [
            ("response_conflict", "not_available", (A,)),
            ("response_conflict", "not_available", (B,)),
            ("state_transition_hint", "exporter_interval_ordering_candidate", (A, B)),
        ]
    )
    monkeypatch.setattr(rd, "MAX_ANCHORS", 2)
    monkeypatch.setattr(rd, "MAX_LEADS", 2)
    result = discover_review_leads(ctx)
    assert result.oversized_groups == 1
    assert result.omitted_leads == 0
    assert len(result.leads) == 2


def test_missing_detail_marks_input_incomplete():
    ctx = fixture([("identity_relation", "not_available", (A,))])
    result = discover_review_leads(ctx)
    assert result.input_incomplete and result.incomplete and not result.leads


def test_two_conflicting_members_and_exact_related():
    ctx = fixture(
        [
            ("response_conflict", "not_available", (A,)),
            ("response_conflict", "not_available", (B,)),
            ("state_transition_hint", "exporter_interval_ordering_candidate", (A, B)),
            ("workflow_candidate", "not_available", (A, B)),
            ("async_operation_candidate", "not_available", (B, C)),
        ]
    )
    result = discover_review_leads(ctx)
    (pair,) = (x for x in result.leads if x.kind == "state_response_review")
    assert set(pair.anchor_signal_ids) == {x.id for x in ctx.catalog.items[:3]}
    assert pair.related_signal_ids == (ctx.catalog.items[3].id,)


def test_public_api():
    from srf.analyzers import ReviewDiscoveryReport, ReviewLead
    from srf.analyzers import discover_review_leads as public

    result = public(fixture([("response_conflict", "not_available", (A,))]))
    assert public is discover_review_leads
    assert isinstance(result, ReviewDiscoveryReport)
    assert isinstance(result.leads[0], ReviewLead)
