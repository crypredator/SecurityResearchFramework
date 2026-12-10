"""Review-only seed acceptance with synthetic native signals."""

import socket
import subprocess

import pytest
from pydantic import ValidationError
from test_passive_catalog import collect, manifest
from test_semantic_response import entry, imported

from srf.analyzers import hypothesis_seed as hs
from srf.analyzers.hypothesis_models import HypothesisError, HypothesisSelection
from srf.knowledge import RuleRegistry, ScopeError, accept_import_scope

READ = "I01.owner-only-read.v1"
PAIR = "business.idempotency-records.v1"


def source(methods=("GET",)):
    records = []
    for method in methods:
        record = entry('{"success":false}')
        record["request"]["method"] = method
        records.append(record)
    return imported(records)


def selection(src, rule=READ, registry=None):
    registry = registry or RuleRegistry()
    record = registry.latest(rule)
    return HypothesisSelection(
        rule_id=rule,
        revision=record.descriptor.revision,
        descriptor_digest=record.digest,
        signal_ids=tuple(
            item.id
            for item in collect(src).items
            if item.kind == "response_failure_signal"
        ),
    )


def prepare(src, selected=None, registry=None, scope=None):
    scope = scope or manifest()
    return hs.prepare_hypothesis_seed(
        src,
        manifest=scope,
        acceptance=accept_import_scope(scope, src, analyst_accepted=True),
        registry=registry or RuleRegistry(),
        selection=selected or selection(src),
    )


def test_shape_match_is_not_semantic_applicability_or_proof():
    src = source()
    plan = prepare(src)
    descriptor = RuleRegistry().latest(READ).descriptor
    assert plan.shape_blockers == ()
    assert plan.assessment == "UNASSESSED"
    assert plan.missing_requirements == descriptor.requirements
    assert plan.unassessed_alternatives == descriptor.alternatives
    assert plan.post_readiness_gates == descriptor.post_readiness_gates
    assert len(plan.occurrence_ids) == 1
    for name in (
        "semantic_applicability_verified",
        "contradictions_assessed",
        "authorization_verified",
        "evidence_provenance_verified",
        "finding_created",
        "dispatch_enabled",
    ):
        assert getattr(plan, name) is False
    assert "example.invalid" not in plan.model_dump_json()
    assert prepare(src) == plan


@pytest.mark.parametrize(
    "methods,rule,expected",
    [
        (("POST",), READ, ("METHOD_MISMATCH",)),
        (("GET", "GET"), READ, ("EXCHANGE_COUNT_MISMATCH",)),
        (("POST", "GET"), READ, ("EXCHANGE_COUNT_MISMATCH", "METHOD_MISMATCH")),
        (("PATCH", "PATCH"), PAIR, ()),
        (("PATCH",), PAIR, ("EXCHANGE_COUNT_MISMATCH",)),
    ],
)
def test_exact_method_and_exchange_count(methods, rule, expected):
    src = source(methods)
    plan = prepare(src, selection(src, rule))
    assert plan.shape_blockers == expected
    assert plan.assessment == "UNASSESSED"
    assert plan.missing_requirements


def test_duplicate_occurrence_not_counted_as_two():
    record = entry('{"success":false,"password":"synthetic-private-value"}')
    record["request"]["method"] = "GET"
    src = imported([record])
    sel = selection(src)
    ids = tuple(item.id for item in collect(src).items)
    assert len(ids) >= 2
    plan = prepare(src, HypothesisSelection(**(dict(sel) | {"signal_ids": ids})))
    assert plan.shape_blockers == ()
    assert len(plan.occurrence_ids) == 1


@pytest.mark.parametrize(
    "updates",
    [
        {"descriptor_digest": "0" * 64},
        {"revision": 1},
        {"rule_id": "unreviewed.rule"},
    ],
)
def test_untrusted_rule_rejected_before_pipeline(monkeypatch, updates):
    src = source()
    sel = selection(src).model_copy(update=updates)

    def forbidden(*args, **kwargs):
        pytest.fail("untrusted rule dispatched")

    monkeypatch.setattr(hs, "collect_passive_signals", forbidden)
    with pytest.raises(HypothesisError, match="^untrusted_rule$"):
        prepare(src, sel)


def test_tampered_registry_record_is_rejected():
    src = source()
    registry = RuleRegistry()
    record = registry.latest(READ)
    registry._records[(READ, record.descriptor.revision)] = record.model_copy(
        update={"dispatch_enabled": True}
    )
    with pytest.raises(HypothesisError, match="^untrusted_rule$"):
        prepare(src, selection(src), registry)


@pytest.mark.parametrize(
    "updates",
    [
        {"signal_ids": ()},
        {"signal_ids": ("a" * 64,) * 2},
        {"signal_ids": ["a" * 64]},
        {"signal_ids": ("bad",)},
        {"revision": True},
        {"extra": "private-marker"},
    ],
)
def test_construct_bypass_selection_rejected(updates):
    src = source()
    sel = selection(src).model_copy(update=updates)
    with pytest.raises(HypothesisError, match="^invalid_selection$") as exc:
        prepare(src, sel)
    assert exc.value.__context__ is None


def test_unknown_signal_and_cross_import_not_admitted():
    src = source()
    sel = selection(src)
    with pytest.raises(HypothesisError, match="^signal_not_available$"):
        prepare(src, sel.model_copy(update={"signal_ids": ("a" * 64,)}))
    with pytest.raises(HypothesisError, match="^signal_not_available$"):
        prepare(source(), sel)


def test_excluded_signal_not_admitted():
    src = source()
    with pytest.raises(HypothesisError, match="^signal_not_available$"):
        prepare(src, selection(src), scope=manifest(host="other.invalid"))


def test_scope_acceptance_recomputed():
    src = source()
    m = manifest()
    a = accept_import_scope(m, src, analyst_accepted=True)
    with pytest.raises(ScopeError, match="^scope_not_accepted$"):
        hs.prepare_hypothesis_seed(
            src,
            manifest=manifest(host="other.invalid"),
            acceptance=a,
            registry=RuleRegistry(),
            selection=selection(src),
        )


def test_catalog_incomplete_when_capture_partial():
    r = entry('{"success":false}')
    r["request"]["method"] = "GET"
    src = imported([r, None])
    plan = prepare(src)
    assert not plan.import_complete
    assert plan.catalog_incomplete


def test_reference_limit(monkeypatch):
    src = source(("PATCH", "PATCH"))
    monkeypatch.setattr(hs, "MAX_OCCURRENCES", 1)
    with pytest.raises(HypothesisError, match="^reference_limit$"):
        prepare(src, selection(src, PAIR))


def test_no_io_no_mutation_and_public_exports(monkeypatch):
    from srf.analyzers import HypothesisSeed, prepare_hypothesis_seed

    src = source()
    selected = selection(src)
    before = src.case.model_dump()

    def forbidden(*args, **kwargs):
        pytest.fail("unexpected I/O")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr("builtins.open", forbidden)
    assert isinstance(prepare(src, selected), HypothesisSeed)
    assert prepare_hypothesis_seed is hs.prepare_hypothesis_seed
    assert src.case.model_dump() == before


def test_selection_rejects_duplicate_ids():
    with pytest.raises(ValidationError):
        HypothesisSelection(
            rule_id=READ,
            revision=2,
            descriptor_digest="a" * 64,
            signal_ids=("b" * 64, "b" * 64),
        )


def test_invalid_registry_type_rejected():
    src = source()
    sel = selection(src)
    m = manifest()
    with pytest.raises(HypothesisError, match="^untrusted_rule$"):
        hs.prepare_hypothesis_seed(
            src,
            manifest=m,
            acceptance=accept_import_scope(m, src, analyst_accepted=True),
            registry={},
            selection=sel,
        )


def test_corrupt_registry_lookup_fails_closed():
    src = source()
    registry = RuleRegistry()
    registry._records = None
    with pytest.raises(HypothesisError, match="^untrusted_rule$") as exc:
        prepare(src, selection(src), registry)
    assert exc.value.__context__ is None


@pytest.mark.parametrize(
    "updates",
    [
        {"occurrence_ids": ("a" * 64, "a" * 64)},
        {"shape_blockers": ("METHOD_MISMATCH", "METHOD_MISMATCH")},
        {"missing_requirements": ("authorized_scope", "authorized_scope")},
        {"semantic_applicability_verified": True},
        {"dispatch_enabled": 0},
        {"source_scope_isolated": True},
    ],
)
def test_seed_model_rejects_noncanonical_data_or_authority(updates):
    plan = prepare(source())
    with pytest.raises(ValidationError):
        type(plan)(**(dict(plan) | updates))


def test_catalog_is_partial_when_any_exchange_is_excluded():
    good = entry('{"success":false}')
    good["request"]["method"] = "GET"
    other = entry('{"success":false}')
    other["request"]["url"] = "https://other.invalid/private"
    src = imported([good, other])
    plan = prepare(src)
    assert plan.import_complete
    assert plan.catalog_incomplete
    assert len(plan.occurrence_ids) == 1
    assert plan.source_scope_isolated is False
