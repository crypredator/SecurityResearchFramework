import pytest
from test_business_invariants import fixture

from srf.analyzers.analysis_foundation import FoundationOptions
from srf.analyzers.concurrency import ConflictProfile, analyze_concurrency


def inspect(*, second=None, origins=None, registration="test", skip=False, **limits):
    first = dict(
        id="7", tenant_id="1", epoch=1, version=2, status="approved", projection=True
    )
    other = first | {"status": "completed"} | (second or {})
    result, requests, policy, profile, n = fixture(
        [first, other],
        origins=origins,
        resources=[first["id"], other["id"]],
        tenants=[first["tenant_id"], other["tenant_id"]],
        registration=registration,
    )
    rule = ConflictProfile(
        resource_ref=n["id"],
        tenant_ref=n["tenant_id"],
        epoch_ref=n["epoch"],
        base_version_ref=n["version"],
        outcome_ref=n["status"],
        authoritative_ref=n["projection"],
        exclusive=("approved", "completed"),
    )
    return analyze_concurrency(
        result,
        requests[:-1] if skip else requests,
        rule=rule,
        profile=profile,
        policy=policy,
        options=FoundationOptions(**limits),
    )


def test_conflict_proofs_privacy_and_stability():
    a = inspect()
    assert a.status == "complete"
    (c,) = a.candidates
    assert (
        len(c.supporting) == 12
        and c.temporal_relation == a.temporal_relation == "unknown"
    )
    assert c.id == inspect(registration="second").candidates[0].id
    assert all(
        v not in a.model_dump_json() for v in ("approved", "completed", "api.invalid")
    )


@pytest.mark.parametrize(
    "kwargs",
    [
        {"second": {"id": "8"}},
        {"second": {"tenant_id": "2"}},
        {"origins": ["a.invalid", "b.invalid"]},
        {"second": {"epoch": 2}},
        {"second": {"version": 3}},
        {"second": {"status": "approved"}},
        {"second": {"projection": False}},
        {"skip": True},
        {"max_operand_attempts": 1},
        {"max_comparisons": 0},
        {"max_evidence": 13},
    ],
)
def test_abstention(kwargs):
    a = inspect(**kwargs)
    assert a.status != "failed" and not a.candidates


def _three_member_case():
    a = dict(
        id="7", tenant_id="1", epoch=1, version=2, status="approved", projection=True
    )
    b = a | {"status": "completed"}
    r, q, p, w, n = fixture([a, b, a])
    rule = ConflictProfile(
        resource_ref=n["id"],
        tenant_ref=n["tenant_id"],
        epoch_ref=n["epoch"],
        base_version_ref=n["version"],
        outcome_ref=n["status"],
        authoritative_ref=n["projection"],
        exclusive=("approved", "completed"),
    )
    return r, q, p, w, n, rule


@pytest.mark.parametrize(
    "role", ["tenant_id", "id", "status", "version", "epoch", "projection"]
)
def test_unknown_third_member(role):
    r, q, p, w, n, rule = _three_member_case()
    third = r.exchanges[2].occurrence_id
    requests = tuple(
        x
        for x in q
        if not (x.locator.occurrence_id == third and x.mapping_ref == n[role])
    )
    a = analyze_concurrency(r, requests, rule=rule, profile=w, policy=p)
    assert a.status == "partial"
    assert a.indeterminate > 0 and not a.candidates
    assert a.temporal_relation == "unknown"


def test_ambiguous_third_member():
    r, q, p, w, n, rule = _three_member_case()
    third = r.exchanges[2].occurrence_id
    x = next(
        x
        for x in q
        if x.locator.occurrence_id == third and x.mapping_ref == n["tenant_id"]
    )
    y = x.model_copy(
        update={"locator": x.locator.model_copy(update={"ordinal": n["id"]})}
    )
    a = analyze_concurrency(r, (*q, y), rule=rule, profile=w, policy=p)
    assert a.status == "partial" and not a.candidates and a.indeterminate


@pytest.mark.parametrize(
    "field", ["work_bytes", "exchange_visits", "output_slots", "diagnostic_slots"]
)
def test_no_extra_aggregate_budget_stops_before_foundation(field, monkeypatch):
    from srf.analyzers import concurrency
    from srf.analyzers._foundation_config import reserve_work, snapshot

    r, q, p, w, _, rule = _three_member_case()
    o = FoundationOptions()
    base = reserve_work(r, snapshot(o, w, p, r.run.options), len(q))
    aggregate = o.aggregate.model_copy(update={"max_" + field: getattr(base, field)})
    options = o.model_copy(update={"aggregate": aggregate})

    def forbidden(*args, **kwargs):
        pytest.fail("Foundation called without Stage D budget")

    monkeypatch.setattr(concurrency, "_own_run", forbidden)
    a = analyze_concurrency(r, q, rule=rule, profile=w, policy=p, options=options)
    assert a.status == "partial" and not a.candidates
    assert a.exhausted == ("aggregate",) and a.diagnostic == "aggregate_limit"


def test_late_publication_exhaustion_suppresses_group():
    r, q, p, w, _, rule = _three_member_case()
    baseline = analyze_concurrency(r, q, rule=rule, profile=w, policy=p)
    assert baseline.status == "complete" and len(baseline.candidates) == 2
    a = analyze_concurrency(
        r,
        q,
        rule=rule,
        profile=w,
        policy=p,
        options=FoundationOptions(max_evidence=len(q) + 12),
    )
    assert a.status == "partial" and not a.candidates
    assert "evidence" in a.exhausted


def test_event_limit_before_foundation(monkeypatch):
    from srf.analyzers import concurrency

    r, q, p, w, _, rule = _three_member_case()

    def forbidden(*args, **kwargs):
        pytest.fail("Foundation called with excessive events")

    monkeypatch.setattr(concurrency, "_own_run", forbidden)
    a = analyze_concurrency(
        r, q, rule=rule, profile=w, policy=p, options=FoundationOptions(max_events=2)
    )
    assert a.status == "partial" and a.exhausted == ("input",)
    assert not a.candidates
