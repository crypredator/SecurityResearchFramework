"""Synthetic C2 scope, request-equivalence and clock premises."""

import json

import pytest
from test_coverage_sources import imported
from test_idempotency_profiles import profile_fixture
from test_sensitive_data import entry
from test_source_coverage import MARKER

from srf.analyzers._idempotency_attempts import compare_retry, prepare_attempt
from srf.analyzers._idempotency_profiles import prepare_profile
from srf.analyzers._invariant_rules import build_index
from srf.analyzers.analysis_foundation import FoundationOptions, _own_run
from srf.analyzers.source_coverage import CoverageRequest, SourceLocator


def attempt_fixture(
    *,
    attempt="attempt-one",
    key="repeat-safe",
    quantity=2,
    window="window-one",
    start=1000,
    admission=1010,
    clock="clock-one",
    echo=None,
    authority=True,
    effect="effect-one",
    terminal="completed",
    canonical=True,
    reversed=False,
    count=2,
    complete=True,
    method="PATCH",
    url="https://api.invalid/tenants/1/orders/7",
    resource="7",
    tenant="1",
    status=200,
):
    req = {"quantity": quantity, "attempt_id": attempt}
    resp = {
        "id": resource,
        "tenant_id": tenant,
        "effect_id": effect,
        "effect_attempt_id": attempt if echo is None else echo,
        "window_id": window,
        "window_start": start,
        "admission_tick": admission,
        "clock_id": clock,
        "final_status": terminal,
        "authoritative": authority,
        "canonical": canonical,
        "reversed": reversed,
        "effect_count": count,
        "window_complete": complete,
    }
    headers = [] if key is None else [{"name": "Idempotency-Key", "value": key}]
    raw = entry(
        url=url,
        request_headers=headers,
        request_body=json.dumps(req),
        request_mime="application/json",
        response_body=json.dumps(resp),
        response_status=status,
    )
    raw["request"]["method"] = method
    return raw, req, resp, headers


def capture_fixture(attempts, *, profile=None, registration=None):
    p, w, policy = profile_fixture()
    if profile is not None:
        p = profile
    if registration is None:
        result = imported([item[0] for item in attempts])
    else:
        from srf.integrations.http.models import ImportOptions

        result = imported(
            [item[0] for item in attempts], ImportOptions(registration_key=registration)
        )
    requests = []
    for row, (_, req, resp, headers) in zip(result.exchanges, attempts, strict=True):
        for i, mapping in enumerate(policy.mappings):
            if mapping.kind == "request_header":
                names = [h["name"] for h in headers]
            elif mapping.kind == "request_json_member":
                names = list(req)
            else:
                names = list(resp)
            if mapping.name not in names:
                continue
            slot = int(mapping.kind.startswith("response"))
            requests.append(
                CoverageRequest(
                    mapping_ref=i,
                    usage=mapping.usage,
                    locator=SourceLocator(
                        occurrence_id=row.occurrence_id,
                        message_id=row.messages[slot].core.id,
                        direction="response" if slot else "request",
                        slot=slot,
                        kind=mapping.kind,
                        ordinal=names.index(mapping.name),
                    ),
                )
            )
    return result, tuple(requests), p, w, policy


def own(c, options=None):
    result, requests, p, w, policy = c
    _, workflow, privacy, _ = prepare_profile(p, w, policy)
    return _own_run(
        result,
        requests,
        options=options or FoundationOptions(),
        profile=workflow,
        policy=privacy,
    )


def assessments(run, p):
    assert run.bundle is not None, run.analysis().diagnostics
    index = build_index(run)
    return tuple(prepare_attempt(run, p, index, o) for o in run.events)


def pair(c, options=None):
    with own(c, options) as run:
        a, b = assessments(run, c[2])
        assert a.attempt is not None and b.attempt is not None, (a.reason, b.reason)
        return compare_retry(run, a.attempt, b.attempt)


def test_positive_retry_premises_and_owned_source_binding():
    c = capture_fixture(
        [
            attempt_fixture(),
            attempt_fixture(attempt="attempt-two", effect="effect-two", admission=1020),
        ]
    )
    with own(c) as run:
        assert run.analysis().summary.resolved == len(c[1])
        a, b = assessments(run, c[2])
        assert a.decision == b.decision == "ready"
        assert a.attempt.occurrence_id != b.attempt.occurrence_id
        assert compare_retry(run, a.attempt, b.attempt) == (
            "compatible",
            "compatible_retry",
        )
        assert "repeat-safe" not in repr(a.attempt)
        assert "attempt-one" not in run.analysis().model_dump_json()
    assert run.closed and not run.values


@pytest.mark.parametrize(
    "changes,expected",
    [
        ({"key": "other-safe"}, ("not_applicable", "different_key")),
        ({"quantity": 3}, ("not_applicable", "different_request_semantics")),
        ({"window": "window-two"}, ("not_applicable", "different_window")),
        ({"start": 999}, ("indeterminate", "unknown_window")),
        ({"clock": "clock-two"}, ("indeterminate", "unknown_clock")),
        ({"admission": 2000}, ("not_applicable", "outside_window")),
    ],
)
def test_retry_pair_compatibility(changes, expected):
    c = capture_fixture(
        [
            attempt_fixture(),
            attempt_fixture(
                **({"attempt": "attempt-two", "admission": 1020} | changes)
            ),
        ]
    )
    assert pair(c) == expected


def test_repeated_same_attempt_not_two_attempts():
    c = capture_fixture([attempt_fixture(), attempt_fixture(admission=1020)])
    assert pair(c) == ("indeterminate", "attempt_not_distinct")


@pytest.mark.parametrize(
    "changes,reason",
    [
        ({"method": "PUT"}, "different_method"),
        ({"url": "https://api.invalid/orders/7"}, "different_route"),
        ({"url": "https://api.invalid/tenants/1/orders"}, "different_route"),
        (
            {"url": "https://api.invalid/tenants/1/orders/7?action=confirm"},
            "unknown_route",
        ),
        ({"url": "https://api.invalid/tenants/1/orders/7/confirm"}, "unknown_route"),
        ({"url": "https://api.invalid/tenants/2/orders/7"}, "unknown_scope"),
        ({"key": None}, "key_unavailable"),
        ({"key": MARKER}, "key_unavailable"),
        ({"echo": "different-attempt"}, "request_effect_link_unknown"),
        ({"authority": False}, "authority_unknown"),
        ({"admission": 2000}, "outside_window"),
    ],
)
def test_attempt_premise_abstention(changes, reason):
    c = capture_fixture([attempt_fixture(**changes)])
    with own(c) as run:
        value = assessments(run, c[2])[0]
        assert value.reason == reason
        assert value.decision != "ready"


@pytest.mark.parametrize(
    "pchanges",
    [
        {"ttl_ms": None},
        {"start_uncertainty_ms": 1, "admission_uncertainty_ms": 10},
    ],
)
def test_unknown_or_boundary_uncertain_window(pchanges):
    p, _, _ = profile_fixture()
    c = capture_fixture([attempt_fixture()], profile=p.model_copy(update=pchanges))
    with own(c) as run:
        value = assessments(run, c[2])[0]
        assert value.decision == "indeterminate"
        assert value.reason == "unknown_window"


@pytest.mark.parametrize(
    "changes",
    [
        {"url": "https://other.invalid/tenants/1/orders/7"},
        {"url": "https://api.invalid/tenants/2/orders/7", "tenant": "2"},
        {"url": "https://api.invalid/tenants/1/orders/8", "resource": "8"},
    ],
)
def test_distinct_native_scopes_not_merged(changes):
    c = capture_fixture(
        [attempt_fixture(), attempt_fixture(**({"attempt": "attempt-two"} | changes))]
    )
    assert pair(c) == ("indeterminate", "unknown_scope")


def test_missing_scope_or_state_coverage_cannot_prepare_attempt():
    c = capture_fixture([attempt_fixture()])
    for ref, reason in (
        (1, "unknown_scope"),
        (4, "missing_operand"),
        (8, "missing_operand"),
    ):
        subset = (c[0], tuple(r for r in c[1] if r.mapping_ref != ref), *c[2:])
        with own(subset) as run:
            assert assessments(run, c[2])[0].reason == reason


def test_retry_comparisons_share_foundation_budget():
    c = capture_fixture([attempt_fixture(), attempt_fixture(attempt="attempt-two")])
    with own(c, FoundationOptions(max_comparisons=6)) as run:
        a, b = assessments(run, c[2])
        assert a.decision == b.decision == "ready"
        assert compare_retry(run, a.attempt, b.attempt) == (
            "indeterminate",
            "comparison_limit",
        )
        assert run.analysis().summary.comparisons == 6
        assert "comparisons" in run.analysis().summary.exhausted
