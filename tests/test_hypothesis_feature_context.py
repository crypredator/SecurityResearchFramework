"""Independent tests for source-bound H1a transport and memberships."""

import pytest
from pydantic import ValidationError
from test_business_effect_context import capture, setup
from test_identity_authorization import entry
from test_subject_resource_review import setup as identity_setup

from srf.analyzers import _shared_application_analysis as shared
from srf.analyzers import hypothesis_feature_context as hf
from srf.knowledge import ScopeError


def test_exact_transport_and_membership(monkeypatch):
    source, args = identity_setup(
        [
            entry(
                url="https://api.invalid/api/data?user_id=SAME",
                headers=[{"name": "X-User-ID", "value": "SAME"}],
            ),
            entry(url="https://api.invalid/api/data?order_id=UNLINKED"),
            entry(url="https://api.invalid/api/data?tenant_id=OTHER", status=403),
        ]
    )
    original = shared.analyze_pipeline
    calls = []

    def spy(value):
        calls.append(value)
        return original(value)

    monkeypatch.setattr(shared, "analyze_pipeline", spy)
    before = source.case.model_dump()
    result = hf.prepare_hypothesis_features(source, **args)
    assert calls == [source]
    app = result.review.review.application
    assert len(result.rows) == 3
    for row in result.rows:
        exchange = next(
            e for e in source.exchanges if e.occurrence_id == row.occurrence_id
        )
        req, resp = exchange.messages
        assert (
            row.request_message_id,
            row.response_message_id,
            row.response_status,
        ) == (req.core.id, resp.core.id, resp.status)
        assert row.graph_observation_ids == tuple(
            sorted(
                o.id
                for o in app.graph.context.observations
                if row.occurrence_id in o.occurrence_ids
            )
        )
        assert row.reference_ids == tuple(
            sorted(
                r.id
                for r in app.references.observations
                if r.occurrence_id == row.occurrence_id
            )
        )
        expected = set()
        for candidate in result.review.candidates:
            native = next(
                c
                for c in result.review.review.identity.candidates
                if c.native_relation_id == candidate.candidate_id
            )
            if any(
                m.occurrence_id == row.occurrence_id
                and m.native_signal_id
                in (candidate.left_signal_ids + candidate.right_signal_ids)
                for m in native.members
            ):
                expected.add(candidate.candidate_id)
        assert row.identity_candidate_ids == tuple(sorted(expected))
    assert source.case.model_dump() == before
    assert not result.finding_created and not result.authorization_verified
    assert (
        not result.semantic_applicability_verified
        and not result.evidence_provenance_verified
    )
    assert not result.dispatch_enabled
    output = result.model_dump_json() + repr(result)
    for marker in ("SAME", "UNLINKED", "api.invalid", "/api/data"):
        assert marker not in output


@pytest.mark.parametrize(
    "body,status,method,expected",
    [
        ('{"PRIVATE":"VALUE"}', 200, "GET", "available"),
        ("[]", 200, "GET", "available"),
        ("42", 200, "GET", "unavailable"),
        ('{"id":1,"id":2}', 200, "GET", "unavailable"),
        ("{broken", 200, "GET", "unavailable"),
        ('{"id":1}', 403, "GET", "not_applicable"),
        ('{"id":1}', 404, "GET", "not_applicable"),
        ('{"id":1}', 201, "POST", "not_applicable"),
        ('{"id":1}', 200, "PATCH", "not_applicable"),
    ],
)
def test_representation_gate(body, status, method, expected):
    source, args = setup([capture(body=body, status=status, method=method)])
    (row,) = hf.prepare_hypothesis_features(source, **args).rows
    assert row.response_status == status
    assert row.response_class == f"{status // 100}xx"
    assert row.representation == expected


def test_missing_response_and_excluded_scope():
    missing = capture(second=2)
    del missing["response"]
    source, args = setup(
        [capture(second=1), missing, capture(second=3, host="outside.invalid")]
    )
    result = hf.prepare_hypothesis_features(source, **args)
    rows = {r.occurrence_id: r for r in result.rows}
    row = rows[source.exchanges[1].occurrence_id]
    assert row.response_message_id is None and row.response_status is None
    assert row.response_class == row.representation == "unknown"
    assert source.exchanges[2].occurrence_id not in rows
    assert result.incomplete


def test_parser_budget(monkeypatch):
    source, args = setup([capture(second=1), capture(second=2)])
    monkeypatch.setattr(
        hf, "_OPTIONS", hf._OPTIONS.model_copy(update={"max_total_json_bytes": 1})
    )
    result = hf.prepare_hypothesis_features(source, **args)
    assert all(r.representation == "unavailable" for r in result.rows)
    assert result.incomplete


def test_model_rejects_bad_projection():
    source, args = setup([capture("/api/data?user_id=ONE")])
    result = hf.prepare_hypothesis_features(source, **args)
    row = result.rows[0]
    for changes in (
        {"rows": ()},
        {"dispatch_enabled": 0},
        {"incomplete": not result.incomplete},
        {"rows": (row.model_copy(update={"reference_ids": ("f" * 64,)}),)},
        {"rows": (row.model_copy(update={"request_message_id": "f" * 64}),)},
    ):
        with pytest.raises(ValidationError):
            hf.HypothesisFeatureContext(**(dict(result) | changes))
    with pytest.raises(ValidationError):
        hf.HypothesisFeatureRow(**(dict(row) | {"response_class": "4xx"}))


def test_scope_and_offline(monkeypatch):
    source, args = setup([capture()])

    def forbidden(*a, **kw):
        pytest.fail("unexpected network")

    monkeypatch.setattr("socket.socket", forbidden)
    monkeypatch.setattr("socket.getaddrinfo", forbidden)
    assert hf.prepare_hypothesis_features(
        source, **args
    ) == hf.prepare_hypothesis_features(source, **args)
    args["manifest"] = args["manifest"].model_copy(update={"program": "different"})
    monkeypatch.setattr(shared, "analyze_pipeline", forbidden)
    with pytest.raises(ScopeError):
        hf.prepare_hypothesis_features(source, **args)


def test_redirect_with_200_is_not_eligible():
    source, args = setup([capture(redirect="https://example.invalid/api/next")])
    (row,) = hf.prepare_hypothesis_features(source, **args).rows
    assert row.redirect_observed and row.response_status == 200
    assert row.representation == "not_applicable"


def test_cross_import_review_rejected(monkeypatch):
    source, args = setup([capture()])
    other, other_args = setup([capture("/api/other")])
    wrong = hf.build_identity_premise_review(other, **other_args)
    monkeypatch.setattr(hf, "build_identity_premise_review", lambda *a, **kw: wrong)
    with pytest.raises(hf.HypothesisFeatureError, match="^invalid_feature_binding$"):
        hf.prepare_hypothesis_features(source, **args)


def test_public_api():
    from srf.analyzers import HypothesisFeatureContext, prepare_hypothesis_features

    assert HypothesisFeatureContext is hf.HypothesisFeatureContext
    assert prepare_hypothesis_features is hf.prepare_hypothesis_features
