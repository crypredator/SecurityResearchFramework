"""G3b independent exact projection, unknowns and non-loss of references."""

import pytest
from pydantic import ValidationError
from test_identity_authorization import entry
from test_subject_resource_review import setup

from srf.analyzers import _shared_application_analysis as shared
from srf.analyzers import identity_premise_review as pr


def test_same_and_distributed_context_preserve_roles(monkeypatch):
    source, args = setup(
        [
            entry(
                url="https://api.invalid/data?user_id=SAME",
                headers=[{"name": "X-User-ID", "value": "SAME"}],
            ),
            entry(url="https://api.invalid/data?tenant_id=OTHER"),
            entry(
                url="https://api.invalid/data",
                headers=[{"name": "X-Tenant-ID", "value": "OTHER"}],
            ),
            entry(url="https://api.invalid/data?order_id=UNLINKED"),
        ]
    )
    original = shared.analyze_pipeline
    calls = []

    def spy(value):
        calls.append(value)
        return original(value)

    monkeypatch.setattr(shared, "analyze_pipeline", spy)
    report = pr.build_identity_premise_review(source, **args)
    assert calls == [source]
    native = {c.native_relation_id: c for c in report.review.identity.candidates}
    rows = {native[r.candidate_id].relation: r for r in report.candidates}
    same = rows["subject_equals_user_reference"]
    distributed = rows["tenant_equals_tenant_reference"]
    assert same.shared_occurrence_ids == (source.exchanges[0].occurrence_id,)
    assert same.relation_context == "same_occurrence_present"
    assert distributed.shared_occurrence_ids == ()
    assert distributed.relation_context == "distributed_only"
    refs = {r.id: r for r in report.review.application.references.observations}
    assert len(report.references) == len(refs) == 3
    for row in report.references:
        role = refs[row.reference_id].role
        if role == "resource_reference":
            assert (
                row.coverage == "no_retained_relevant_candidate"
                and not row.candidate_ids
            )
        else:
            assert (
                row.coverage == "retained_relevant_candidate"
                and len(row.candidate_ids) == 1
            )
        assert row.identity_binding == row.applicable_policy == "unknown"
    for row in report.candidates:
        assert row.assertion_authenticity == row.identifier_namespace == "unknown"
        assert row.subject_resource_binding == row.applicable_policy == "unknown"
        assert row.state == "REVIEW_ONLY"
    assert not report.semantic_identity_verified and not report.policy_verified
    assert not report.authorization_verified and not report.finding_created
    assert not report.dispatch_enabled
    assert "UNLINKED" not in report.model_dump_json()
    assert report == pr.build_identity_premise_review(source, **args)


def test_extra_native_group_roles_do_not_create_relevant_membership():
    source, args = setup(
        [
            entry(
                url="https://api.invalid/data?user_id=SAME&order_id=SAME",
                headers=[
                    {"name": "X-User-ID", "value": "SAME"},
                    {"name": "X-Resource-Owner-ID", "value": "SAME"},
                ],
            )
        ]
    )
    report = pr.build_identity_premise_review(source, **args)
    native = {c.native_relation_id: c for c in report.review.identity.candidates}
    refs = {r.id: r for r in report.review.application.references.observations}
    for ref in report.references:
        role = refs[ref.reference_id].role
        kinds = {native[c].relation for c in ref.candidate_ids}
        expected = {
            "user_reference": {"subject_equals_user_reference"},
            "resource_reference": {
                "subject_equals_resource_reference",
                "resource_owner_hint_equals_resource_reference",
            },
            "resource_owner_hint": {"resource_owner_hint_equals_resource_reference"},
        }
        assert kinds == expected[role]


def test_scope_omission_does_not_assert_difference():
    source, args = setup(
        [
            entry(
                url="https://api.invalid/data?user_id=SAME",
                headers=[{"name": "X-User-ID", "value": "SAME"}],
            ),
            entry(url="https://other.invalid/data?user_id=SAME"),
        ]
    )
    report = pr.build_identity_premise_review(source, **args)
    assert report.incomplete and not report.candidates
    (ref,) = report.references
    assert ref.coverage == "no_retained_relevant_candidate"
    assert ref.identity_binding == "unknown"
    assert source.exchanges[1].occurrence_id not in report.model_dump_json()


def test_model_rejects_changed_projection():
    source, args = setup(
        [
            entry(
                url="https://api.invalid/data?user_id=SAME",
                headers=[{"name": "X-User-ID", "value": "SAME"}],
            )
        ]
    )
    report = pr.build_identity_premise_review(source, **args)
    first = report.candidates[0]
    for changes in (
        {"candidates": ()},
        {"references": ()},
        {"incomplete": not report.incomplete},
        {"policy_verified": True},
        {"dispatch_enabled": 0},
        {"candidates": (first.model_copy(update={"shared_occurrence_ids": ()}),)},
    ):
        with pytest.raises(ValidationError):
            pr.IdentityPremiseReview(**(dict(report) | changes))


def test_empty_and_offline(monkeypatch):
    source, args = setup([entry()])

    def forbidden(*a, **kw):
        pytest.fail("unexpected network")

    monkeypatch.setattr("socket.socket", forbidden)
    monkeypatch.setattr("socket.getaddrinfo", forbidden)
    report = pr.build_identity_premise_review(source, **args)
    assert not report.candidates and not report.references


def test_public_api():
    from srf.analyzers import IdentityPremiseReview, build_identity_premise_review

    assert IdentityPremiseReview is pr.IdentityPremiseReview
    assert build_identity_premise_review is pr.build_identity_premise_review
