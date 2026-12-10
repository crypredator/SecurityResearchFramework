"""Independent tests for exact native identity candidate membership."""

import pytest
from pydantic import ValidationError
from test_identity_authorization import entry, imported, jwt
from test_resource_observations import manifest

from srf.analyzers import _shared_application_analysis as shared
from srf.analyzers import identity_relation_projection as ir
from srf.analyzers.application_reconstruction import reconstruct_application
from srf.analyzers.identity_authorization import analyze_identity_authorization
from srf.analyzers.subject_resource_review import build_subject_resource_review
from srf.knowledge import ScopeError, accept_import_scope


def setup(entries):
    source = imported(entries)
    m = manifest()
    return source, dict(
        manifest=m, acceptance=accept_import_scope(m, source, analyst_accepted=True)
    )


def test_exact_membership_and_single_pass(monkeypatch):
    token = jwt({"sub": "PRIVATE_SUBJECT", "tenant": "PRIVATE_TENANT"})
    source, args = setup(
        [
            entry(
                url="https://api.invalid/api/data?user_id=PRIVATE_SUBJECT&tenant_id=PRIVATE_TENANT",
                headers=[{"name": "Authorization", "value": "Bearer " + token}],
            )
        ]
    )
    native = analyze_identity_authorization(source)
    expected = reconstruct_application(source, **args)
    original = shared.analyze_pipeline
    calls = []

    def spy(value):
        calls.append(value)
        return original(value)

    monkeypatch.setattr(shared, "analyze_pipeline", spy)
    report = build_subject_resource_review(source, **args)
    assert calls == [source] and report.application == expected
    assert {c.relation for c in report.identity.candidates} == {
        "subject_equals_user_reference",
        "tenant_equals_tenant_reference",
    }
    signals = {s.id: s for s in native.signals}
    relations = {r.id: r for r in native.candidate_relations}
    for c in report.identity.candidates:
        assert (
            tuple(m.native_signal_id for m in c.members)
            == relations[c.native_relation_id].member_signal_ids
        )
        for m in c.members:
            s = signals[m.native_signal_id]
            assert (
                m.occurrence_id,
                m.request_message_id,
                m.role,
                m.source_field,
                m.trust_label,
                m.value_type,
            ) == (
                s.occurrence_id,
                s.message_id,
                s.semantic_role,
                s.source_field,
                s.trust_label,
                s.value_type,
            )
        assert c.state == "REVIEW_ONLY" and len(c.open_questions) == 4
    assert not report.identity.subject_identity_verified
    assert (
        not report.identity.ownership_verified
        and not report.identity.authorization_verified
    )
    assert not report.identity.finding_created and not report.identity.dispatch_enabled
    assert (
        not report.identity.evidence_provenance_verified
        and not report.identity.source_scope_isolated
    )
    out = report.model_dump_json() + repr(report)
    for marker in (token, "PRIVATE_SUBJECT", "PRIVATE_TENANT", "api.invalid"):
        assert marker not in out


def test_nonmatching_and_denied_not_authorization():
    token = jwt({"sub": "different"})
    source, args = setup(
        [
            entry(
                url="https://api.invalid/users/123",
                status=403,
                headers=[{"name": "Authorization", "value": "Bearer " + token}],
            )
        ]
    )
    report = build_subject_resource_review(source, **args)
    assert not report.identity.candidates
    assert not report.identity.authorization_verified


def test_scope_gap_and_partial_import():
    token = jwt({"sub": "SAME"})
    e = entry(
        url="https://api.invalid/data?user_id=SAME",
        headers=[{"name": "Authorization", "value": "Bearer " + token}],
    )
    missing = entry(url="https://api.invalid/other")
    del missing["response"]
    source, args = setup([e, missing, entry(url="https://other.invalid/users/456")])
    report = build_subject_resource_review(source, **args)
    assert report.incomplete and report.identity.excluded_exchanges == 1
    assert not report.identity.import_complete
    assert source.exchanges[2].occurrence_id not in report.model_dump_json()


def test_exclude_full_native_group():
    source, args = setup(
        [
            entry(
                url="https://api.invalid/data?user_id=SAME",
                headers=[{"name": "X-User-ID", "value": "SAME"}],
            ),
            entry(url="https://other.invalid/data?user_id=SAME"),
        ]
    )
    native = analyze_identity_authorization(source)
    (candidate,) = native.candidate_relations
    assert len(candidate.member_signal_ids) == 3
    report = build_subject_resource_review(source, **args)
    assert not report.identity.candidates
    assert report.identity.excluded_count == 1
    assert report.identity.unresolved_count == 0
    assert report.incomplete
    assert source.exchanges[1].occurrence_id not in report.model_dump_json()


def test_binding_and_accounting_rejection():
    source, args = setup(
        [
            entry(
                url="https://api.invalid/data?user_id=SAME",
                headers=[{"name": "X-User-ID", "value": "SAME"}],
            )
        ]
    )
    report = build_subject_resource_review(source, **args)
    c = report.identity.candidates[0]
    for changes in (
        {"native_count": 0},
        {"ownership_verified": True},
        {"dispatch_enabled": 0},
        {"candidates": (c, c)},
        {"incomplete": not report.identity.incomplete},
    ):
        with pytest.raises(ValidationError):
            ir.ScopedIdentityRelations(**(dict(report.identity) | changes))
    member = c.members[0].model_copy(update={"request_message_id": "f" * 64})
    altered = c.model_copy(update={"members": (member,) + c.members[1:]})
    identity = report.identity.model_copy(update={"candidates": (altered,)})
    with pytest.raises(ValidationError):
        type(report)(**(dict(report) | {"identity": identity}))


def test_scope_rejected_before_native(monkeypatch):
    source, args = setup([entry()])
    args["manifest"] = args["manifest"].model_copy(update={"program": "different"})

    def forbidden(*a, **kw):
        pytest.fail("unaccepted scope")

    monkeypatch.setattr(shared, "analyze_pipeline", forbidden)
    with pytest.raises(ScopeError):
        build_subject_resource_review(source, **args)


@pytest.mark.parametrize(
    "limit", ["MAX_CANDIDATES", "MAX_TOTAL_MEMBERS", "MAX_MEMBERS"]
)
def test_candidate_limits_do_not_truncate_members(monkeypatch, limit):
    source, args = setup(
        [
            entry(
                url="https://api.invalid/data?user_id=SAME",
                headers=[{"name": "X-User-ID", "value": "SAME"}],
            )
        ]
    )
    monkeypatch.setattr(ir, limit, 1 if limit != "MAX_CANDIDATES" else 0)
    report = build_subject_resource_review(source, **args)
    assert report.identity.native_count == 1
    assert report.identity.omitted_count == 1
    assert not report.identity.candidates and report.incomplete


def test_offline_and_public_api(monkeypatch):
    from srf.analyzers import build_subject_resource_review as public

    source, args = setup([entry()])

    def forbidden(*a, **kw):
        pytest.fail("unexpected network")

    monkeypatch.setattr("socket.socket", forbidden)
    monkeypatch.setattr("socket.getaddrinfo", forbidden)
    assert public(source, **args) == build_subject_resource_review(source, **args)


def test_resource_and_owner_hint_candidates():
    source, args = setup(
        [
            entry(
                url="https://api.invalid/data?order_id=SAME",
                headers=[
                    {"name": "X-User-ID", "value": "SAME"},
                    {"name": "X-Resource-Owner-ID", "value": "SAME"},
                ],
            )
        ]
    )
    report = build_subject_resource_review(source, **args)
    assert {c.relation for c in report.identity.candidates} == {
        "subject_equals_resource_reference",
        "resource_owner_hint_equals_resource_reference",
    }
    assert all(len(c.members) == 3 for c in report.identity.candidates)
    assert not report.identity.ownership_verified


@pytest.mark.parametrize(
    "kind", ["receipt", "duplicate", "missing_group", "missing_signal", "wrong_message"]
)
def test_defensive_native_projection(monkeypatch, kind):
    source, args = setup(
        [
            entry(
                url="https://api.invalid/data?user_id=SAME",
                headers=[{"name": "X-User-ID", "value": "SAME"}],
            )
        ]
    )
    original = shared._project_identity_relations

    def spy(scope, pipeline):
        stage = next(s for s in pipeline.stages if s.name == "identity")
        native = stage.native
        changes = {}
        if kind == "receipt":
            changes["source_receipt_id"] = "f" * 64
        elif kind == "duplicate":
            changes["signals"] = native.signals + (native.signals[0],)
        elif kind == "missing_group":
            changes["equality_groups"] = ()
        elif kind == "missing_signal":
            changes["signals"] = native.signals[1:]
        else:
            changes["signals"] = (
                native.signals[0].model_copy(update={"message_id": "f" * 64}),
            ) + native.signals[1:]
        native = native.model_copy(update=changes)
        stages = tuple(
            s.model_copy(update={"native": native}) if s.name == "identity" else s
            for s in pipeline.stages
        )
        return original(scope, pipeline.model_copy(update={"stages": stages}))

    monkeypatch.setattr(shared, "_project_identity_relations", spy)
    if kind in ("receipt", "duplicate"):
        with pytest.raises(ir.IdentityProjectionError):
            build_subject_resource_review(source, **args)
    else:
        report = build_subject_resource_review(source, **args)
        assert not report.identity.candidates and report.identity.unresolved_count == 1
        assert report.incomplete
