"""Independent tests for exact application metadata composition."""

import pytest
from pydantic import ValidationError
from test_business_effect_context import capture, setup
from test_evidence_dependency_review import fixture

from srf.analyzers import _shared_application_analysis as shared
from srf.analyzers import application_reconstruction as ar
from srf.analyzers.resource_observations import collect_resource_observations
from srf.knowledge import ScopeError


def test_exact_targets_operations_and_reference_binding():
    source, args = setup(
        [
            capture(
                "/api/widgets/37?tenant_id=ONE", '{"id":37,"state":"draft"}', second=1
            ),
            capture(
                "/api/widgets/37?tenant_id=ONE",
                '{"success":true}',
                second=2,
                method="PATCH",
            ),
            capture(
                "/api/widgets/37?tenant_id=ONE", '{"id":37,"state":"done"}', second=3
            ),
            capture(
                "/api/widgets/37?tenant_id=TWO", '{"id":37,"state":"done"}', second=4
            ),
            capture("/api/help", '{"state":"public"}', second=5),
        ]
    )
    before = source.case.model_dump()
    result = ar.reconstruct_application(source, **args)
    rows = {r.occurrence_id: r for r in result.rows}
    a, b, c, d, e = (rows[x.occurrence_id] for x in source.exchanges)
    assert a.target_group_id == b.target_group_id == c.target_group_id
    assert a.target_group_id == min(r.occurrence_id for r in (a, b, c))
    assert (
        a.operation_group_id
        == c.operation_group_id
        == min(a.occurrence_id, c.occurrence_id)
    )
    assert b.operation_group_id == b.occurrence_id
    assert d.target_group_id == d.occurrence_id and e.target_group_id == e.occurrence_id
    assert result.target_count == 3 and result.operation_count == 4
    assert len(result.references.observations) > 0
    assert any(o.role == "tenant_reference" for o in result.references.observations)
    for o in result.references.observations:
        assert rows[o.occurrence_id].request_message_id == o.request_message_id
    assert source.case.model_dump() == before
    assert result == ar.reconstruct_application(source, **args)
    output = result.model_dump_json() + repr(result)
    for marker in ("/api/widgets", "tenant_id=ONE", "tenant_id=TWO"):
        assert marker not in output
    assert (
        not result.resource_identity_verified and not result.subject_identity_verified
    )
    assert not result.policy_verified and not result.authorization_verified
    assert not result.evidence_provenance_verified and not result.finding_created
    assert not result.dispatch_enabled


def test_excluded_target_not_in_projection():
    source, args = setup([capture(second=1), capture(second=2, host="outside.invalid")])
    result = ar.reconstruct_application(source, **args)
    assert result.incomplete and len(result.rows) == 1
    assert result.rows[0].occurrence_id == source.exchanges[0].occurrence_id
    assert result.references.excluded_exchanges == 1


def test_distinct_exact_urls_not_merged():
    source, args = setup(
        [
            capture("/api/data?a=1&b=2", second=1),
            capture("/api/data?b=2&a=1", second=2),
            capture("/api/data?a=1&b=2", second=3),
        ]
    )
    result = ar.reconstruct_application(source, **args)
    assert result.target_count == result.operation_count == 2


def test_cross_import_binding_rejected(monkeypatch):
    source, args = fixture()
    other, other_args = setup([capture()])
    wrong = collect_resource_observations(other, **other_args)
    monkeypatch.setattr(
        shared, "_project_resource_observations", lambda *a, **kw: wrong
    )
    with pytest.raises(
        ar.ApplicationReconstructionError, match="^invalid_application_binding$"
    ):
        ar.reconstruct_application(source, **args)


def test_scope_rejected_before_analyzers(monkeypatch):
    source, args = fixture()
    args["manifest"] = args["manifest"].model_copy(update={"program": "different"})

    def forbidden(*a, **kw):
        pytest.fail("unaccepted scope reached analyzer")

    monkeypatch.setattr(shared, "analyze_pipeline", forbidden)
    with pytest.raises(ScopeError):
        ar.reconstruct_application(source, **args)


def test_model_accounting_and_authority():
    source, args = fixture()
    report = ar.reconstruct_application(source, **args)
    first = report.rows[0]
    for changes in (
        {"rows": report.rows[:-1]},
        {"target_count": 0},
        {"operation_count": 0},
        {"incomplete": not report.incomplete},
        {"policy_verified": True},
        {"dispatch_enabled": 0},
        {
            "rows": (first.model_copy(update={"target_group_id": "f" * 64}),)
            + report.rows[1:]
        },
    ):
        with pytest.raises(ValidationError):
            ar.ApplicationReconstruction(**(dict(report) | changes))


def test_offline(monkeypatch):
    source, args = fixture()

    def forbidden(*a, **kw):
        pytest.fail("unexpected network")

    monkeypatch.setattr("socket.socket", forbidden)
    monkeypatch.setattr("socket.getaddrinfo", forbidden)
    assert ar.reconstruct_application(source, **args).rows


def test_public_api():
    from srf.analyzers import ApplicationReconstruction, reconstruct_application

    assert ApplicationReconstruction is ar.ApplicationReconstruction
    assert reconstruct_application is ar.reconstruct_application
