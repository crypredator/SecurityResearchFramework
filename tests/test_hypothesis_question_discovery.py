"""Independent oracle; intentionally not collected before Codex implementation."""

from hashlib import sha256
from itertools import product

import pytest

from srf.analyzers import hypothesis_question_models as qm
from srf.analyzers.hypothesis_feature_context import HypothesisFeatureRow
from srf.analyzers.hypothesis_question_discovery import discover_policy_questions
from srf.analyzers.resource_observations import ResourceObservation
from srf.core.models import identity
from srf.knowledge.scope_import import AcceptedScope


def digest(s):
    return sha256(s.encode()).hexdigest()


def acceptance():
    return AcceptedScope(
        **{
            key: digest(key)
            for key in (
                "case_digest",
                "receipt_id",
                "blob_id",
                "snapshot_digest",
                "scope_digest",
            )
        }
    )


def row(
    index=0,
    *,
    roles=(),
    kinds=(),
    method="GET",
    status=200,
    redirect=False,
    representation="available",
    identity_ids=(),
):
    occurrence = digest(f"occurrence{index}")
    request = digest(f"request{index}")
    refs = tuple(
        sorted(
            (
                ResourceObservation(
                    id=digest(f"ref{index}:{i}"),
                    occurrence_id=occurrence,
                    request_message_id=request,
                    native_signal_id=digest(f"signal{index}:{i}"),
                    role=role,
                    source_field="url.query",
                    trust_label="request_parameter_assertion",
                )
                for i, role in enumerate(roles)
            ),
            key=lambda x: x.id,
        )
    )
    graph = tuple(
        sorted(
            (
                qm.GraphMembership(id=digest(f"graph{index}:{i}"), kind=kind)
                for i, kind in enumerate(kinds)
            ),
            key=lambda x: x.id,
        )
    )
    return qm.QuestionFeatureRow(
        transport=HypothesisFeatureRow(
            occurrence_id=occurrence,
            request_message_id=request,
            response_message_id=digest(f"response{index}")
            if status is not None
            else None,
            method=method,
            response_status=status,
            response_class=f"{status // 100}xx" if status is not None else "unknown",
            redirect_observed=redirect,
            representation=representation,
            reference_ids=tuple(r.id for r in refs),
            graph_observation_ids=tuple(g.id for g in graph),
            identity_candidate_ids=tuple(sorted(identity_ids)),
        ),
        graph=graph,
        references=refs,
    )


def context(*rows, incomplete=False):
    return qm.QuestionContext(
        acceptance=acceptance(),
        rows=tuple(sorted(rows, key=lambda x: x.transport.occurrence_id)),
        upstream_incomplete=incomplete,
    )


@pytest.mark.parametrize(
    "role,expected",
    [
        ("user_reference", ("object_policy",)),
        ("resource_reference", ("object_policy",)),
        ("tenant_reference", ("tenant_policy",)),
        ("resource_owner_hint", ()),
    ],
)
def test_role_selection(role, expected):
    r = row(roles=(role,))
    report = discover_policy_questions(context(r))
    (evaluation,) = report.evaluations
    assert tuple(q.kind for q in evaluation.questions) == expected
    assert evaluation.disposition == (
        "review_questions" if expected else "no_supported_anchor"
    )
    for q in evaluation.questions:
        assert q.reference_ids == tuple(x.id for x in r.references)
        assert not q.structural_ids


@pytest.mark.parametrize("kind", ["native_task", "business_data", "effect_evaluation"])
def test_other_inventory_alone_not_an_anchor(kind):
    r = row(kinds=(kind,), identity_ids=(digest("identity"),))
    report = discover_policy_questions(context(r))
    assert report.context.rows == (r,)
    assert report.evaluations[0].disposition == "no_supported_anchor"


def test_exact_deduplication_and_full_anchor_membership():
    r = row(
        roles=(
            "user_reference",
            "resource_reference",
            "user_reference",
            "tenant_reference",
            "tenant_reference",
            "resource_owner_hint",
        ),
        kinds=("structural", "structural", "native_task", "business_data"),
    )
    c = context(r)
    p = discover_policy_questions(c)
    assert p.context == c
    obj, tenant = p.evaluations[0].questions
    assert (obj.kind, tenant.kind) == ("object_policy", "tenant_policy")
    assert obj.reference_ids == tuple(
        x.id for x in r.references if x.role in ("user_reference", "resource_reference")
    )
    assert obj.structural_ids == tuple(g.id for g in r.graph if g.kind == "structural")
    assert tenant.reference_ids == tuple(
        x.id for x in r.references if x.role == "tenant_reference"
    )
    assert not tenant.structural_ids
    a = c.acceptance
    for q in (obj, tenant):
        assert q.id == identity(
            "hypothesis-review-question.h1b.v1",
            a.case_digest,
            a.receipt_id,
            a.blob_id,
            a.snapshot_digest,
            a.scope_digest,
            r.transport.occurrence_id,
            q.kind,
        )
        assert q.state == "REVIEW_ONLY" and q.rule_applicability == "UNKNOWN"
        assert set(q.unverified_premises) == {
            "actual_delivery",
            "applicable_policy",
            "assertion_authenticity",
            "identifier_namespace",
            "resource_identity",
            "subject_entitlement" if q.kind == "object_policy" else "tenant_membership",
        }
        assert set(q.unassessed_alternatives) == {
            "authorized_or_public_delivery",
            "nonprotected_projection",
            "unrelated_identifier",
            "delegated_access" if q.kind == "object_policy" else "shared_tenant_policy",
        }
    assert obj.evidence_gap == "independent_object_policy_context"
    assert tenant.evidence_gap == "independent_tenant_policy_context"
    assert all(
        getattr(p, flag) is False
        for flag in (
            "applicability_verified",
            "authorization_verified",
            "independent_corroboration_verified",
            "evidence_provenance_verified",
            "finding_created",
            "dispatch_enabled",
        )
    )


@pytest.mark.parametrize(
    "method,status,redirect,representation,expected",
    [
        ("GET", None, False, "unknown", "transport_unknown"),
        ("POST", None, True, "unknown", "transport_unknown"),
        ("GET", 403, False, "not_applicable", "unsupported_transport"),
        ("GET", 404, False, "not_applicable", "unsupported_transport"),
        ("GET", 202, False, "not_applicable", "unsupported_transport"),
        ("GET", 200, True, "not_applicable", "unsupported_transport"),
        ("POST", 200, False, "not_applicable", "unsupported_transport"),
        ("GET", 200, False, "unavailable", "representation_unavailable"),
    ],
)
def test_transport_precedence(method, status, redirect, representation, expected):
    r = row(
        roles=("tenant_reference", "user_reference"),
        kinds=("structural",),
        method=method,
        status=status,
        redirect=redirect,
        representation=representation,
    )
    p = discover_policy_questions(context(r, incomplete=True))
    assert p.incomplete and p.evaluations[0].disposition == expected
    assert not p.evaluations[0].questions


def test_independent_occurrences_and_incompleteness():
    c = context(
        row(0, roles=("user_reference",), identity_ids=(digest("same"),)),
        row(1, roles=("user_reference",), identity_ids=(digest("same"),)),
        row(2),
        incomplete=True,
    )
    p = discover_policy_questions(c)
    assert p == discover_policy_questions(c) and p.incomplete
    assert tuple(e.occurrence_id for e in p.evaluations) == tuple(
        r.transport.occurrence_id for r in c.rows
    )
    questions = [q for e in p.evaluations for q in e.questions]
    assert len(questions) == len({q.id for q in questions}) == 2


def test_small_exhaustive_role_presence():
    roles = (
        "user_reference",
        "resource_reference",
        "tenant_reference",
        "resource_owner_hint",
    )
    rows = []
    expected = {}
    for i, bits in enumerate(product((False, True), repeat=5)):
        r = row(
            i,
            roles=tuple(role for role, bit in zip(roles, bits[:4], strict=True) if bit),
            kinds=("structural",) if bits[4] else (),
        )
        rows.append(r)
        expected[r.transport.occurrence_id] = tuple(
            k
            for k, selected in (
                ("object_policy", bits[0] or bits[1] or bits[4]),
                ("tenant_policy", bits[2]),
            )
            if selected
        )
    p = discover_policy_questions(context(*rows))
    assert {
        e.occurrence_id: tuple(q.kind for q in e.questions) for e in p.evaluations
    } == expected


def test_empty_and_maximum_rows():
    assert not discover_policy_questions(context()).evaluations
    c = context(*(row(i, kinds=("structural",)) for i in range(2048)))
    p = discover_policy_questions(c)
    assert len(p.evaluations) == 2048
    assert all(len(e.questions) == 1 for e in p.evaluations)


@pytest.mark.parametrize(
    "mutation",
    [
        "schema",
        "duplicate",
        "scope_flag",
        "bool_status",
        "bad_role",
        "wrong_reference_occurrence",
        "bad_graph_kind",
        "extra_field",
        "list_rows",
        "missing_field",
    ],
)
def test_unchecked_nested_input_rejected(mutation):
    r = row(roles=("user_reference",), kinds=("structural",))
    c = context(r)
    if mutation == "schema":
        c = c.model_copy(update={"schema_version": "wrong"})
    elif mutation == "duplicate":
        c = c.model_copy(update={"rows": (r, r)})
    elif mutation == "scope_flag":
        c = c.model_copy(
            update={
                "acceptance": c.acceptance.model_copy(update={"analyst_accepted": 1})
            }
        )
    elif mutation == "bool_status":
        r = r.model_copy(
            update={
                "transport": r.transport.model_copy(update={"response_status": True})
            }
        )
    elif mutation in ("bad_role", "wrong_reference_occurrence"):
        update = (
            {"role": "unrecognized"}
            if mutation == "bad_role"
            else {"occurrence_id": digest("other")}
        )
        r = r.model_copy(
            update={"references": (r.references[0].model_copy(update=update),)}
        )
    elif mutation == "bad_graph_kind":
        r = r.model_copy(
            update={"graph": (r.graph[0].model_copy(update={"kind": "unknown"}),)}
        )
    elif mutation == "extra_field":
        r = r.model_copy(update={"extra": "PRIVATE"})
    elif mutation == "list_rows":
        c = c.model_copy(update={"rows": [r]})
    else:
        r = qm.QuestionFeatureRow.model_construct(transport=r.transport, graph=r.graph)
    if mutation in (
        "bool_status",
        "bad_role",
        "wrong_reference_occurrence",
        "bad_graph_kind",
        "extra_field",
        "missing_field",
    ):
        c = c.model_copy(update={"rows": (r,)})
    with pytest.raises(
        qm.HypothesisQuestionError, match="^invalid_question_context$"
    ) as exc:
        discover_policy_questions(c)
    assert exc.value.__context__ is None and exc.value.__cause__ is None


def test_offline(monkeypatch):
    def forbidden(*a, **kw):
        pytest.fail("unexpected I/O")

    monkeypatch.setattr("socket.socket", forbidden)
    monkeypatch.setattr("socket.getaddrinfo", forbidden)
    monkeypatch.setattr("subprocess.Popen", forbidden)
    assert discover_policy_questions(
        context(row(roles=("tenant_reference",)))
    ).evaluations
