"""Pending independent acceptance; no algorithm import in normal collection."""

from itertools import combinations

import pytest
from test_evidence_dependency_models import context

from srf.analyzers import evidence_dependency as algorithm
from srf.analyzers import evidence_dependency_models as gm


def components(adjacency, removed=None):
    unseen = set(adjacency) - {removed}
    result = []
    while unseen:
        stack = [min(unseen)]
        found = set(stack)
        unseen -= found
        while stack:
            for neighbor in adjacency[stack.pop()] & unseen:
                found.add(neighbor)
                unseen.remove(neighbor)
                stack.append(neighbor)
        result.append(found)
    return result


def oracle(ctx):
    refs = set(ctx.occurrence_ids)
    graph = {r: set() for r in refs}
    for obs in ctx.observations:
        graph[obs.id] = set(obs.occurrence_ids)
        for ref in obs.occurrence_ids:
            graph[ref].add(obs.id)
    groups = components(graph)
    cuts = {v for v in graph if len(components(graph, v)) > len(groups)}
    return tuple(
        sorted(
            (
                gm.DependencyComponent(
                    occurrence_ids=tuple(sorted(group & refs)),
                    observation_ids=tuple(sorted(group - refs)),
                    articulation_occurrences=tuple(sorted(group & refs & cuts)),
                    articulation_observations=tuple(sorted((group - refs) & cuts)),
                )
                for group in groups
            ),
            key=lambda c: c.occurrence_ids[0],
        )
    )


@pytest.mark.parametrize(
    "memberships,count",
    [
        ([], 0),
        ([], 3),
        ([(0,)], 1),
        ([(0,), (0,)], 1),
        ([(0, 1), (1, 2)], 3),
        ([(0, 1), (0, 1)], 2),
        ([(0, 1), (1, 2), (0, 2)], 3),
        ([(0, 1, 2), (2, 3), (4,)], 6),
    ],
)
def test_exact_partition_and_articulations(memberships, count):
    ctx = context(memberships, count)
    report = algorithm.analyze_evidence_dependencies(ctx)
    assert report.context == ctx
    assert report.components == oracle(ctx)
    assert report.membership_count == sum(len(m) for m in memberships)
    assert not report.independent_corroboration_verified
    assert not report.semantic_relationship_verified
    assert not report.evidence_provenance_verified
    assert not report.authorization_verified
    assert not report.finding_created and not report.dispatch_enabled
    assert report == algorithm.analyze_evidence_dependencies(ctx)


def test_small_exhaustive_oracle():
    possible = [(0,), (1,), (2,), (0, 1), (0, 2), (1, 2), (0, 1, 2)]
    for count in range(4):
        for memberships in combinations(possible, count):
            ctx = context(memberships, 3)
            assert algorithm.analyze_evidence_dependencies(ctx).components == oracle(
                ctx
            )


def test_deep_chain_no_recursion():
    ctx = context([(i, i + 1) for i in range(2047)], 2048)
    report = algorithm.analyze_evidence_dependencies(ctx)
    (group,) = report.components
    assert len(group.occurrence_ids) == 2048
    assert len(group.observation_ids) == 2047
    assert group.articulation_occurrences == ctx.occurrence_ids[1:-1]
    assert group.articulation_observations == tuple(o.id for o in ctx.observations)


@pytest.mark.parametrize(
    "kind",
    [
        "wrong_type",
        "list_refs",
        "list_observations",
        "duplicate_refs",
        "unknown_ref",
        "duplicate_observation",
        "bad_kind",
        "bad_digest",
        "extra_field",
        "wrong_bool",
        "bad_acceptance",
        "too_many_refs",
        "oversized_context",
        "wrong_row_type",
    ],
)
def test_invalid_context(kind):
    ctx = context([(0, 1)], 2)
    row = ctx.observations[0]

    def changed(**kw):
        return ctx.model_copy(update={"observations": (row.model_copy(update=kw),)})

    variants = {
        "wrong_type": {},
        "list_refs": ctx.model_copy(
            update={"occurrence_ids": list(ctx.occurrence_ids)}
        ),
        "list_observations": ctx.model_copy(update={"observations": [row]}),
        "duplicate_refs": ctx.model_copy(
            update={"occurrence_ids": (ctx.occurrence_ids[0],) * 2}
        ),
        "unknown_ref": changed(occurrence_ids=("f" * 64,)),
        "duplicate_observation": ctx.model_copy(update={"observations": (row, row)}),
        "bad_kind": changed(kind="PRIVATE_MARKER"),
        "bad_digest": changed(id="PRIVATE_MARKER"),
        "extra_field": changed(extra="PRIVATE_MARKER"),
        "wrong_bool": ctx.model_copy(update={"upstream_incomplete": 1}),
        "bad_acceptance": ctx.model_copy(
            update={
                "acceptance": ctx.acceptance.model_copy(
                    update={"authorization_verified": 0}
                )
            }
        ),
        "too_many_refs": changed(occurrence_ids=(ctx.occurrence_ids[0],) * 257),
        "oversized_context": ctx.model_copy(update={"observations": (row,) * 4097}),
        "wrong_row_type": ctx.model_copy(update={"observations": ({},)}),
    }
    with pytest.raises(
        gm.EvidenceDependencyError, match="^invalid_dependency_context$"
    ) as exc:
        algorithm.analyze_evidence_dependencies(variants[kind])
    assert exc.value.__context__ is None


def test_incomplete_and_offline(monkeypatch):
    ctx = context([(0, 1)], 2).model_copy(update={"upstream_incomplete": True})

    def forbidden(*args, **kwargs):
        pytest.fail("unexpected I/O")

    monkeypatch.setattr("socket.socket", forbidden)
    monkeypatch.setattr("socket.getaddrinfo", forbidden)
    monkeypatch.setattr("builtins.open", forbidden)
    monkeypatch.setattr("subprocess.Popen", forbidden)
    report = algorithm.analyze_evidence_dependencies(ctx)
    assert report.incomplete
    assert report.components == oracle(ctx)


def test_total_membership_limit_rejects_unchecked_context():
    ctx = context([tuple(range(256))] * 128, 256)
    assert sum(len(o.occurrence_ids) for o in ctx.observations) == gm.MAX_MEMBERSHIPS
    extra = gm.DependencyObservation(
        id="f" * 64, kind="native_task", occurrence_ids=(ctx.occurrence_ids[0],)
    )
    invalid = ctx.model_copy(update={"observations": (*ctx.observations, extra)})
    with pytest.raises(
        gm.EvidenceDependencyError, match="^invalid_dependency_context$"
    ):
        algorithm.analyze_evidence_dependencies(invalid)


def test_dense_maximum_memberships():
    ctx = context([tuple(range(256))] * 128, 256)
    report = algorithm.analyze_evidence_dependencies(ctx)
    assert report.membership_count == gm.MAX_MEMBERSHIPS
    (group,) = report.components
    assert group.occurrence_ids == ctx.occurrence_ids
    assert group.observation_ids == tuple(o.id for o in ctx.observations)
    assert not group.articulation_occurrences and not group.articulation_observations
