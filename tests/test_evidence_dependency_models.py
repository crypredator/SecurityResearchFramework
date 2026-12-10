"""Independent tests for graph metadata boundaries."""

import pytest
from pydantic import ValidationError
from test_business_effect_context import capture, prepare

from srf.analyzers import evidence_dependency_models as gm
from srf.core.models import identity


def context(memberships, count):
    refs = tuple(sorted(identity("graph-fixture-occ", i) for i in range(count)))
    observations = tuple(
        sorted(
            (
                gm.DependencyObservation(
                    id=identity("graph-fixture-observation", i),
                    kind=(
                        "native_task",
                        "structural",
                        "business_data",
                        "effect_evaluation",
                    )[i % 4],
                    occurrence_ids=tuple(sorted(refs[j] for j in indices)),
                )
                for i, indices in enumerate(memberships)
            ),
            key=lambda row: row.id,
        )
    )
    return gm.EvidenceDependencyContext(
        acceptance=prepare([capture()]).acceptance,
        occurrence_ids=refs,
        observations=observations,
        upstream_incomplete=False,
    )


def test_valid_report_and_private_metadata():
    ctx = context([(0, 1)], 3)
    a, b, c = ctx.occurrence_ids
    obs = ctx.observations[0].id
    components = (
        gm.DependencyComponent(
            occurrence_ids=(a, b),
            observation_ids=(obs,),
            articulation_occurrences=(),
            articulation_observations=(obs,),
        ),
        gm.DependencyComponent(
            occurrence_ids=(c,),
            observation_ids=(),
            articulation_occurrences=(),
            articulation_observations=(),
        ),
    )
    report = gm.EvidenceDependencyReport(
        context=ctx, components=components, membership_count=2, incomplete=False
    )
    assert not report.independent_corroboration_verified
    assert not report.semantic_relationship_verified
    assert not report.finding_created and not report.dispatch_enabled
    for changes in (
        {"components": components[:1]},
        {"membership_count": 1},
        {"incomplete": True},
        {"authorization_verified": 0},
    ):
        with pytest.raises(ValidationError):
            gm.EvidenceDependencyReport(**(dict(report) | changes))


def test_context_rejects_unknown_duplicate_and_cross_namespace_refs():
    ctx = context([(0, 1)], 2)
    for changes in (
        {"occurrence_ids": ctx.occurrence_ids[:1]},
        {"observations": ctx.observations * 2},
        {"occurrence_ids": tuple(reversed(ctx.occurrence_ids))},
        {
            "occurrence_ids": tuple(
                sorted((*ctx.occurrence_ids, ctx.observations[0].id))
            )
        },
    ):
        with pytest.raises(ValidationError):
            gm.EvidenceDependencyContext(**(dict(ctx) | changes))
    with pytest.raises(ValidationError):
        gm.DependencyObservation(
            id=ctx.observations[0].id,
            kind="native_task",
            occurrence_ids=(ctx.occurrence_ids[0],) * 2,
        )
