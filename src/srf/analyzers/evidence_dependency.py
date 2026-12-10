"""Iterative exact incidence graph analysis; no semantic inference."""

from typing import get_args

from srf.knowledge.scope_import import AcceptedScope

from .evidence_dependency_models import (
    MAX_MEMBERSHIPS,
    MAX_OBSERVATIONS,
    MAX_OCCURRENCES,
    MAX_REFS,
    DependencyComponent,
    DependencyObservation,
    EvidenceDependencyContext,
    EvidenceDependencyError,
    EvidenceDependencyReport,
    Kind,
)


def _fields(model, cls):
    if type(model) is not cls or model.model_extra is not None:
        raise ValueError
    fields = model.__dict__
    if (
        len(fields) != len(cls.model_fields)
        or any(type(key) is not str for key in fields)
        or fields.keys() != cls.model_fields.keys()
    ):
        raise ValueError
    return fields


def _digest(value):
    if type(value) is not str or len(value) != 64:
        raise ValueError


def _refs(values, maximum, minimum=0):
    if type(values) is not tuple or not minimum <= len(values) <= maximum:
        raise ValueError
    for value in values:
        _digest(value)


def _checked_context(context):
    try:
        fields = _fields(context, EvidenceDependencyContext)
        if (
            type(context.schema_version) is not str
            or context.schema_version != "evidence-dependency-context.v1"
            or type(context.upstream_incomplete) is not bool
        ):
            raise ValueError
        _refs(context.occurrence_ids, MAX_OCCURRENCES)
        if (
            type(context.observations) is not tuple
            or len(context.observations) > MAX_OBSERVATIONS
        ):
            raise ValueError
        scope = _fields(context.acceptance, AcceptedScope)
        for key in (
            "case_digest",
            "receipt_id",
            "blob_id",
            "snapshot_digest",
            "scope_digest",
        ):
            _digest(scope[key])
        if (
            scope["analyst_accepted"] is not True
            or scope["authorization_verified"] is not False
        ):
            raise ValueError
        count = 0
        # Validate all sizes and exact types before reconstructing nested rows.
        for observation in context.observations:
            row = _fields(observation, DependencyObservation)
            _digest(row["id"])
            if type(row["kind"]) is not str or row["kind"] not in get_args(Kind):
                raise ValueError
            _refs(row["occurrence_ids"], MAX_REFS, 1)
            count += len(row["occurrence_ids"])
            if count > MAX_MEMBERSHIPS:
                raise ValueError
        return EvidenceDependencyContext(
            **(
                fields
                | {
                    "acceptance": AcceptedScope(**scope),
                    "observations": tuple(
                        DependencyObservation(**r.__dict__)
                        for r in context.observations
                    ),
                }
            )
        )
    except (ValueError, TypeError, KeyError, AttributeError, OverflowError):
        pass
    raise EvidenceDependencyError("invalid_dependency_context")


def _components(graph, occurrences):
    discovered = {}
    low = {}
    result = []
    for root in occurrences:
        if root in discovered:
            continue
        discovered[root] = low[root] = len(discovered)
        parents = {root: None}
        children = {root: 0}
        members = {root}
        cuts = set()
        stack = [(root, iter(graph[root]))]
        while stack:
            vertex, neighbors = stack[-1]
            neighbor = next(neighbors, None)
            if neighbor is not None:
                if neighbor not in discovered:
                    parents[neighbor] = vertex
                    children[vertex] += 1
                    children[neighbor] = 0
                    discovered[neighbor] = low[neighbor] = len(discovered)
                    members.add(neighbor)
                    stack.append((neighbor, iter(graph[neighbor])))
                elif neighbor != parents[vertex]:
                    low[vertex] = min(low[vertex], discovered[neighbor])
                continue
            stack.pop()
            parent = parents[vertex]
            if parent is None:
                if children[vertex] > 1:
                    cuts.add(vertex)
            else:
                low[parent] = min(low[parent], low[vertex])
                if parents[parent] is not None and low[vertex] >= discovered[parent]:
                    cuts.add(parent)
        # Every component contains an occurrence.
        refs = {v for v in members if v in occurrences}
        observations = members - refs
        result.append(
            DependencyComponent(
                occurrence_ids=tuple(sorted(refs)),
                observation_ids=tuple(sorted(observations)),
                articulation_occurrences=tuple(sorted(cuts & refs)),
                articulation_observations=tuple(sorted(cuts & observations)),
            )
        )
    return tuple(sorted(result, key=lambda group: group.occurrence_ids[0]))


def analyze_evidence_dependencies(
    context: EvidenceDependencyContext,
) -> EvidenceDependencyReport:
    """Preserve exact incidence and report structural cut vertices."""
    context = _checked_context(context)
    occurrences = dict.fromkeys(context.occurrence_ids)
    graph = {ref: [] for ref in occurrences}
    for observation in context.observations:
        graph[observation.id] = list(observation.occurrence_ids)
        for ref in observation.occurrence_ids:
            graph[ref].append(observation.id)
    return EvidenceDependencyReport(
        context=context,
        components=_components(graph, occurrences),
        membership_count=sum(len(o.occurrence_ids) for o in context.observations),
        incomplete=context.upstream_incomplete,
    )
