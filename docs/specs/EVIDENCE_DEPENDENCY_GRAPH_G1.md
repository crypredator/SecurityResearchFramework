# G1 - evidence dependency graph: exact incidence and articulation

Date: 2026-12-10
Published base: c448ecc68f274434bbb872f5300d9083cd5c05d7
Status: models and pending acceptance prepared; algorithm assigned to Codex.
Parallel preparation only: C2 Benchmark V5 remains pending.

## Objective

Unify exact occurrence membership across existing native review tasks,
A2 structural observations, B1 business data and C2 effect evaluations.
Expose connected review components and single-vertex dependencies
without multiplying evidence strength. Existing evidence provenance,
reasoning and scope engines are not replaced. This graph is an offline
metadata incidence graph, not an inferred application/security policy
graph or proof of independent corroboration. A future adapter will bind
fresh analysis reports to actual scoped source occurrences. No input
adapter, GUI, prioritization, or hypothesis generation in G1.

## Ownership and API

Codex creates ONLY src/srf/analyzers/evidence_dependency.py, with
analyze_evidence_dependencies(context: EvidenceDependencyContext)
-> EvidenceDependencyReport. Use evidence_dependency_models.py.
ChatGPT owns all models, adapter, tests, integration, documentation,
acceptance and publication. Preserve all existing local changes.
No tests execution/writing, format/lint, dependencies, networking,
real research files, active testing, staging, commit or push by Codex.

## Defensive validation

Check exact EvidenceDependencyContext, DependencyObservation and
AcceptedScope types and exact declared field sets (no missing/extra).
Check tuple types and caps before iteration: occurrence_ids <=2048,
observations <=4096, each nonempty occurrence_ids <=256, total
memberships <=32768 (running cap before reconstructing rows).
Require exact str length 64 for all digests, exact str closed kind
and schema_version, exact bool upstream_incomplete; acceptance five
digest fields, analyst_accepted exactly True, authorization_verified
exactly False. Reconstruct nested rows, acceptance and context from
actual validated fields, applying model validators. No arbitrary
object equality or unbounded serialization. Reject invalid contexts
with EvidenceDependencyError("invalid_dependency_context"), raised
after except with no retained exception context and no input data.
Validation is not raw-source verification.

## Graph and algorithm

Undirected simple bipartite graph: one vertex for each occurrence ID,
one vertex for each observation ID; model requires disjoint namespaces.
One edge per exact supplied membership. No extra edges by URL, field,
method, category, timestamps, kind or transitive identity. Include
isolated occurrence vertices. Every observation has at least one edge.
Find connected components and articulation vertices of the full
undirected graph. Articulation definition: removing that vertex and
incident edges strictly increases number of connected components
relative to the full original graph (including isolated vertices
remaining after removal). Single isolated vertex and two-vertex
single-edge component have no articulation. Preserve observation
vertices even when incident edges are removed in the mathematical
definition; do not silently discard them. Compute via iterative
DFS low-link/Tarjan (explicit stack; no recursion), handling root
child count and non-root low[child] >= discovery[parent] separately.
Do not enumerate all pairs, materialize cliques or recompute graph
components per removed vertex. O(V+E) graph traversal and memory,
plus canonical sorting and bounded model validation. A chain of 4095
vertices must not hit Python recursion limit.

## Canonical output

For each component, emit DependencyComponent containing sorted unique
occurrence_ids, observation_ids, articulation_occurrences and
articulation_observations. Components sorted by smallest occurrence ID.
Every input vertex appears in exactly one component. Empty context
returns empty components. No truncation. membership_count exact edge
count. Return freshly validated context; incomplete exactly equal to
upstream_incomplete. All authority flags false. Connected paths are
dependency paths, not transitive semantic evidence, causal relations,
resource equivalence or risk/confidence. Articulation is a structural
property, not a proof of an unreliable source. Report validators check
partition and membership, not complete graph connectivity or cut
correctness; independent tests verify those.

## Acceptance

ChatGPT prepared tests/test_evidence_dependency_models.py and
tests/acceptance_evidence_dependency.py (pending, not auto-collected).
Independent brute vertex-removal oracle on small graphs, exhaustive
small subsets, isolates, cycles, duplicate membership sets with distinct
observation IDs, 4095-vertex chain, invalid unchecked models, edge cap,
offline operation and completeness. Codex may read but not write/run.
After delivery ChatGPT will review real source, run acceptance,
integrate fresh-source adapter and test membership across C1/C2,
A2/B1/native tasks. No claim of detection gain or completed V5.


## Implementation decision and integration

The user asked to reassess whether Codex was necessary. G1 is a
standard deterministic graph algorithm, not complex security inference;
ChatGPT implemented it directly. The earlier Codex assignment is
superseded, not executed. The AGENTS.md requirement for complex
security detection/correlation/reasoning remains applicable to future
stages. The independent small-graph removal oracle was kept unchanged.
The acceptance module is now tests/test_evidence_dependency.py.

Fresh-source API: build_evidence_dependency_review(source, *, manifest,
acceptance), and prepare_evidence_dependency_context with the same
arguments. One fresh B2a zero-budget inventory and one C2 analysis
are composed after scope classification. Common acceptance and exact
occurrence membership are checked. Include all in-scope occurrences,
including isolated vertices; native task exact references, A2/B1
singleton references, C2 resolved triple or abstained operation alone.
Retain distinct observation IDs. An abstained evaluation is an inventory
record, not evidence of an effect. All kinds express membership only,
not positive evidence, contradiction or independent corroboration.
The graph preserves the combined upstream incompleteness status.
No URLs, state values, raw messages, GUI, findings, dispatch or proof
promotion. Low-level metadata graph construction cannot authenticate
caller-constructed input or output. The public builder checks the
returned context binding. No dependency, storage or active testing.
V5 remains pending; subsequent application/authorization graph and
semantic reasoning require separate contracts and validation.
