# PHASE 16.9A - Passive native signal catalog

Date: 2026-12-10
Status: accepted standalone offline adapter.

## Contract

Public API: collect_passive_signals(source: ImportResult, *, manifest:
ScopeManifest, acceptance: AcceptedScope) -> PassiveCatalog.

Recompute scope from the exact supplied import and accepted manifest before
calling the existing baseline pipeline. Project existing native response
failure/conflict, identity relation, sensitive response pattern, resource
identity, state transition, workflow and async operation records. Each row
is REVIEW_ONLY and carries a native record identifier and canonical sorted
unique occurrence IDs. Its identity includes receipt, scope snapshot and
manifest digest, native stage/kind/ID and occurrence IDs. A native ID is
not necessarily a core Evidence ID. The catalog is not a new detector or
rule execution engine. No vulnerability, confidence or severity is assigned.

Missing/unknown reference, truncated workflow or more than 256 projected
references excludes a row and increments unresolved_signals. Any projected
occurrence outside IN_SCOPE excludes a row and increments
scope_excluded_signals. Exact duplicate row identities are coalesced.
At most 2000 unique rows are returned, in native traversal order; excess
eligible rows increment omitted_signals. Order is deterministic for the
same baseline output, not a priority ranking. Pipeline status and stage
status/diagnostic are retained without full-capture stage metrics. Failed or
skipped stages produce no rows. Partial stages and imports are visible.

## Trust boundary

The baseline analyzes the entire supplied local capture; this is output
reference filtering, not source-level scope isolation. source_scope_isolated
is always false. A projected occurrence set is not proof of all transitive
native dependencies. Scope acceptance is caller-declared and does not
authenticate program authorization. Source bytes and semantic assertion
truth are not verified by this adapter. Scope snapshot does not commit
every normalized body field. IDs are local linkage identifiers, not signed
attestations or guaranteed anonymization. No native rule dispatch, finding
creation, active requests, severity or new detection claim. Existing
analyzers remain unchanged. No GUI/pipeline enforcement is introduced.

Next: define a bounded hypothesis contract with explicit reviewed rule
applicability, source dependencies, missing predicates, contradictory evidence
and alternative explanations. Keep hypotheses separate from native signals
and findings; use Codex only for the genuinely complex main algorithm, not
routine preparation. Benchmark labelled controls before claims of accuracy.
Existing semantic provenance and GUI integration work remain open.
