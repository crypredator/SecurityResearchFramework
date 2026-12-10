# Business Data Benchmark V3 evaluation

Date: 2026-12-10
Published baseline: c448ecc68f274434bbb872f5300d9083cd5c05d7
Status: local diagnostic benchmark accepted; B1 default integration deferred.

GitHub plugin independently read the main branch SHA and matched local
HEAD. Remote Desktop Commander performed local work and tests.
No cloud security scan or external source-code transfer was performed.

Frozen corpus scripts/business_data_holdout_v3.json:
SHA-256 af3e57f3d5a3d4ddf416350f6224b975fd47dd773943d5cf0733510d78a58b9f
Four physical synthetic captures, 32 exchanges, 11 modeled violations,
16 benign, five unknown. New but deliberately designed with knowledge
of B1, not blind, external, representative or actual backend truth.
See docs/specs/BUSINESS_DATA_BENCHMARK_V3_PROTOCOL.md.

## Results

Baseline: 1/11 violations marked, 0 benign, 0 unknown, 1/32 workload.
Prior union (baseline + A2): 3/11 violations, 2/16 benign, 0/5 unknown,
5/32 workload; review recall 27.27%, labelled review yield 60%.
B1 alone and combined union: 7/11 violations, 8/16 benign, 4/5 unknown,
19/32 workload; review recall 63.64%, labelled yield 46.67%.
Overlap: 5 both, 0 prior-only, 14 B1-only, 13 neither. Incremental
coverage: four violations, six benign, four unknown. Workload increases
15.63% -> 59.38%; recall increases by 36.36 percentage points.
No claim of confirmed vulnerabilities, actual classifier precision or
measured human review time. Physical occurrence coverage only.

Single-category oracle: monetary 3/4 exact (3 emitted), quantity 5/6
(5 emitted), lifecycle 5/5 (5 emitted), temporal 5/6 (6 emitted).
Total 18/21 exact, 19 emitted. Misleading non-date strings receive
temporal classification; consistent with lexical contract but a
limitation for semantic meaning. Four unmarked violation cases:
restricted-margin (unsupported names), nested-stock (nested fields),
mixed-private (multiple categories; abstention), private-alias
(unsupported temporal aliases). B1 accounting: 30 assessed, 19 matched,
9 no-match, 2 ambiguous, 1 unassessed, 1 unsupported, 0 omitted.
No authority promotion or case mutation. B1 remains standalone;
union was computed only in the benchmark.

## Acceptance

Five new independent tests verify oracle isolation, frozen hash,
line-ending equivalence, union/category accounting and repeatability.
Combined benchmark suite: 18 passed in 2.36 s.
Full regression: 3044 passed, 0 failed, 0 skipped in 37.42 s.
Ruff, scoped format (two Python files), compileall, pip check and
git diff --check passed. GUI regression passed in this run; no manual
visual inspection. No production analyzer changes, dependency changes,
real HAR, external target requests, or Codex work. V1/V2 preserved.
No commit/push without explicit AGENTS.md permission.

## Next gate

Do not enable B1 by default in Review Queue or GUI on this evidence.
Design Contextual Correlation B2 to separate field-shape inventory
from review priority, retain multiple compatible categories without
treating them as contradictions, consider bounded and validated value
shapes, and deduplicate by exact occurrence/evidence membership.
No inferred privacy, ownership or authorization based on field names.
Predeclare workload and coverage metrics; evaluate new frozen controls
rather than optimizing exclusively against seen V3. More complex
algorithm may require Codex after a separate technical contract.
External representative evaluation and release readiness remain open.
