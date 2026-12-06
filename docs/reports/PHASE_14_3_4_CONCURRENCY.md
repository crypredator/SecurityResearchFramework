# PHASE 14.3.4 - Concurrency MVP subset

Date: 2026-12-06

Status: independent local verification passed for the bounded non-temporal subset; user authorized publication. This is not full Stage D or full master-contract acceptance.

## Scope and implementation

Published baseline: 772bb320d8ef7a14563edc8d2b2fd4339026c37b. The pre-existing local Clock Provenance prototype and 32 MiB HAR default are retained. The public analyzer implements only conflicting_transition, with one typed profile, a declared exclusive pair of enum states, integer epoch/base version, observed resource/tenant/origin and a response-side authoritative projection guard. One Foundation owning run is used. Twelve source-linked operand references support each candidate. Candidate identity is receipt-independent. No backend commit, chronological, race or vulnerability-confirmation claim; temporal_relation is always unknown.

Codex implemented the initial subset; 12 targeted tests passed. Independent review found that an unknown third member could be skipped and that Stage D extra work was not reserved against aggregate limits.

Corrections:
- Positively check membership completeness before evaluation, reusing the accepted Stage C membership helper. The isolated upstream unknown_interval exception does not establish temporal order.
- Unknown relevant scope taints the whole profile; known missing/refuted operands suppress the affected group. Unknown pair scope rolls back the group's results. On comparison/publication exhaustion, discard pending results rather than publish an incompletely reviewed group.
- Preflight the input/event/request limits and reserve the additional Stage D visits, bytes, output and diagnostic slots before Foundation dispatch. Check the trusted run's configuration and reservation against the preflight. Existing shared comparison/evidence/operand meters remain in effect. Reservation bytes and slots are declared operation allowances, not measured CPU/RSS guarantees.
- Report indeterminate/partial rather than treating missing coverage as a negative observation. No upstream or Core/HAR contract change.

## Verification

Codex baseline: 1226 full tests passed before corrections. Final local regression: 1239 passed in 16.23 s, including 25 Concurrency tests (13 added by independent review). Prior 1214 tests retained.

Regression additions: missing tenant/resource/outcome/epoch/base-version/authority in a third observation; ambiguous locator; exact exhaustion of upstream work/visits/output/diagnostic ceilings (assert Foundation is not invoked); publication exhaustion after an initially eligible pair; event limit before dispatch. Existing positive/negative, privacy, stability and projection-refutation tests retained.

PASS: full pytest -q -p no:cacheprovider; Ruff check; Ruff formatting on concurrency.py, analyzers/__init__.py, test_concurrency.py; compileall src tests; pip check; git diff --check (existing pyproject LF/CRLF warning only).

## Bounded synthetic smoke benchmark

Local Python 3.12.6, fixture preparation excluded from analysis timing. The small Stage B synthetic helper's timestamp formatting was corrected in the benchmark process only for n >= 10. Normal and tracemalloc runs returned identical results. Peak bytes are Python traced allocation, not process RSS. Single observations, not throughput guarantees.

| Scenario | Exchanges | Fixture ms | Analysis ms | Traced ms | Peak Python bytes | Status | Candidates | Comparisons |
|---|---:|---:|---:|---:|---:|---|---:|---:|
| Small | 2 | 2.24 | 30.36 | 107.73 | 300433 | complete | 1 | 7 |
| Mixed | 8 | 3.74 | 74.78 | 309.99 | 757219 | complete | 4 | 28 |
| Dense | 8 | 3.16 | 68.46 | 299.12 | 834842 | complete | 16 | 214 |
| Mixed | 32 | 9.42 | 249.57 | 1044.29 | 2673584 | complete | 16 | 112 |
| Dense | 32 | 10.17 | 270.76 | 1147.19 | 3554485 | partial (evidence) | 0 | 2343 |
| Limited | 8 | 3.32 | 75.03 | 295.74 | 767606 | partial (comparisons) | 0 | 20 |

The dense and limited cases deliberately abstain at bounded exhaustion. This is a conservative false-negative trade-off; no comprehensive scaling benchmark or field precision/recall claim.

## Deferred functionality

G0 remains open. Actual Burp 0.1.1 export integrity and controlled capture were verified: six expected exchanges, zero pending/orphan/resource skips, all 15 callback pairs disjoint, but wall mapping unstable. Sidecar remains partial and production profile allowlist empty. Ordinary HAR is not common-clock proof. No Clock Provenance integration, no threshold changes, no master contract amendment. Race Condition, TOCTOU and Stale State are deferred. The full Stage D acceptance matrix and master DoD remain unmet.

## Next step

User authorized publication on 2026-12-06. Release documentation records the accepted subset and experimental limitations. Proceed to a bounded Unified Analysis Pipeline design, preserving existing analyzer APIs and fail-closed semantics. No real capture content, key material, credentials or client evidence included in the repository. The commit containing this record identifies the authorized release; verify remote main after push.
