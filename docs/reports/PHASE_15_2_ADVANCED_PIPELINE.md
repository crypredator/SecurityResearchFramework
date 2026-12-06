# PHASE 15.2 - Profile-driven Advanced Analysis Pipeline

Date: 2026-12-06. Baseline: af3c47a721d517f8915121e123df1cbaee0c6217.

Status: local technical acceptance checks passed, authorized by user for publication. Not an independent review of the assistant-authored corrections.

## Implementation and review

Codex added typed explicit source-bound configuration, sequential opt-in advanced stages, native local results excluded from serialization, closed numeric stage summaries and combined analyze_research orchestration. Initial full regression: 1274 passed in 15.74 s, including 13 new targeted cases. Codex supplied more tests than requested by the implementation-only task; no earlier tests changed.

Commander review reproduced a bypass of the caller's baseline input/configuration gate by advanced dispatch, and invalid-import summaries retaining complete import status. Both corrected. The combined run now propagates baseline preflight refusal to all advanced stages before dispatch, while preserving native-stage failure isolation on valid input. Invalid source shapes/status/summary produce a safe failed import summary. Manifest checks also require matching import limits, Foundation options and tenant policy. Concurrency checks require exactly twelve role-bound proofs across two distinct occurrences, matching configured mapping refs, request usage, response locator and canonical message membership; duplicate roles, truncated proof groups and non-unknown temporal claims are rejected. Foundation summary exhaustion is included in budget diagnostics. These checks do not re-evaluate analyzer semantics or independently prove backend behavior.

Existing public analyzer contracts, baseline pipeline and CLI are unchanged. Each configured stage uses its existing public API and own Foundation run and budgets. No automatic profile inference, precomputed trusted bundles, shared aggregate CPU/RSS guarantee, temporal expansion or network I/O. Advanced configuration remains typed local Python API; default native stage profile limits remain one invariant and one idempotency profile per run.

## Verification

Final full regression: 1289 passed in 15.42 s, including 28 targeted Advanced Pipeline tests (13 Codex + 15 review); 1261 prior tests retained. Ruff check, scoped formatting, compileall, pip check and git diff check passed. The CRLF normalization warning is not a diff-check failure. New tests include global exchange/normalized-input/configuration refusal, invalid import metadata/shape/status, manifest configuration mismatch, truncated/duplicate/incorrect role/temporal evidence, native budget abstention and offline profile-driven execution with network socket/DNS forbidden.

## Synthetic combined research smoke checks

Each scenario used one synthetic ImportResult, an explicit source-bound configuration, baseline, standalone Foundation and the named domain analyzer. Two executions returned identical serialized safe summaries. Elapsed times are single local observations excluding fixture construction, not comprehensive benchmarks.

| Configured domain stage | Exchanges | Coverage requests | Baseline | Foundation | Domain status | Candidates | Research status | Elapsed ms |
|---|---:|---:|---|---|---|---:|---|---:|
| Business Invariants | 1 | 3 | complete | complete | complete | 1 | complete | 34.48 |
| Idempotency | 2 | 34 | partial | partial | partial | 1 | partial | 121.41 |
| Concurrency MVP | 2 | 12 | complete | complete | complete | 1 | complete | 61.20 |

The Idempotency result retains one native candidate with its partial status, not a complete analysis claim. All counts describe candidate/evidence records, not confirmed vulnerabilities. Real captures were not assigned invented advanced profiles or business semantics.

## Next step

Publication authorized on 2026-12-06; release documentation updated. Publish only source, synthetic tests and sanitized documentation, then verify remote main. Next separately scope PHASE 16 Desktop GUI. GUI must expose baseline/advanced status and evidence, preserve local-only native results, avoid raw-data export by default, and provide an explicit analyst profile configuration workflow before advanced analysis is usable interactively. No new clock work. The original review did not commit/push; the commit containing this report identifies the authorized release.
