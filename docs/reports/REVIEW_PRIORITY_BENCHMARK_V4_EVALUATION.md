# Review Priority Benchmark V4 evaluation

Date: 2026-12-10
Published baseline: c448ecc68f274434bbb872f5300d9083cd5c05d7
Frozen corpus: scripts/priority_holdout_v4.json
SHA-256 before evaluation:
367e4c032aba3e47b8443e8a0f299dd39bf27868d9db8cf725c4e49febf0463e

## Scope and reproducibility

ChatGPT authored six synthetic HARs, 72 physical exchanges, 24 modeled
policy violations, 36 benign and 12 unknown. This is a new frozen
diagnostic constructed with knowledge of B2b; not external, blind,
representative, real backend execution or verified policy. Budgets fixed
in the corpus before evaluation. Actual public B2a and B2b APIs called
on the same import/scope for each budget. Oracle excluded from HAR;
offline socket/DNS guard, source membership, equal analysis, equal
budget, prefix, deferred conservation and no mutation checked.
See docs/specs/REVIEW_PRIORITY_BENCHMARK_V4_PROTOCOL.md.

## Results

Nine existing review occurrences, 53 optional candidates; all six
upstream reports incomplete. 62 occurrences retained for review or
inventory; ten unmarked upstream (one modeled violation, eight benign,
one unknown). No recovery of upstream omissions claimed.

| Budget per HAR | Workload | Deferred | B2a violations | B2b violations | B2a pairs | B2b pairs | B2a targets | B2b targets | B2a categories | B2b categories |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 0 | 9 | 53 | 2 | 2 | 6 | 6 | 5 | 5 | 6 | 6 |
| 1 | 15 | 47 | 3 | 5 | 12 | 12 | 11 | 11 | 9 | 12 |
| 2 | 21 | 41 | 7 | 6 | 16 | 17 | 15 | 16 | 12 | 17 |
| 4 | 33 | 29 | 9 | 11 | 21 | 26 | 19 | 24 | 15 | 21 |
| 8 | 56 | 6 | 21 | 21 | 31 | 32 | 28 | 28 | 21 | 21 |
| 512 | 62 | 0 | 23 | 23 | 33 | 33 | 29 | 29 | 21 | 21 |

Counts of distinct targets, target/category pairs and categories
are summed per HAR and limited to marked occurrences with a retained
B1 category. Review recall denominators include all 24 violation
labels. At budget 4, B2a 9/24 (37.5%) and B2b 11/24 (45.83%);
B2a marked 18 benign + 6 unknown, B2b 17 benign + 5 unknown.
Deferred modeled violations: 14 vs 12. B2b gained 5 pairs and 5
targets at the same physical workload. At budget 2, B2b lost one
modeled violation despite better diversity. At budget 1 both have
equal target/pair counts but B2b covers more categories. At full
budget results are identical; upstream one modeled violation remains
unmarked. No inferred vulnerability confirmation or precision.

### Per-HAR budget 4

| HAR | Workload each | Violation B2a/B2b | Pairs B2a/B2b |
|---|---:|---:|---:|
| retail | 6 | 2/3 | 4/5 |
| manufacturing | 6 | 1/0 | 3/5 |
| planning | 6 | 1/2 | 5/6 |
| archive | 4 | 1/1 | 1/1 |
| logistics | 5 | 2/3 | 5/5 |
| education | 6 | 2/2 | 3/4 |

Manufacturing clusters four modeled violations in one repeated target;
diversity can defer useful repeated occurrences in favor of benign
new groups. Archive has one homogeneous cohort and identical selection.
No consistent recall superiority; retain B2b as opt-in review diversity
heuristic, not risk ordering or default suppression. No tuning to V4.
Future external benchmark should include independent labels, capture
group splits, multiple workloads and additional baseline orders.
Do not equate physical occurrence counts with analyst time.

## Tool use and local changes

Remote Desktop Commander: local edits, benchmark and tests. GitHub
plugin: independently verified remote main SHA matches local HEAD.
No external scan or documentation lookup was necessary; no Codex.
Five new files: corpus, runner, five tests, protocol, evaluation report.
No production analyzer changes, active requests, real HAR, new
dependencies or external transfer. No commit/push without permission.


## Technical acceptance

Five new independent tests; combined benchmark suite 23 passed in 10.65 s.
Full regression 3108 passed, 0 failed, 0 skipped in 54.02 s.
Ruff, scoped format (two new Python files), compileall, pip check and
git diff --check passed. GUI regression passed; no manual GUI review.
V4 local benchmark accepted. B2b efficacy limited to demonstrated
context diversity on this diagnostic. Next Business Effect Discovery
contract, preserving observation versus actual backend effect boundary.
Independent representative evaluation, GUI integration, authorized
security audit and publication remain pending.
