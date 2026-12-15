# H9 business invariant discovery — local acceptance

Date: 2026-12-11. Published base 924aab57a237a583261c999a4a7013497aea40aa.
Alpha remains NO-GO. Local implementation, no publication.

New business_invariant_review.py retains two bounded review relations:
identical observed POST payload/context with successive equal amount and
entry increments in three snapshots; and requested/observed state
transition outside explicitly advertised allowed_next_states. Uses exact
adjacent full-capture chronological windows (5 or 3 rows), existing C1
target/time metadata and H7/H8 bounded eligible GET frames. Rejects
scope gaps, unknown/overlapping intervals, intervening exchanges, differing
targets/context, invalid/missing mutation body, absent/conflicting
application success assertions, incompatible numeric or state assertions.
No raw values in returned report. Existing C1/C2, H1/H2/H7/H8 and native
verification rules unchanged. No repeated native pass.
Cross-report validation binds exact ordered requests/responses and C1
membership. H9 local schemas replace H8; no persistence migration.
Cross-evidence displays complete 3/5 groups and unresolved premises.
Existing verification workspace only supports one/two positions, so it
cannot directly consume complete H9 windows; manual review required.
No direct confirmation, risk score, automatic dispatch, authority or
independent corroboration. Legitimate repeated effects, stale policies,
concurrent/unobserved activity and projection change remain alternatives.
Narrow integer/currency and explicit transition-map vocabulary.
No claim of comprehensive workflow, billing, idempotency detection.

## V9 comparison
Frozen model, oracle, manifest and prior runners unchanged. Separate
evaluate_business_invariants_v9.py; 16 runs, 15 unique HAR, 50 instances.
| Metric | H1/H2 | +H7 | +H8 | +H9 |
|---|---:|---:|---:|---:|
| Exact positive target questions | 2/7 | 3/7 | 4/7 | 5/7 |
| Positive targets with any question | 2/7 | 3/7 | 4/7 | 5/7 |
| Fixed targets with any question | 0/7 | 0/7 | 0/7 | 0/7 |
| Question-bearing exchanges | 4/50 | 5/50 | 6/50 | 7/50 |
| Question-bearing background | 2/34 | 2/34 | 2/34 | 2/34 |

H9 adds one billing business_policy target and one 5-position source
window (positions 1,2,3,4,5). +14.29 percentage points vs H8 and
+150% relative vs original V9. Source-window burden is separate from
target count. No measured analyst time. V9 BOPLA and workflow remain
unmarked: generic capability label is not a property policy, and
workflow has no explicit allowed_next_states. Workflow relation tested
on separate authored fixtures only. Hidden-policy pair unchanged.
V9 seen, author-created, nonrepresentative, not independently labelled.
No actual detection precision/recall or superiority claim.

## Acceptance
34 new tests passed (8.50s), new module 165/175 executable lines (94%).
Initial compatibility 100 passed. Additional negative controls for exact
payload, amount/count/currency, malformed/missing JSON, application errors,
scope/time/context/adjacency, allowed transitions, model and cross-report
substitutions, exact GUI projection, V9 gain/prior preservation passed.
Initial import order and line-length issues corrected. Full regression
3606 passed, 0 failed/skipped (66.93s). Ruff full, format 49 changed/new
Python files, compileall, pip check, git diff --check passed.
V1-V9 exact corpus/freeze hashes verified unchanged. CRLF warnings only.
Commander used locally; no Codex, actual HAR, active testing, new deps,
external audit, manual visual review, commit or push.

Next: improve review usability and evidence-aware hypothesis ranking
without using unseen policy labels or treating multiple signals as
independent. Preserve full H9 windows. Evaluate with fresh, diverse
fixed/faulty controlled cases, preferably independently labelled,
before expanding public efficacy claims. Alpha NO-GO remains.
