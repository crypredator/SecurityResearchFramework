# H10 hypothesis review scheduling — local acceptance

Date: 2026-12-11. Published base 924aab57a237a583261c999a4a7013497aea40aa.
Alpha remains NO-GO. Local implementation, no publication.

New hypothesis_review_order.py derives a deterministic schedule from
existing exact CrossEvidenceRow groups. Every group retained. Specific
multi-source questions before singleton questions, exact target
occurrence/kind novelty; repeated-only question groups deferred behind
primary groups, then native review and inventory. Canonical occurrence
IDs break ties; no probability, confidence, severity, signal-count,
premise-count or alternative-count weights. No independent evidence
or uniqueness of underlying vulnerability assumed. No new native pass,
detector, parser, report schema or proof gate. Cross-evidence tab
shows priority, new/repeated topic counts and exact chronological
question windows, including target position. Existing larger group
navigation remains nontruncating; full-window proof workspace not
implemented. Existing review APIs preserved.

## Frozen V9 prefix comparison
Separate evaluate_review_order_v9.py; V9 and previous evaluators unchanged.
16 model runs, 15 unique HAR, 50 instances. Budgets per capture, source
exchanges deduplicated within each prefix and summed across captures.

| Budget | Canonical exact positive | Scheduled exact positive | Groups (both) | Canonical source exchanges | Scheduled source exchanges |
|---:|---:|---:|---:|---:|---:|
| 1 | 3/7 | 5/7 | 10 | 12 | 17 |
| 2 | 5/7 | 5/7 | 17 | 23 | 23 |
| 4 | 5/7 | 5/7 | 23 | 25 | 25 |
| 8 | 5/7 | 5/7 | 26 | 26 | 26 |

Fixed targets with any question 0/7 throughout; hidden pair identical.
First-group distinct topics 6 -> 7. All-group coverage unchanged,
5/7 exact positive targets. First-group ordering exposes two additional
existing positive questions at same group count but five more source
exchanges. No measured time savings or real-world detection gain.
V9 seen, authored and nonrepresentative. No independent validation.
Additional authored fixtures verify grouping and order, not holdout
efficacy. Fresh diverse independently labelled evaluation outstanding.

## Acceptance
6 new tests. Focused 45 passed in 11.02s, 59/60 executable lines (98%).
Checks include duplicate topics, all groups preserved, stable order,
signal/alternative-count independence, native/empty/inventory cases,
chronological full-window view with shuffled import order, actual Tk
selection without truncation, and V9 budget tradeoff. Initial import
ordering and line length corrected. Full 3611 passed, 1 Tk init.tcl skip,
0 failed (59.38s). Ruff full, format 52 changed/new Python files,
compileall, pip check, git diff --check passed; V1-V9 exact corpus/freeze
hashes unchanged. CRLF warnings only. No manual visual GUI inspection,
actual HAR, active testing, external audit, new deps or Codex. Commander
reported 80% monthly usage. No commit/push.

Next: independent diverse effectiveness validation without tuning on
V9. Compare with H1-H9 baseline under same evidence access and review
budget. Include legitimate repeats and role/resource/tenant ambiguity,
different schemas and realistic interleaved workflows. Retain NO-GO
until product-goal evidence warrants release.
