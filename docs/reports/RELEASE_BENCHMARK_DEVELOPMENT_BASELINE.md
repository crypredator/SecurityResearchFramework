# Release benchmark - development baseline acceptance

Date: 2026-12-10
Published baseline: c448ecc68f274434bbb872f5300d9083cd5c05d7
Status: local development benchmark accepted; representative holdout and
release readiness remain open.

ChatGPT implemented scripts/benchmark_conditional_review.py and three
independent benchmark accounting/workload tests without Codex. The
protocol is docs/specs/RELEASE_BENCHMARK_PROTOCOL.md. No production
detector, authority boundary or dependency changed.

56/56 scenario outcomes matched declared expectations; benchmark exit 0.
Seven compiled rules, eight variants per rule. The 28 labelled
executions include reused capture variants; 28 other executions are
safety controls. Complete-context subset: 7 TP, 0 FP, 7 TN, 0 explicit
FN, 0 abstentions; precision, effective recall, specificity and coverage
all 1.0. Shape-only subset: 7 TP, 7 FP, 0 TN, 0 FN; precision 0.5,
recall 1.0. Combined complete/missing-context subset: 7 TP, 0 FP, 7 TN,
0 explicit FN, 7 positive and 7 negative abstentions; precision 1.0,
effective recall and specificity 0.5, decision coverage 0.5.
All stale/misbound context, excluded scope and tampered byte controls
matched the expected nonpositive/rejection outcomes. No confirmation,
global suppression or source finding mutation allowed. These are known
synthetic fixture controls, not independent samples, verified real
vulnerabilities or a comparative scanner benchmark.

First full regression: 2895 passed, 1 failed, 1 skipped (35.10 s).
Failure in existing test_named_pii_financial_and_valid_ip_assignments_in_text_are_detected:
the substring '123' could occur inside source_receipt_id. In 100 separate
synthetic reproductions, three matching strings occurred, all solely
in that field. ChatGPT corrected the test to check exact source receipt
ID and hex format independently, then check CVV absence in all other
serialized fields, retaining the original checks for other values.
Production analyzer unchanged. Original failure is not hidden.

Final full regression: 2896 passed, 1 skipped, 0 failed (35.07 s).
The skip is tests/test_gui.py:38, unavailable Tcl init.tcl in the current
desktop session. Focused benchmark tests: 3 passed (1.08 s).
Ruff, scoped format (three changed Python paths), compileall, pip check,
git diff --check all passed. No manual visual GUI inspection, independent
reviewer, real HAR, target requests or independent accuracy benchmark.

Git status initially clean on phase-16-9c-review-discovery. HEAD,
origin/main and actual remote main matched the published baseline; local
main pointed to 772bb320d8ef7a14563edc8d2b2fd4339026c37b. No branch
rewrite or switch. Changes remain local pending explicit commit/push
authorization per AGENTS.md.

Next: separately authored and pre-labelled holdout corpus, with
discovery assessed separately from analyst-selected conditional
verification. Release readiness remains blocked by representative
evaluation and GUI/installation checks. Do not equate development
control precision with production accuracy.
