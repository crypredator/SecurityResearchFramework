# H4 Scoped Inventory and Business Logic integration — acceptance

Date: 2026-12-11
Published base: 924aab57a237a583261c999a4a7013497aea40aa
Status: accepted locally; not published.

Retained G2 application metadata, B1 BusinessDataReport and C2
BusinessEffectReport in ResearchReview via the existing shared composition.
New research-review.h4.v1 schema includes ScopedInventoryReview; no H3
serialized schema migration. No duplicate native/B1/C2 pass; application
projection repeated locally. Prior standalone APIs unchanged. Exact scope,
message, graph observation and count bindings checked. Existing queue and
policy review retained. No raw target URLs or business values in new
report. GUI Scoped Inventory displays observed local origin/path without
query (path may contain private identifiers), capture position, method,
status and exact URL/method group count. Business categories and C2
snapshot outcomes/abstention reasons displayed. Explicit single/pair
navigation, resolved snapshot pair only; no automatic rule acceptance
or evaluation. Failed scope replacement clears inventory. Existing
relationship/idempotency/exclusive-projection conditional workflows tested.
No new vulnerability inference or unseen endpoint discovery.

10 new tests; final focused 42 passed in 6.90 s. Model 32/32 executable
lines (100%), GUI 76/85 (89%), combined 108/117 (92%). Initial focused
39 passed, one Tk classicTheme.tcl skip. New Tk snapshot navigation
passed separately (0.88 s); final focused includes both Tk tests.
Corrected formatting and an adversarial test fixture that originally
failed earlier at the B1 validator. Revised internally consistent B1
fixtures now exercise H4 cross-report membership checks; no gate relaxed.
Full regression 3446 passed, 0 failed, 0 skipped in 53.21 s.
Ruff full, all 29 changed/new Python file format checks, compileall,
pip check and git diff --check passed (CRLF warnings only).
Exact V1-V7 hashes verified unchanged. No manual visual GUI inspection.
Commander used locally; no Codex, external transfer, actual HAR, live
requests, external security audit, dependencies, commit or push.

Next: bounded passive references to unobserved API routes in already
captured content, if justified by source evidence, without fetching or
guessing routes. Then consolidated Alpha benchmark/workflow validation.
H4 integration is not a measured discovery improvement; distinguish
observed requests, referenced-only candidates and unknown coverage.
