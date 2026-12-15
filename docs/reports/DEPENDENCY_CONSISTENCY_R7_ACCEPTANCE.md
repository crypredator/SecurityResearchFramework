# R7 - local dependency consistency review CLI: focused acceptance

Date: 2026-12-12. Baseline HEAD 924aab57a237a583261c999a4a7013497aea40aa.
Remote main verified unchanged; review/r2-r3-artifact-privacy verified at
51eef9babab0576461dfc7dff0ba5f8ba83ce4b5 before local development.

Added src/srf/integrations/dependency_compare_cli.py and
tests/test_dependency_compare_cli.py. Reuses R2 and R6 interfaces without
modifying published modules. Explicit local file selection, bounded two
reads with receipt match, deterministic summary, optional local detail,
fixed errors with no partial result. Does not verify ownership/locality or
provide a stable snapshot. Matching declarations can have distinct receipts.
No semantic version upgrade/downgrade inference, advisory lookup or
vulnerability assessment. Strict R6 input requires name/version fields
only. No GUI or main CLI integration; standalone module entrypoint tested.

First combined run 255 passed in 8.37s; Ruff failed on two long lines.
Corrected lint, removed redundant exception type, disabled argparse
abbreviations and added a test that --d cannot enable detail output.
Final combined R2-R7 regression 256 passed in 5.58s, zero failures/skips.
13 new tests, including actual subprocess entrypoint and synthetic
receipt mismatch, missing/invalid/oversize input, declaration equality
versus receipt equality, counts/details and argument privacy controls.
New CLI module coverage 96%: 47 statements (1 missed), 8 branch
outcomes (1 partial), line 107 main guard executed in subprocess but
not captured by parent coverage. Scoped Ruff check/format, compileall,
pip check and tracked git diff --check PASS with existing CRLF warnings.

No actual user inventory imported, external request, new dependency,
full-project regression, independent evaluation or discovery accuracy
claim. Local Commander used. No Desktop Commander/Codex. No commit/push.
R3c remains blocked; full Alpha NO-GO. Next: practical comparison with
synthetic user scenario and review of remaining core product gaps, not
additional reporting/packaging micro-stages.
