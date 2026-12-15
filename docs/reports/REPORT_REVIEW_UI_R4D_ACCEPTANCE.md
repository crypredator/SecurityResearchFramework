# R4d - local manual rating window integration: focused acceptance

Date: 2026-12-12. Baseline HEAD: 924aab57a237a583261c999a4a7013497aea40aa.
Scope: main GUI entry point for existing R4c manual rating editor only.

Changed src/srf/gui/app.py and src/srf/gui/manual_review_window.py.
Added Manual Report Ratings button in the main navigation. Uses a child
Toplevel under the existing root, without a nested mainloop; repeated
opens lift the live child rather than reset the draft. Child close leaves
the main application alive; reopening creates a new blank form. Parent
close requests discard confirmation before controller teardown if a live
child exists. The R4c editor remains independent of current capture,
analysis state and finding decisions. No auto-population or sharing.

Added tests/test_manual_review_integration.py: six real Tk lifecycle cases,
including button launch, reuse/navigation, close/reopen, parent close
decline/acceptance, and parent close without a live child (two variants).
First combined run 183 passed; after two additional cases, 185 passed
in 2.35s, zero failures or skips. Scope: combined R2-R4d focused suite.
Scoped Ruff check and format (three files), compileall and pip check PASS.
Tracked git diff --check PASS; existing CRLF warnings. No full-project
regression, fresh coverage measurement, visual assessment, actual native
file dialogs, independent review, real research data, target requests,
new dependencies or Codex. Local Commander used; Desktop Commander not
used. No commit/push. Existing dirty tree retained.

The five R4c tracking notes were recovered after the previous disconnect
and verified exactly once per file. R3c independent report evaluation
remains blocked. Full product acceptance and Alpha remain open.
Next: manual usability check of the integrated local rating workflow,
then broader regression and release readiness review of this isolated
component. Do not equate ratings with technical evidence.
