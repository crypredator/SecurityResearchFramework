# R4 - clean-runtime readiness diagnostic

Date: 2026-12-12. Baseline HEAD: 924aab57a237a583261c999a4a7013497aea40aa.
Scope: standalone local manual rating component, not the full SRF package.
Predecessor: R4_CONSOLIDATION_REVIEW.md.

Created a fresh temporary Python virtual environment with pip disabled
and system site-packages disabled. Copied only the three unchanged package
initializers and three R4 modules directly to its site-packages directory.
All three module SHA256 values matched the pinned consolidation manifest.
Started the new environment's Python with -I -B from a separate temporary
runtime directory. Asserted a virtual environment, no installed distribution
metadata, and module paths inside that environment. No downloads or
dependency installation. Used the same base Python/Windows/Tk installation.

Observed subprocess exit 0 and four PASS markers:
- PINNED_SOURCE_COPY
- FRESH_VENV_IMPORTS
- FRESH_VENV_TK_ROUND_TRIP
- TEMPORARY_ENV_CLEANUP

Constructed the actual Tk window with the root withdrawn; populated
synthetic neutral labels and eight mixed ratings. Saved a new JSON file
via the existing UI and R4 storage adapter. Attempted overwrite and
verified original bytes unchanged. Decoded and compared the full record,
reset the form, reopened the file and verified all eleven values.
Dialogs and confirmation were mocked. Temporary environment and synthetic
output cleaned up automatically. No product source changes.

This is a clean-runtime source-deployment smoke test, not a wheel build,
pip installation of SRF, full-project regression, independent OS test,
interactive visual assessment or independent R3c evaluation.
Prior 186 combined and 98 isolated test counts are historical, not
re-run in this step. No new test-count claim.

## Practical acceptance handoff

For a local human smoke check, open the main application using the
configured SRF Python environment and select Manual Report Ratings.
Use synthetic neutral labels, mixed ratings and a new file in an authorized
local directory outside Git and shared storage. Verify visible layout,
keyboard navigation, cancellation of native dialogs, refusal to replace
the existing file, and full round-trip recovery. Close the parent with
an edited form and decline discard to confirm the draft remains.
Record actual observations and any deviations; do not enter real research
data into a release-check fixture. This checklist has not been executed
by a human in this session.

Standalone R4 runtime diagnostic PASS. No separate authorization to publish
was received; no commit/push. R3c remains blocked; full Alpha NO-GO.
No Codex, Desktop Commander, active requests or new dependencies.
Local Commander used. Next: practical human acceptance and explicitly
authorized consolidation; avoid further redundant R4 micro-stages.
