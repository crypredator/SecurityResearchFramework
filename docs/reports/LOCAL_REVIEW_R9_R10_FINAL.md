# R9/R10 - integrated local material review: scoped final acceptance

Date: 2026-12-12. Baseline HEAD 924aab57a237a583261c999a4a7013497aea40aa.
R9 already published in review branch at 88f3a49652ca52a44a83479a754717705f1208fd.

New standalone Tk window src/srf/gui/dependency_review_window.py
integrates R9 and R10 without changing the existing main SRF application.
Select three local declaration files for comparison, or a HAR for
field-presence summary. Selection does not read the file. Explicit Compare
or Summarize buttons perform bounded reads using existing components.
Details opt-in defaults off; changing selection or details clears stale
output, cancelled selection retains prior result, invalid input clears
output and shows a fixed message. Clear all drops selections and details.
Result text is read-only. No automatic writing, logging, sharing,
network access or target operations. Paths retained only in local
window state. Counts and details can be sensitive; do not share by
default. Native dialog and OS history privacy are not guaranteed.

R10 shared load_selected_har_summary refactor preserves bounded reading
and CLI semantics, sanitizes ordinary file errors. HAR presence is not
secret detection, redaction, full validation or sharing authorization.
R6 strict name/version JSON only; R9 one fixed manifest, direct
unconditional non-URL requirements without extras. No resolver,
authenticated inventory, historical policy or vulnerability verdict.

Launch from authorized local SRF environment:
python -m srf.gui.dependency_review_window

Tests: 8 new real Tk widget scenarios with synthetic files and mocked
selection dialogs, plus one R10 loader OSError privacy case.
First scoped run 47 passed in 1.73s. Combined run 344 passed, 1 skipped.
Subsequent run 344 passed, 1 skipped, 1 error on Tk init.tcl read;
minimal independent Tk initialization diagnostic 8/8 pass, file exists
and readable. Repeat combined run 345 passed, 1 skipped in 7.83s.
Targeted repeat 38 passed, 1 error in Tk initialization.
Changed new GUI fixture to one module-level Tk root and fresh Toplevel
per test, no skip on initialization failure. Final combined focused
R2-R10+GUI run 345 passed, 1 skipped in 4.56s, exit 0.
Skipped pre-existing tests/test_manual_review_window.py:192
(Tk display unavailable). All 8 new GUI tests passed. Intermittent Tcl/Tk
cause unresolved; no system changes. Earlier coverage after new loader
test: 96% combined for GUI and HAR modules, 179 statements, 7 missed,
34 branch outcomes, 2 partial; entrypoint/output paths not measured in
parent. No new coverage run after fixture change. Scoped Ruff, Format,
Compileall, Pip Check and tracked Git Diff Check PASS with existing
line-ending warnings.

Disposition: scoped standalone functional implementation accepted with
known environment limitation. Full project regression, main application
integration, manual visible GUI acceptance, independent R3c evaluation and
Alpha release remain open. No new dependency, real HAR/inventory, external
target request, Codex or Desktop Commander. Local Commander used.
No need for further dependency wrapper stages; next large work item is
Advanced Semantic Analysis, starting with narrowly scoped defensive
analysis of explicitly supplied local project materials. This acceptance
does not establish any improvement in vulnerability discovery accuracy.
