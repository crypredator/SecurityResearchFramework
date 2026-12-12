# R4c - standalone local manual review window: focused acceptance

Date: 2026-12-12. Baseline HEAD: 924aab57a237a583261c999a4a7013497aea40aa.
Scope: standalone UI for manual rating records, not the main SRF application.

Added src/srf/gui/manual_review_window.py with three neutral labels,
eight C1-C8 rating selectors, UNKNOWN defaults, explicit New/Open/Save
new/Close actions. Discard requires confirmation. Invalid or failed open
does not replace form entries; failed save retains them and warns that a
partial new file may remain. Save validates record before file selection
and opens with xb; existing file refusal includes empty files. Known
source checkout destination is rejected on a best-effort resolved-path
check. Caller chooses an authorized local destination outside Git and
shared storage. No automatic persistence, finding evaluation, publication
or transmission. No claim of filesystem sandbox, atomicity or durability.

Run: python -m srf.gui.manual_review_window
Uses actual R4a codec and R4b adapter. Does not record full rationale
or source passages, authenticate labels, or establish reviewer independence.

Combined R2-R4c focused coverage run: 179 passed in 2.08s,
0 failures/skips; 21 new tests including one real Tk construction smoke
test with the root withdrawn. Other callbacks tested with synthetic fake
UI variables/dialogs and temporary files. No interactive visual assessment
or native dialog usability test. New UI module: 99 statements, 4 missed;
28 branch outcomes, 1 partial; 96% combined coverage. Missing lines
169-171, 175 are entrypoint/mainloop paths. No full-project regression.
Ruff formatted one new file; scoped Ruff check/format, compileall and
pip check PASS. Local Commander used; Desktop Commander not used.
No new dependencies, Codex, real data, target requests or commit/push.

R3c independent report evaluation remains blocked; full product integration
and Alpha remain unaccepted. Next: manual UI usability and safe local
integration review; no automatic finding decisions.
