# R4 - local manual rating component: final focused readiness review

Date: 2026-12-12. Baseline HEAD: 924aab57a237a583261c999a4a7013497aea40aa.
Scope: R4a-R4d human-entered local rating storage and GUI integration.

Reviewed the current R4d acceptance report, editor and integration tests.
Added one end-to-end synthetic test to tests/test_manual_review_integration.py:
real Tk Entry and readonly Combobox widgets, mixed manual ratings, button
invocation, new JSON file, refused overwrite with original bytes preserved,
close/reopen, load and verify every label and rating. File selection and
discard confirmation are mocked; actual storage and GUI widgets are used.
No production source changes in this review.

Combined R2-R4 focused coverage run: 186 passed in 3.73s; no failures/skips.
R4 modules: 208 statements, 4 missed, 70 branch outcomes, 1 partial;
98% combined coverage. manual_review_record.py and manual_review_file.py
100% each; manual_review_window.py 96%, missing entrypoint lines 169-171
and 175. Coverage does not establish product or vulnerability accuracy.
Scoped Ruff check and format (five files), compileall and pip check PASS.
No full project regression or interactive visual/native-dialog acceptance.

## Local usage

From the checkout use the project's Python environment:
python -m srf.gui
Choose Manual Report Ratings. Enter neutral case/reviewer/version labels,
then eight human-assigned values. UNKNOWN is the default, not a pass.
Save new to an explicitly selected authorized local directory outside Git,
other shared/synced storage and the source checkout. Existing files are
not overwritten. On failed save, entries are retained; inspect any partial
new file and choose another filename. Open restores an existing record.
New, Open replacement and Close require discard confirmation.
Standalone alternative: python -m srf.gui.manual_review_window.

This stores ratings only, not full rationale, evidence passages or
independence attestations. No automatic finding confirmation, analysis,
publication, authentication, encryption or atomic/durable-save guarantee.
The known-checkout restriction is best effort, not a filesystem sandbox.
Never commit actual ratings or research records to the public repository.

## Disposition

R4 component: focused functional acceptance passed. Manual usability
review and broader regression remain open; no public release authorized
or performed in this review. Main GUI contains unrelated unpublished
changes, so do not publish its entire working copy as an R4-only change.
R3c independent report evaluation remains blocked; full SRF Alpha NO-GO.
No Codex, Desktop Commander, external audit, target requests or new
dependencies. Local Commander used. Next: consolidate reviewed changes
and prioritize practical product acceptance instead of further small
rating infrastructure stages.
