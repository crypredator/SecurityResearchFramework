# Final Regression & Acceptance — local workflow stability and isolation

Date: 2026-12-13 (local project date). Local Commander.
HEAD 924aab57a237a583261c999a4a7013497aea40aa, phase-16-9c-review-discovery.
Working copy was dirty; existing changes preserved. Remote main unchanged;
review/r2-r3-artifact-privacy verified at 9b2ba768d4196f8f23798d358f7d81fdeaac4705.

## Initial combined run — NOT PASS

Previously accepted 569-test focused R2-R10+ASA+ERI+GUI+R3c set:
561 passed, 8 setup errors, 6.92s, pytest exit 1. All eight errors
in test_dependency_review_window.py shared module Tk fixture:
_tkinter.TclError: invalid command name "tcl_findLibrary".
No test was skipped, removed, or marked xfail to hide the failure.
Pip Check and tracked Git Diff Check passed.

Separate fresh-process rerun of affected module: 8 passed in 0.42s.
Python 3.12.6 / Tcl 8.6 / Tk 8.6; tcl8.6/init.tcl exists, 25633 bytes,
readable; 12 sequential Tk create/withdraw/update_idletasks/destroy
cycles all succeeded in a standalone process. Intermittent combined-run
failure not reproduced in that probe. Root cause remains undetermined;
no Tcl installation, environment or production runtime changes.

## Nonempty imported case isolation

Added tests/test_local_tool_session_isolation.py. Real existing synthetic
HAR fixture imported using import_artifact into a nonempty immutable
ImportResult; actual Session installed in Application.controller.
Research field is an explicit test double; no discovery or research
analysis invoked. Socket creation and getaddrinfo patched to fail.
Real Tk windows for local contract draft, HAR field presence and manual
ratings; file-selection and discard dialogs mocked. Contract report HOLD,
blank manual labels and UNKNOWN ratings. Clear local tools, verify exact
same controller Session and ImportResult object, equality with deep
copy of original imported data, no calls to research double, no mutation
of original HAR or contract files, controller not busy. No real data,
active target requests or GUI screenshot/visual inspection.

First attempt failed before GUI because synthetic fixture includes
non-UTF8 binary body and default Pydantic JSON serialization rejects it.
Replaced the test-only JSON comparison with deep model copy/equality;
no production serializer change. Second attempt failed during cleanup
because mock askyesno did not accept positional args; corrected mock.
Final isolated test 1 passed in 0.82s. Ruff check/format and compileall PASS.
Final test SHA256:
6dd184d50aa95fe78c5479eb4f520ce6ad91da63eed432645ea6c5d4b7febc92

## Final split-process focused run

Same 569 prior tests plus one new isolation test, run in six separate
Python processes, no overlap between groups:
- New isolation: 1 passed in 0.82s.
- Non-GUI core/storage/integration/report/dependency set: 525 passed in 3.23s.
- Contract review GUI: 8 passed in 1.01s.
- Manual ratings GUI: 21 passed in 0.24s.
- Manual ratings main integration: 7 passed in 1.38s.
- Material review GUI: 8 passed in 0.39s.
All six pytest exits 0: total 570 passed, no skips/failures/errors.
This is a split-process regression result, not a successful combined
run and not a full-project regression. Existing initial errors remain
recorded. No new dependencies, Codex or production code changes.

## Parallel gate status

Independent Benchmark remains HOLD: external compatibility results and
R3c accounting retained; no independent corpus, reviewer submissions
or adjudication supplied in this conversation. No background work or
new independent metrics claimed. Local Product Integration scoped PASS.
Final Regression & Acceptance started; current split-process profile
PASS, intermittent Tk single-process stability, full-project regression,
visual GUI checks, full clean install and broader native integration
remain unverified. Alpha NO-GO. No commit/push.
