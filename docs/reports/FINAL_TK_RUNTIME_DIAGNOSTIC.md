# Final Tk diagnostic and navigation layout correction

Date: 2026-12-13. Local Commander, HEAD 924aab57a237a583261c999a4a7013497aea40aa.
Existing dirty worktree preserved. Remote main unchanged; review branch
9b2ba768d4196f8f23798d358f7d81fdeaac4705 unchanged. No commit/push.

## Tk diagnosis before current layout change

After first reconnect: standalone direct Tk creation 60/60 and separate
Tcl initialization/auto_load/loadtk 60/60 successful. Five Tcl/Tk files
(init.tcl, auto.tcl, tclIndex, tk.tcl, scrollbar.tcl) readable, identical
SHA256 before/after. Local six-module subset: 92/92 with pytest plugin
autoload enabled, 92/92 disabled (anyio and pytest_cov available).
Previously failing 25-file group 2: 924 passed in 23.13s, zero skips,
with temporary Tk constructor diagnostic wrapper and explicit Tcl/Tk
environment; all four constructor calls on main thread. Python-level
external socket guard installed. This diagnostic is not a permanent
runtime correction. Subsequent uninstrumented control was interrupted
by connection loss; after second reconnect confirmed
PRE_ACCEPTANCE_REJECTED, never accepted, no active lease. No control
result obtained. Do not claim root cause fixed.

## Actual GUI defect and correction

Separate runtime geometry probe opened an empty main Application and
three local child windows, without importing research data or running
analysis. At 1280x800 no compressed/unmapped controls detected. At
supported minimum 960x640 the Local Contract Review navigation button
was only 4px high versus 33px requested. The three standalone child
windows at requested sizes had no undersized/unmapped controls in the
probe (manual 460x417, material 650x679, contract 650x597).
No screenshot or human visual review performed.

Changed only navigation styling in src/srf/gui/app.py: added
Navigation.TButton style with padding (10,2) and assigned it to all
16 navigation buttons. Existing general TButton padding unchanged.
No changes to launch commands, analysis, data handling or permissions.

Added two parameterized geometry controls in existing
tests/test_contract_review_window.py using actual mapped Tk Toplevel
at 1280x800 and 960x640. Assert actual dimensions, each expected
navigation button mapped and at least requested width/height.
No skip or xfail changes. Existing 8 tests retained.

Observed after correction:
- Contract review module 10 passed in 1.24s, exit 0.
- Real main Tk root geometry at both sizes: all 16 buttons fit;
  Local Contract Review actual height 27px, requested 27px.
- Five-module local GUI profile (contract, manual window, manual
  integration, material, session isolation): 47 passed in 2.33s,
  zero failures/errors/skips, exit 0.
- Scoped Ruff check, format check, compileall, pip check and tracked
  git diff check PASS; existing CRLF warnings remain.

Final SHA256:
4fdd0003b515a5802d1e5d63e652349331cb25421efee569c8a2e9e42e280306 src/srf/gui/app.py
e3e4f3207e0d82c445f4e9eaca965696085f89a072101056c3766f1e8daa0cf0 tests/test_contract_review_window.py

## Remaining gates

Navigation clipping at tested dimensions resolved. Other DPI,
accessibility and human visual review not evaluated. Tcl/Tk grouped
instability remains unresolved; prior whole-suite diagnostic (4504)
is historical and precedes this two-test addition. No new whole-suite
collection/regression or full product build/install in this cycle.
Do not replace previous grouped failures with successful diagnostics.
Independent Benchmark HOLD pending independent inputs/reviews/holdout;
no new independent metrics. Final Regression & Acceptance HOLD.
Alpha NO-GO. No Codex, new dependencies or real research materials.
