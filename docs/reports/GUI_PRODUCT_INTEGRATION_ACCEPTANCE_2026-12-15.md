# GUI Product Integration — scoped acceptance PASS

Date: 2026-12-15. Local Commander v0.3.87. Product Integration follow-up.
Branch: `backup/srf-2026-12-15`.
Baseline HEAD: `6ad5268efd2ed6e2e7fff6e85304e2f1f3077359`.
Before publication, `origin/backup/srf-2026-12-15` matched this SHA and
`origin/main` remained `924aab57a237a583261c999a4a7013497aea40aa`.
GitHub connector independently compared the remote backup ref to the
baseline (identical) and confirmed the backup branch was one commit ahead
of main. Existing local changes were limited to the four files listed
below; no checkout, reset or other destructive Git operation was used.

## Implementation

- Added `src/srf/gui/scrollable_viewport.py`: a reusable Tk/ttk viewport
  with independently auto-hidden vertical and horizontal scrollbars.
  Geometry is recalculated when body/canvas dimensions change, and page
  transitions reset to the top-left.
- Integrated the viewport into `Application` without changing the
  view-builder body-frame API.
- Reworked page teardown so old Tk widgets and Tk-owned variables are
  destroyed/collected on the UI thread before a new import worker starts.
- Navigation is rejected while import or guided verification is busy;
  import controls are disabled during import.
- Application close is deferred on the Tk event loop until controller or
  verification work reaches a terminal state and is consumed by polling.
- Existing profile test now exercises busy Apply rejection through the
  live control; removed a duplicate assertion.
- No changes to HAR parsing, analyzer logic, Session evidence, scope,
  authorization, active testing or settings formats. No new dependencies.
  Codex was not used because this was routine GUI/lifecycle work.

## Functional acceptance

Synthetic fixture only; no real HAR or target was used.

- Local synthetic HAR import completed with four exchanges.
- A synthetic ScopeManifest was accepted locally; Review Queue,
  policy review and Scoped Inventory were produced.
- All 13 main sections were exercised under Standard and Compact display
  profiles. Body/canvas geometry and scrollbar visibility were asserted.
- Review Queue vertical scrolling and Scoped Inventory horizontal
  scrolling were exercised.
- Standalone viewport test verified both scrollbars appear at 480x320,
  disappear at 960x640 when the content fits, reappear after resizing
  back, and disappear after content is removed.
- Worker lifecycle test verified controls disable, navigation is rejected,
  and window close waits for the worker's terminal event.
- Normal launcher smoke test called the real `main()` entry point with a
  scheduled Tk shutdown and verified that startup did not create either
  display or research settings. This is not a manual interactive restart.

## Test results

### Focused GUI/HAR suite

Eight GUI/HAR modules: **132 passed**.

- `--capture=sys`: 132 passed in 12.10s.
- Default pytest FD capture: 132 passed in 12.02s.
- Dedicated viewport acceptance: 4 passed in 4.32s under default FD capture.

### Full configured regression

156 recursive test modules, seven disjoint sorted groups, each in a fresh
Python 3.12.6 process, explicit Tcl/Tk child paths, and
`pytest -q -rs --tb=short --capture=sys -p no:cacheprovider`.

| Sorted file indices | Passed | Failures/errors/skips | Exit | Pytest seconds |
|---|---:|---:|---:|---:|
| 0..24 | 794 | 0 | 0 | 17.99 |
| 25..49 | 943 | 0 | 0 | 23.60 |
| 50..74 | 591 | 0 | 0 | 12.77 |
| 75..99 | 729 | 0 | 0 | 17.87 |
| 100..124 | 474 | 0 | 0 | 10.74 |
| 125..149 | 792 | 0 | 0 | 14.49 |
| 150..155 | 275 | 0 | 0 | 6.72 |
| **Total** | **4598** | **0** | **all 0** | **104.18** |

Operation `4e10b0aa-4f1b-4a2d-9c33-5d6e7f809140` finished successfully,
exit 0, `FAILED_GROUPS=0`. Durations are the sum of pytest-reported group
times, not wall-clock time.

A Python audit hook denied non-loopback `socket.connect` and selected
external name-resolution events; zero blocked events were recorded in
every group. This is not OS-level network isolation and does not prove
behavior of arbitrary child processes. No intentional target requests
were made. The full suite was run with SYS capture; only the focused
GUI/HAR suite was verified under default FD capture.

## Static and repository checks

- `ruff check .`: PASS.
- `ruff format --check .`: PASS, 636 files already formatted.
- `compileall -q src tests scripts`: PASS.
- `pip check`: PASS, no broken requirements.
- `git diff --check`: PASS.
- Test modules: 156; Python source files counted by the local check: 347.
- GitHub read-only comparison confirmed the remote backup ref at the
  baseline SHA and main unchanged before publication.

## Files in this scoped change

- Modified `src/srf/gui/app.py`.
- Added `src/srf/gui/scrollable_viewport.py`.
- Added `tests/test_gui_scrollable_acceptance.py`.
- Modified `tests/test_research_import_profiles.py`.

## Disposition

GUI Product Integration scoped acceptance: **PASS**.

Automated layout/geometry assertions do not replace manual visual
inspection. Actual interactive launcher restart and human visual review
remain open. Clean full-distribution installation and independent
benchmark/precision/recall remain open; the whole suite has not been
verified under default FD capture. Alpha remains **NO-GO**.

No real research material, credentials or private captures were read or
published. No active target tests, security scans or new dependencies.
