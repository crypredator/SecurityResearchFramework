# Standalone contract review entrypoint — scoped acceptance

Date: 2026-12-13. Local Commander. Prior local distribution acceptance:
LOCAL_DISTRIBUTION_ALLOWLIST_ACCEPTANCE.md and FINAL_LOCAL_CLEAN_INSTALL.md.
Source publication baseline review branch dca1c7f542c3eb978a0392f5f09e50a7b20fe251.
The main application and full SRF distribution are not included in this correction.

## Defect and correction

Local Contract Review had a window class but no module entrypoint.
Running python -m srf.gui.contract_review_window returned exit 0 without
starting a window. Added main() and the module guard, using the same
Tk lifecycle as the other standalone local windows. No change to
review logic, input handling, authority or publication decisions.

New tests/test_contract_review_entrypoint.py uses a fresh Python process
and executes the module as __main__. The real Tk window is constructed;
only mainloop is replaced by a deterministic inspection/cleanup callback.
Checks four Choose buttons, Review, Draft report, Clear all, Close,
empty read-only output, and exactly one mainloop invocation.
Before source correction: 1 failed, missing entrypoint.
After correction: six-module GUI profile 48 passed in 3.79s, no errors
or skips. Explicit child Tcl/Tk paths and SYS capture. Scoped Ruff,
format, compileall, pip check and tracked git diff check passed.
All three standalone windows also passed a 650x600 mapped-widget
layout probe with no undersized/unmapped controls before correction.
Not human visual acceptance or proof of default FD-capture stability.

## Updated local diagnostic distribution

Preserved the previous 24-file allowlist; changed only the entrypoint
source digest and source_basis reference in the new manifest revision.
Revalidated all 24 pinned source files in a temporary project.
Actual offline wheel: exact 28 entries and verified RECORD.
Actual offline sdist: exact 33 regular files and source hashes.
No unexpected payload, private research materials, or full checkout copy.
Fresh isolated VENV, packaging 26.4 seeded from the existing installed
distribution (30 files, available RECORD hashes/lengths checked).
No independently resolved dependency wheel. Installed diagnostic wheel
offline, verified import location inside fresh VENV, actual standalone
entrypoint via run_module and real widgets, pip check and cleanup PASS.
No full product installation or persistent package delivered.

Source SHA256:
65ee84cac350fae9c2d324b83aea42f89516dbef9d810c6d85172f7bcb60e526
Test SHA256:
56ac1d16cf254f072fa2299f1ccb36325c4472e29193ab65d61e664c44ffe177
Updated manifest SHA256:
4a75b048aa01e697890bd65e424eb6666708979ce9bca33ddbb9e4032fb76b65

## Disposition

Standalone launch and updated local component distribution accepted.
Prior full configured regression 4506/4506 predates the new test and
source change; not rerun here. Full product gates remain open.
Independent Benchmark HOLD pending independent inputs/reviews/holdout.
Default Tk stability and visual acceptance remain open. Alpha NO-GO.
No Codex, new dependencies or research data. The diagnostic manifest
does not authorize package publication or full product release.
