# Final whole-suite regression in explicit SYS capture configuration

Date: 2026-12-13. Local Commander, Python 3.12.6.
HEAD 924aab57a237a583261c999a4a7013497aea40aa.
Remote main verified unchanged; review/r2-r3-artifact-privacy
9b2ba768d4196f8f23798d358f7d81fdeaac4705 unchanged.
Existing dirty working tree preserved. No production or test changes in
this cycle, no commit/push.

## Controlled comparison

Current baseline includes the preceding navigation correction and its two
new tests. The previously failing group 2 has 25 modules and 926 tests.
With explicit Tcl/Tk child paths, no constructor tracing and default
pytest FD capture: 916 passed, 10 setup errors, exit 1, 25.58s.
All ten errors in contract-review module's shared Tk root fixture.
Error: unable to read tk.tcl, reported no such file or directory.
Changed capture mode to --capture=sys for the control comparison:
926 passed in 25.39s, zero failures/errors/skips, exit 0.
Same sorted path-list hash, same Python version, same explicit Tcl/Tk
child paths, no Tk constructor wrapper, no retries, fixture changes,
skips or xfails. This supports a successful test configuration and a
capture-dependent failure hypothesis, not a proven causal diagnosis
or permanent Tk runtime repair.

## Complete configured regression

All 150 test modules, six disjoint contiguous 25-file groups from
sorted Path('tests').glob('test_*.py'). Each group ran in a separate
Python process with -q -rs --tb=short --capture=sys -p no:cacheprovider
and explicit TCL_LIBRARY / TK_LIBRARY pointing to base Python Tcl/Tk
directories. Python audit hook denied external socket and selected
external name-resolution events; loopback allowed. Zero blocked events
recorded in five groups; group 2 guard was installed without a counter.
This is not OS-level network isolation or proof of child process
network behavior. No intentional external target requests.

| File index range | Passed | Failed/errors | Skips | Exit | Seconds |
|---|---:|---:|---:|---:|---:|
| [0,25) | 794 | 0 | 0 | 0 | 20.13 |
| [25,50) | 926 | 0 | 0 | 0 | 25.39 |
| [50,75) | 652 | 0 | 0 | 0 | 12.98 |
| [75,100) | 709 | 0 | 0 | 0 | 15.21 |
| [100,125) | 510 | 0 | 0 | 0 | 14.44 |
| [125,150) | 915 | 0 | 0 | 0 | 14.60 |
| Total | 4506 | 0 | 0 | all 0 | 102.75 summed |

Five additional groups were executed after successful group 2 SYS
control using the same configuration. Path-list SHA256 values match
the six previous module sets documented in
FINAL_FULL_REGRESSION_DIAGNOSTIC.md. The summed pytest times are not
wall-clock duration. This is a whole-suite split-process PASS under
the documented configuration, not a single-process or default
environment PASS. No previous failed runs erased.

## Final static checks

Ruff check, format (335 files), compileall (src/tests/scripts), pip
check and tracked git diff --check all exit 0. Existing CRLF warnings
remain. Navigation hashes match the preceding accepted change:
4fdd0003b515a5802d1e5d63e652349331cb25421efee569c8a2e9e42e280306 src/srf/gui/app.py
e3e4f3207e0d82c445f4e9eaca965696085f89a072101056c3766f1e8daa0cf0 tests/test_contract_review_window.py

## Acceptance disposition

Configured full regression PASS: 4506/4506. Default FD-capture Tk
stability remains unverified/failing and root cause unresolved.
Previously accepted local 24-file diagnostic wheel install is not a
full SRF product build. Full product installation, broader native
integration and human visual review remain unverified. Independent
Benchmark HOLD: no new independently authored corpus, ratings or
adjudication supplied; no new independent metrics. Final Regression &
Acceptance overall remains open, Alpha NO-GO. No new dependencies,
Codex, real research data or publication.

## Connection recovery

Initial report write operation 99191fa3-15a1-44b0-bbce-5df3b06b4d10
was interrupted by device disconnect; after reconnect its terminal
status was PRE_ACCEPTANCE_REJECTED, with no active execution.
Report absence, unchanged HEAD and the two navigation hashes were
verified before writing this recovered report. Test results are from
the preceding completed execution, not a new regression.
