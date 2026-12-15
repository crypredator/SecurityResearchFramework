# Final whole-suite regression diagnostic — 2026-12-13

Local Commander, Python 3.12.6, existing dirty working tree preserved.
HEAD 924aab57a237a583261c999a4a7013497aea40aa.
Remote main verified unchanged at HEAD; review/r2-r3-artifact-privacy
9b2ba768d4196f8f23798d358f7d81fdeaac4705 unchanged. No commit/push.

## Static acceptance

Whole src/tests/scripts Ruff lint passed. Initial format check found
two pre-existing formatting deviations. Ruff formatted only
src/srf/integrations/http/har.py and tests/test_har_import.py.
Compared AST dumps with include_attributes=False before and after;
both equal. No functional code change. Final Ruff check, format check
(all 335 files), compileall, pip check, tracked git diff check PASS.
Existing CRLF warnings retained. The collection inspection attempted
to read nonexistent tests/conftest.py; no such file added.
Formatted file SHA256:
f7ed4b2ad27e4f00d4a227ecb970e235cb20e5e0aa7704df1e35d296d652a77a src/srf/integrations/http/har.py
1211b68632db570d4ae81154a5a056f13cfaf8229c5464d6b4c5b812a6257406 tests/test_har_import.py

## Full collection and executed groups

pytest collection exit 0: 4504 tests in 150 modules. Sorted
Path('tests').glob('test_*.py'), six disjoint contiguous 25-file
groups, each run in a separate Python process. Three groups dispatched
at a time, explicit TCL_LIBRARY and TK_LIBRARY child-process settings.
Python audit hook denied external socket.connect/sendto and selected
external name-resolution events; loopback allowed. Zero blocked events
in each group. This is a parent-Python-process guard, not OS-level
network isolation or proof of child process network behavior. No
external target testing authorized or performed intentionally.

| File index range | Pass | Setup errors | Skip | pytest exit | seconds |
|---|---:|---:|---:|---:|---:|
| [0,25) | 794 | 0 | 0 | 0 | 19.82 |
| [25,50) | 916 | 8 | 0 | 1 | 23.67 |
| [50,75) | 652 | 0 | 0 | 0 | 13.02 |
| [75,100) | 709 | 0 | 0 | 0 | 15.01 |
| [100,125) | 510 | 0 | 0 | 0 | 14.23 |
| [125,150) | 915 | 0 | 0 | 0 | 14.68 |
| Total | 4496 | 8 | 0 | not PASS | 100.43 summed |

Group path-list SHA256 (UTF-8, newline-joined paths in Windows str form):
1 8d36781c8efeae8443d523443f265646b41749d16957bf34c4aeef8298d60919
2 053966b40c4ba5944fcaf0d32cac1ed4a388236309cf1ce64a6baae95a8bd904
3 41510497f1ce661be97b8245280c8d88ecc3ae069aa348d2d8c705ab5eb48c51
4 ee8da7c39781a0b0233874a4ba7c81ae45b5af4dd3120e386999cd9bea52e7b5
5 aad61d45b3efd2e3bf8c4658442c7429246242f165d45fb063700ec7a6577045
6 e4b6ae0914e104a7b1299022a9da714bd76a13f7cd32ea7b498266d8f74f9031

## Repeat and diagnostic isolation

Repeated group 2 sequentially with same path-list hash and explicit
Tcl/Tk environment: 916 passed, 8 setup errors, exit 1, 23.51s.
All errors identified in module-scoped tk_root fixture of
tests/test_contract_review_window.py:23, _tkinter.TclError:
invalid command name "tcl_findLibrary". No assertion failures.
This rules out concurrency between the three Commander groups as a
necessary condition for this observed error. The root cause is not
established. Static check of group-2 tests for obvious environment
mutation did not identify relevant TCL_LIBRARY/TK_LIBRARY changes.
Fresh-process isolated affected module: 8 passed in 1.03s, exit 0.
Additional pair: existing preceding Tk source-navigation test plus
contract-review module, 9 passed in 1.30s, exit 0. Pair does not
reproduce issue. No skip/xfail changes, fixture weakening, persistent
environment modification or production Tk repair. Each of the 4504
collected test cases therefore passed at least once within this cycle
(first group results plus isolated eight); no all-green full regression
claim, and grouped setup failures remain a release stability issue.
Prior diagnostic 24-file wheel install PASS remains a separate result;
full SRF build/install and visual inspection not performed here.

## Parallel acceptance gate

Independent Benchmark remains HOLD. Checked project checkpoint and
R3c specification still identify missing external authors/reviewers;
no independent submissions or adjudication supplied in this cycle.
No new independent discovery/verification metrics. Prior external
TOML and packaging compatibility results retained without extrapolation.
No additional benchmark infrastructure. No Codex, real research
materials or new dependency. Final Regression & Acceptance has full
suite execution evidence but remains HOLD on Tcl/Tk grouped stability,
full product packaging/installation and remaining product gates.
Alpha NO-GO. Next practical diagnostic: isolate the ordering or state
interaction producing Tk initialization failure in group 2, then
re-evaluate the exact grouped regression without replacing failing
results with reruns. Keep independent gate separate.
