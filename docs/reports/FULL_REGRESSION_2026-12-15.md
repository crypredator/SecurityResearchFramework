# Full configured regression after persistent display profiles

Date: 2026-12-15. Local Commander v0.3.87, authorized Windows workstation.
Branch phase-16-9c-review-discovery; HEAD
924aab57a237a583261c999a4a7013497aea40aa.
Existing dirty tree preserved (26 modified, 266 untracked before this
documentation update). Remote main verified at the same HEAD.
Remote review/r2-r3-artifact-privacy verified at
97329d2f58793468c8a2000e021d481d58075775; GitHub connector independently
confirmed 8 ahead / 0 behind main, 99 changed files. Local main is older;
no checkout, commit or push.

## Baseline and configuration

Recovered AGENTS.md and current final checkpoint entries. Verified SHA256
of the four files in PERSISTENT_DISPLAY_PROFILES_ACCEPTANCE.md against
the report; all matched. No implementation or test edits in this cycle.
Python 3.12.6 x64 project venv. TCL_LIBRARY and TK_LIBRARY explicitly
pointed to the base Python312 tcl/tcl8.6 and tcl/tk8.6 directories.
Sorted tests/test_*.py paths divided into seven disjoint groups of at most
25 files, each in a fresh Python process. Recursive count also 154 modules.
pytest -q -rs --tb=short --capture=sys -p no:cacheprovider.
PYTHONDONTWRITEBYTECODE=1 for the regression.
A Python audit hook blocked non-loopback socket.connect and selected
external socket name-resolution events; zero blocked events in every
group. This is not OS-level network isolation or proof of child process
network behavior. No intentional active target requests.

## Results

| Inclusive sorted file indices (zero-based) | Passed | Failures/errors/skips | Exit | Seconds |
|---|---:|---:|---:|---:|
| 0..24 | 794 | 0 | 0 | 18.36 |
| 25..49 | 943 | 0 | 0 | 25.36 |
| 50..74 | 593 | 0 | 0 | 9.20 |
| 75..99 | 753 | 0 | 0 | 17.99 |
| 100..124 | 446 | 0 | 0 | 10.65 |
| 125..149 | 802 | 0 | 0 | 12.26 |
| 150..153 | 228 | 0 | 0 | 5.60 |
| Total | 4559 | 0 | all 0 | 99.42 |

Local Commander regression operation bac7c657-d474-43c6-bc13-d9e805cc6c01:
finished, exit 0, not timed out, FAILED_GROUPS=0.
Sum of reported pytest times, not wall-clock duration.
Previous configured 4506 result retained as history (+53 tests).

Static checks (operation 7018cb38-71fc-43ec-bc4b-8eb2bb9d1094):
ruff check . PASS; ruff format --check . PASS (628 files);
compileall -q src tests scripts PASS; pip check PASS;
tracked git diff --check PASS with pre-existing CRLF/LF warnings.
No source or test changes; no new dependencies or Codex invocation.

## Disposition

Configured full regression PASS for the current local working tree.
Not a single-process or default FD-capture PASS. Prior intermittent Tk
errors are not erased; default Tk stability and manual visual checks
(including normal launcher restart) remain open. No full product
distribution/install acceptance, new Independent Benchmark or new
independent precision/recall metrics. Full research profiles remain
unimplemented. Alpha NO-GO. No private research data read or published.

Next engineering step: define the bounded Research Profiles editor
contract and inspect existing configuration/authorization interfaces,
keeping display settings separate and preserving default empty scope
and disabled active execution. Full installation, manual visual review,
default Tk stability and independent evaluation remain separate gates.
No publication without authorization under AGENTS.md.
