# Research Import Profiles — scoped acceptance PASS

Date: 2026-12-15. Product Integration. Local Commander v0.3.87,
authorized Windows workstation. Local branch phase-16-9c-review-discovery,
HEAD 924aab57a237a583261c999a4a7013497aea40aa.
Existing dirty tree preserved; no checkout, commit or push.
Remote main verified at HEAD and review/r2-r3-artifact-privacy at
97329d2f58793468c8a2000e021d481d58075775; independent GitHub connector
comparison confirms 8 ahead / 0 behind, 99 changed files.

## Implementation and boundary

Contract: docs/specs/RESEARCH_IMPORT_PROFILES.md.
ChatGPT implemented immutable strict three-slot import profiles, bounded
canonical JSON storage with separate research-import.json, explicit Apply
and GUI restore, and a controller adapter to existing ImportOptions.
Standard 32 MiB/10000 normalized entries, Focused 8/1000, Large capture
64/10000. Both limits editable; 1..64 MiB, 1..10000 entries. Import form
retains a per-import byte-budget override. No source path, case identifier,
scope, authorization state, credentials or analyzer settings persisted.
Apply changes future import parameters only; no automatic import,
analysis, review, scope acceptance, or existing Session mutation.
Busy analysis or verification rejects Apply. Normal launcher uses
LOCALAPPDATA/SRF/research-import.json; embedded Application default
session-only. Missing file creates nothing; malformed file retains
original bytes with fixed warning and default profile; failed save
retains previous state. Bounded canonical JSON <=512 bytes, atomic
sibling temporary write, flush/fsync and replace, best-effort cleanup.
Path validation rejects relative, network/device/reserved Windows paths,
and existing symlink/reparse ancestors; not a hostile-filesystem
sandbox or crash-durability guarantee. Importer owns all other limits
and diagnostics; entry limit caps normalization, not source provenance.
No new dependencies, Codex or changes to analyzer logic.

## Independent tests

Initial 34 tests passed in 1.39s. Added local path hardening and one
additional adversarial test following code review. Final 35 new cases
included in six-module GUI/HAR regression: 118 passed in 5.18s, no
failures/errors/skips, exit 0. Existing tests unchanged. Real Tk widgets,
temporary settings only, synthetic HAR actual import with selected limit
one yields partial import with one normalized exchange and no scope
acceptance/review queue. Tests cover strict types/bounds, malformed and
noncanonical JSON, unknown/duplicate keys, oversized input, directory,
relative/network/reparse rejection, failed replacement, restore in new
Application, explicit apply, busy rejection, independence from display
settings and Session, no controller action on Apply, and invalid
controller entry limit. Socket creation/DNS patched to fail in actual
synthetic GUI import test. No intentional target requests.

## Full configured regression

155 recursive test modules; seven disjoint sorted groups of <=25 files
each in fresh Python 3.12.6 processes. Explicit Tcl/Tk child paths,
pytest -q -rs --tb=short --capture=sys -p no:cacheprovider.
Python audit hook denies non-loopback socket.connect and selected
external name-resolution events; zero blocked events in every group.
Not OS-level isolation or proof of child process behavior.

| Sorted file indices | Passed | Failures/errors/skips | Exit | Seconds |
|---|---:|---:|---:|---:|
| 0..24 | 794 | 0 | 0 | 17.98 |
| 25..49 | 943 | 0 | 0 | 23.66 |
| 50..74 | 593 | 0 | 0 | 10.08 |
| 75..99 | 753 | 0 | 0 | 17.63 |
| 100..124 | 478 | 0 | 0 | 10.23 |
| 125..149 | 800 | 0 | 0 | 13.43 |
| 150..154 | 233 | 0 | 0 | 5.88 |
| Total | 4594 | 0 | all 0 | 98.89 |

Regression operation 9429cb8d-43bd-4641-8f11-2ebaa8670887 finished,
exit 0, FAILED_GROUPS=0. Sum of pytest times, not wall-clock.
Prior 4559 result historical. Static checks operation
18f1f3a5-65a2-4c27-9f88-5a0f2c56ea4b: Ruff check . PASS,
Ruff format --check . PASS (633 files), compileall src/tests/scripts
PASS, pip check PASS, tracked git diff --check PASS; existing CRLF/LF
warnings retained. No private research data inspected or published.

## SHA256

- src/srf/gui/app.py dfa322f0db48cec923503c285fa3cd41be58260a87262ba09b0264a966b81e0e
- src/srf/gui/controller.py 36da96d989060ba7be105c8297fb6d9f4e6dcf065af498c7a05864e38058d499
- src/srf/gui/profile_preferences.py e3fb7afb017f34a09befd1e6d6f811ba19278ab7a30261a92499e5367b7f2ec9
- src/srf/gui/research_profile_store.py 4e449928a09446906bf2f0d4898af6a12c0da3abf896311c8a15860971f7a901
- src/srf/gui/research_profile_view.py 022afbcd6fb9ce833638671975bc3044d3236e374e48877a5a9a0bb3312163ac
- tests/test_research_import_profiles.py 01932e9a4059d556f4c8ca3d9b46d67e6dc11445634ae3489e04ebff09bb3768

## Disposition

Research Import Profiles scoped PASS. Full analyzer-policy profile
authoring and arbitrary names not implemented; no claim of general
Research Profiles completion. Selected bounded slots and defaults are
engineering decisions for Alpha, not a user-approved new scope.
Next Product Integration step: functional end-to-end workflow and
normal launcher/visual acceptance in both display profiles, including
the import profile controls; assess remaining Alpha profile requirements
without duplicating analyzer configuration. Manual normal launcher restart
and visual checks, default FD-capture Tk stability, full distribution
and clean installation, independent evaluation and precision/recall
remain open. Alpha NO-GO. No publication without authorization.
