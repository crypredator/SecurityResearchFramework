# Profiles — session-only display preferences acceptance

Date: 2026-12-13. Local Commander. Local baseline HEAD
924aab57a237a583261c999a4a7013497aea40aa.

## Scope and design decision

Profiles previously showed Not implemented. No dedicated GUI profile
editor specification found in the inspected project specs. Existing
research profiles are source-bound analysis inputs, not arbitrary
display preferences. This change implements display profiles only,
not research-profile authoring, scope editing or analyzer configuration.

New src/srf/gui/profile_preferences.py provides two enumerated presets:
Standard (1280 x 800) and Compact (960 x 640). Read-only selection and
explicit Apply display profile button. Last applied preset is retained
in Application memory across section navigation; manual resizing is
permitted. No persistence, file IO, credentials, data import or network
actions. Unsupported values rejected. app.py initializes standard,
renders the Profiles panel and applies only window geometry plus the
session display preference. No controller or analysis logic modified.
The UI explicitly distinguishes these presets from research profiles.

## Verification

New tests/test_profile_preferences.py: three real Tk tests covering
both geometries, explicit apply, navigation persistence, unchanged
local HAR form, controller/session identity, invalid value rejection,
and no start/start_review invocation. First run 2 passed/1 failed:
test incorrectly compared Tk's index object directly to a string.
Corrected test to ttk.instate(["readonly"]); production control
unchanged. Seven-module focused GUI regression 51 passed in 3.89s,
zero errors/failures/skips, exit 0. Explicit Tcl/Tk child paths and
SYS capture. Scoped Ruff, format, compileall, pip check and tracked
Git diff check PASS (existing CRLF warnings).

SHA256:
19efb68b51671c9dc185056499c9096806c6aad195535278a492676db2374bc6 src/srf/gui/profile_preferences.py
486b43ecb034cd7b56957c72e10ca90233670e7ca85a48d3c128c53afceba55a src/srf/gui/app.py
edf8001219040bd9cd06fd7311a980940b1dc1980cd4bcf5fba7f99241b7a0cb tests/test_profile_preferences.py

## Disposition

Display Profiles scoped PASS. Research profile editor and persistent
settings not implemented. Full product GUI, installation, default Tk
stability and Independent Benchmark remain open. Prior 4506 full
configured regression predates these edits; no new whole-suite PASS.
The 24-file local diagnostic allowlist excludes app.py and the new
preferences module; it remains a separate unchanged scope.
No new dependencies, Codex, active testing, actual research data,
local commit or push. No new GitHub publication in this cycle.
