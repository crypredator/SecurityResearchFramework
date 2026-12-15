# Persistent Display Profiles — scoped acceptance

Date: 2026-12-15. Local Commander. Local HEAD
924aab57a237a583261c999a4a7013497aea40aa; existing dirty worktree
preserved, including intervening unrelated source/test changes.
Remote main unchanged; review/r2-r3-artifact-privacy verified at
97329d2f58793468c8a2000e021d481d58075775.

## Implementation

New display_profile_store.py persists only the two enumerated display
presets in a dedicated canonical JSON file (schema_version 1, profile
standard or compact). Reads at most 129 bytes; accepts exact canonical
representations only, regular file check, rejects malformed or extra
fields. Missing file defaults to Standard without a write. No research
data, credentials, scope or analyzer settings accepted. Save uses a
temporary sibling file, flush/fsync and os.replace; failed replacement
keeps the previous file in the tested failure case, cleanup best effort.
This is not a filesystem sandbox or a guarantee against concurrent or
hostile directory changes, nor a crash-durability guarantee.

Normal GUI main() selects %LOCALAPPDATA%/SRF/display.json when the
environment variable is an absolute path, otherwise session-only.
Application accepts an explicit settings_path for local embedding and
tests; default None remains session-only. No settings created at startup.
Apply saves before changing geometry; save failure retains the previous
profile and reports a fixed message. Corrupt/unreadable file yields
Standard and startup warning without rewriting the file. Explicit
successful Apply can replace corrupt preferences. Manual resizing is
not persisted; only the chosen preset. No new dependencies.

## Acceptance

14 new tests: path selection, round-trip both presets, malformed,
oversized and unexpected fields, directory rejection, failed replace
and cleanup, new actual Tk Application restoring Compact, corrupt
startup and failed Apply. Temporary paths only, no actual user settings
modified by tests. Initial 14/14 PASS, with one Ruff E501 and format
issue in app.py; fixed formatting. Final eight-module GUI profile:
65 passed in 3.50s, zero failures/errors/skips, exit 0. Explicit Tcl/Tk
child paths, SYS capture. Scoped Ruff, format, compileall, pip check,
tracked git diff check PASS; existing line-ending warnings remain.

SHA256:
59bd03c700820299d532faa4aa79104a7618a92c3f9cb6c26df851fe0c44efe5 src/srf/gui/display_profile_store.py
20ea9e6538831a64570544f9256673afe6092b5201f233f3734d4e3b3d092b6c src/srf/gui/profile_preferences.py
d0f5c74fdaad71374e6e1448043888af72e011f5e768fd93039af1af5b4fceec src/srf/gui/app.py
a3e90e4cd9353e8222f4a4de1a202614cce67f2689602b69fbaaf65631f0e488 tests/test_display_profile_store.py

## Disposition

Persistent display preferences scoped PASS. Actual restart via normal
user GUI launcher not manually verified; test creates a fresh Tk
Application with the same temporary settings path. No full product
regression after latest edits; 4506 remains historical. Full research
profiles, full product distribution/install, independent benchmark,
visual acceptance and default Tk stability remain open. Existing
24-file diagnostic allowlist unchanged. No Codex, actual research data,
commit/push or external target actions.
