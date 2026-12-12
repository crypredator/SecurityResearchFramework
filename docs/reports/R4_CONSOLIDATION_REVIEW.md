# R4 consolidation - isolated manual rating component

Date: 2026-12-12. Local branch phase-16-9c-review-discovery.
Local HEAD and remote main: 924aab57a237a583261c999a4a7013497aea40aa.
Remote review/r2-r3-artifact-privacy: ef9b7d7122b527700ee53fd6beb9ea734c873ace.
All six candidate paths absent from the verified non-truncated remote review
tree 2adae121b911aa8039de8daac89d174e3617ac23. No remote writes.

## Isolated verification

Copied exactly nine files into a newly created temporary directory:
the three unchanged baseline package __init__.py files (srf, srf.storage,
srf.gui), three candidate source modules and three candidate test modules.
Ran the project's Python with -I, explicit temporary src path, pytest
plugin autoload disabled, importlib test import mode and temporary
rootdir/confcutdir. Asserted srf and all three candidate source modules
were loaded from the temporary directory. No other project source copied.
The same installed Python environment was used; not a clean-install or
independent OS validation. The temporary directory was automatically
cleaned up. No real ratings or research data copied.

Initial invocation failed with a Python syntax error caused by quoting
through Windows PowerShell, before tests ran. Corrected script delivery
via stdin; isolated import assertions PASS, 98 tests passed in 0.34s,
zero failures/skips. Prior combined local integration result: 186 passed,
not re-run here. Tracked git diff --check PASS with existing CRLF warnings.

## Standalone candidate (six additions)

SHA-256 pinned after successful isolated run:

- src/srf/storage/manual_review_record.py
  8b36e2423a84a7ce880da1cc2ad2e729153ab43a1048a88fb9d64660249c6205
- src/srf/storage/manual_review_file.py
  d98bab625363624d0ca8e315cfed0b4701111d6820aea7e63c8ff6a1fb7351d8
- src/srf/gui/manual_review_window.py
  8d448df0bbd993613b5145634e75bcc1daaebf0e246f52b3c1231309bdf7ed2d
- tests/test_manual_review_record.py
  fee88714dbc174ffef6248ece180eb752b4ac66abb0b2a2b7507d6f12e1215d5
- tests/test_manual_review_file.py
  4b610b924c2acb83849b74a5e0427f0ce513a74a59890a53252fc1c3051ed43c
- tests/test_manual_review_window.py
  453f366e80436172af0210eb7017ced068c6fe8a4674e5ec8855494bcb7aa56b

Standalone launch: python -m srf.gui.manual_review_window.
The existing source checkout guard is best effort; the caller must select
an authorized local location outside Git/shared storage. No encryption,
atomic/durable writes, full rationale or independent evaluation claim.

Excluded from this candidate: modified app.py, integration test requiring
the main application, full checkpoint files, unrelated unpublished
changes, actual research files. R4c standalone spec may accompany the
candidate after release review; integrated acceptance reports must not
imply that standalone publication includes main GUI integration.

## Disposition

Standalone candidate isolated diagnostic PASS. No commit, push or release;
separate explicit authorization and final publication/privacy review needed.
Local worktree had 204 changed/untracked entries at session start.
No production edits, full project regression, clean environment install,
visual/native dialog acceptance or independent R3c evaluation. No Codex,
Desktop Commander or external target requests. Local Commander and
GitHub read-only verification used. Alpha remains NO-GO.
Next: isolated release review with explicit authorization and practical
user acceptance; no additional rating infrastructure without a demonstrated
need.
