# R5b - reviewed component distribution content diagnostic

Date: 2026-12-12. Baseline HEAD: 924aab57a237a583261c999a4a7013497aea40aa.
Scope: selected R2 integrity and R4 manual rating components, not full SRF.
Predecessors: PACKAGING_READINESS_R5.md, R4_CONSOLIDATION_REVIEW.md.

## Build inputs and isolation

Re-read the current R2 modules and four package initializers. Copied exactly
ten pinned Python source files into a temporary project. R4 module hashes
match the previously reviewed consolidation manifest. Used the current
build-system and package discovery settings from pyproject.toml; deliberately
replaced project metadata with diagnostic name
srf-local-components-diagnostic version 0.0.0, no dependencies or CLI
entrypoint, and a temporary non-sensitive README. No full worktree copy,
actual capture, credentials, research output or test data in archives.

Pinned source SHA256:
19e8d3dd6e7c7eb49ce26aac00e2464ab55750d7a000680aea7167180daf9b30 srf/__init__.py
7de04213ad50a05bf08392e042481d802adb5bbc8c9a901c435ee062195b9b88 srf/gui/__init__.py
945c4564ea7e31ca27645da18968feeb3ea567fffc230ba987e4dc8ec5da82b5 srf/storage/__init__.py
f764cb3e3d035b095ffe65d7430e247c0530831c1cff26ff43718e0e15720ca3 srf/integrations/__init__.py
20f2b4c17a56e86bba1fe744296761827c88d07c2c99f0ffe27830e4775ae5ab srf/integrations/artifact_integrity.py
6af1511c9459591a3cc5c59db834f30f3a3c3be2223cd0e86095684972d1a442 srf/integrations/local_artifact_input.py
0d4d4720b8084b6ecd8daa5197d6829a69ef1cecac9dc0b55b76ccacf0cc9771 srf/integrations/artifact_metadata_export.py
8b36e2423a84a7ce880da1cc2ad2e729153ab43a1048a88fb9d64660249c6205 srf/storage/manual_review_record.py
d98bab625363624d0ca8e315cfed0b4701111d6820aea7e63c8ff6a1fb7351d8 srf/storage/manual_review_file.py
8d448df0bbd993613b5145634e75bcc1daaebf0e246f52b3c1231309bdf7ed2d srf/gui/manual_review_window.py

Existing base interpreter tooling used. First attempt built wheel but failed
at sdist because -I excluded setuptools from import resolution. Repeated
using ordinary base interpreter for the build backend. Installed runtime
was still isolated with Python -I -B. No changes to working VENV.
Wheel built with pip wheel --no-index --no-deps --no-build-isolation
--no-cache-dir. Sdist built by setuptools.build_meta.build_sdist.

## Observed results

Corrected run exit 0:
PINNED_SOURCES=PASS count=10
WHEEL_BUILD=PASS
SDIST_BUILD=PASS
WHEEL_EXACT_CONTENT=PASS files=14
WHEEL_RECORD=PASS
SDIST_EXACT_CONTENT=PASS files=18
INSTALLED_COMPONENT_SMOKE=PASS
No broken requirements found.
TEMP_CLEANUP=PASS

Wheel exact member set: ten pinned source files and four dist-info files
(METADATA, WHEEL, top_level.txt, RECORD). Checked member uniqueness, pinned
source hashes, RECORD member set, digest and size of each non-RECORD
member, empty self-hash and self-size.
Sdist exact non-directory member set: ten pinned sources under src,
README.md, pyproject.toml, setup.cfg, PKG-INFO and four egg-info files
(PKG-INFO, SOURCES.txt, dependency_links.txt, top_level.txt).
Checked all non-directory members were regular files, member uniqueness,
exact names and source hashes. No archive extraction outside the
temporary project. Installed the diagnostic wheel with pip --no-index
--no-deps --no-cache-dir in a fresh venv without system site-packages.
From a separate temporary runtime directory checked distribution metadata,
editor import origin, synthetic artifact receipt and public metadata
field set, local manual rating round trip and real Tk construction.
All temporary files, archives and venv cleaned up automatically.

## Disposition

Selected-component wheel/sdist diagnostic PASS. This is not a distributable
full SRF release, independent security audit, actual full metadata review,
sdist installation test, full regression or visual usability assessment.
No new pytest result; previous 196 focused tests remain historical.
No persistent distribution artifact or new dependency. No production code
change, publication, commit/push, Codex, Desktop Commander or target
requests. Local Commander used. R3c blocked; full Alpha NO-GO.
Next: consolidate the reviewed changes with explicit publication
authorization and assess full product readiness without treating this
limited diagnostic as a full release.
