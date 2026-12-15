# Final package layout and release privacy audit

Date: 2026-12-13. Local Commander, HEAD 924aab57a237a583261c999a4a7013497aea40aa.
Remote main unchanged; review/r2-r3-artifact-privacy verified at
9b2ba768d4196f8f23798d358f7d81fdeaac4705. Working tree already dirty.
No production or test changes, no full product archive, no commit/push.

## Observed package discovery

Read current pyproject.toml and existing packaging contract tests.
Source layout: src, include srf and srf.*, regular packages only,
include-package-data=false, no explicit package-data/data-files mapping.
No MANIFEST.in. No build or dist directory at audit time.

Independent directory enumeration and actual base setuptools
find_packages(where='src', include=['srf','srf.*']) agreed:
- 9 regular packages.
- 153 Python module files in discovered packages.
- 107 tracked Python module files.
- 46 untracked Python module files.
- No non-package source directories or non-Python source files
  after excluding __pycache__; no symlinked discovered module files.

This is actual discovery and source inventory, not archive member
verification. Git tracking status is not a setuptools inclusion rule.
Building from this dirty tree could include all discovered Python
modules, including untracked work. Tracking does not establish safety,
review status, or release approval.

## External material inventory and boundary

Metadata-only counts (excluding __pycache__):
- config: 1 file, tracked, YAML.
- rules: 1 file, tracked, .gitkeep.
- extensions: 28 files, 9 tracked. Includes source/build outputs,
  JAR/class files and one untracked HAR, among other file types.

No HAR body, research content, certificates or binary archive contents
read. No files moved, deleted, published or copied into a distribution.
Current configuration declares no inclusion of these external
directories in package data. That is not proof of actual wheel/sdist
exclusion; do not broaden inclusion to the entire extensions directory
or infer that an untracked capture is harmless. README documents
editable development installation and separate extension documentation.
External resource installation requirements remain unverified.

## Runtime dependency inventory

Working VENV reports:
- httpx 0.29.0
- pydantic 2.14.4
- PyYAML 6.0.4
- rich 15.0.0
- packaging 26.4

All five direct dependency versions satisfy current pyproject
constraints. This is installed metadata compatibility, not a clean
dependency resolution or installation result. Previous pip check
and 24-file local diagnostic installation remain historical.
The metadata discovery and dependency subprocesses both exited 0.
The combined PowerShell command ended 1 during optional lookup of
absent setup/manifest files; no claim that its aggregate exit was 0.

## Disposition

Package discovery audit PASS; full release content approval HOLD.
A reviewed, frozen distribution allowlist and explicit separation of
research materials are required before any release packaging. Do not
interpret current package discovery settings as a privacy allowlist.
No full product archive created, no full clean install or visual
acceptance performed. Configured regression 4506/4506 remains the
previous recorded result, not rerun here. Independent Benchmark HOLD:
no new independent materials or metrics. Final Regression & Acceptance
overall HOLD. Alpha NO-GO. No Codex or new dependencies.
