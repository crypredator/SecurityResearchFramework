# Local distribution allowlist and exact archive acceptance

Date: 2026-12-13. Local Commander. HEAD 924aab57a237a583261c999a4a7013497aea40aa.
Remote main unchanged; review/r2-r3-artifact-privacy verified at
9b2ba768d4196f8f23798d358f7d81fdeaac4705. Dirty worktree preserved.
No production/test edits, no full product archive or publication.

## Frozen local component manifest

Created docs/specs/LOCAL_DISTRIBUTION_ALLOWLIST.json (schema version 1,
4113 bytes, SHA256 d9fd41e20e615a444aef4f32c838ba4aa90a23276a605d7e2ec0ed6d50494f76).
Exact 24 paths and SHA256 values taken from previously accepted
FINAL_LOCAL_CLEAN_INSTALL.md, not regenerated from unreviewed content.
Confirmed all 24 current source hashes match those previously recorded,
files are not symlinks, resolved paths remain inside src.
Scope is local_review_components_diagnostic_only; full_product_approval
and publication_approval explicitly false. No automatic release approval.

## Actual offline archive check

Read the manifest and verified its SHA256 and all 24 pinned source
files again. Created temporary project with only those files and
synthetic README plus diagnostic pyproject metadata. Distribution
srf-local-components-diagnostic 0.0.0, packaging>=24.2,<27, explicit
regular-package discovery, include-package-data=false. No full checkout
copy, external config/rules/extensions directory, private HAR, tests or
research materials. Existing base Python setuptools build tooling.
Offline pip wheel --no-index --no-deps --no-build-isolation --no-cache-dir
and setuptools build_sdist.

Actual subprocess exit 0:
- PINNED_STAGE_PASS 24.
- WHEEL_EXACT_CONTENT_AND_RECORD_PASS 28.
- SDIST_EXACT_CONTENT_PASS 33.
- NO_EXTRA_PAYLOAD_PASS.
- TEMP_CLEANUP True.

Wheel: exact 24 source files and four dist-info files; unique names,
all source SHA256, RECORD exact member coverage, hashes and lengths
validated. Sdist: exact 24 source files, synthetic README, pyproject,
setup.cfg, PKG-INFO and five egg-info files. Regular files and directories
only, no duplicate members; all source hashes and synthetic README/
pyproject bytes checked. No unexpected payload. Temporary project and
archives removed. No new installation performed; the prior 24-file
wheel installation remains separate historical acceptance evidence.

## Disposition

Scoped local component distribution manifest and archive content PASS.
The 129 remaining discovered Python modules are not included in this
diagnostic allowlist; exclusion is not a finding of a defect in them.
The full SRF distribution composition, review/approval and clean install
are still unestablished. Manifest does not alter setuptools configuration
or enforce full-product release policy. No archive delivered or retained.
Configured 4506/4506 regression remains previous measured result; no
new pytest run. Independent Benchmark remains HOLD pending independent
inputs/reviews/holdout. Full Final Regression & Acceptance HOLD,
Alpha NO-GO. No Codex, actual research data, new dependencies, commit/push.
