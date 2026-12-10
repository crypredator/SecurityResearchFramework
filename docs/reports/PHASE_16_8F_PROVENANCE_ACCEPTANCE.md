# PHASE 16.8F - Bounded source provenance acceptance

Date: 2026-12-10
Status: accepted as a standalone offline source resolver, not semantic proof.

## Implementation and review

Codex created evidence_provenance.py only, confirmed by Git on the prepared
baseline. Its statement of no test execution was not independently audited.
The algorithm builds bounded indexes of the five relevant graph collections,
checks explicit receipt links and blob size/SHA-256, parses strict HAR JSON
once if needed, and resolves direct occurrence-anchored JSON Pointers without
returning extracted values. Graph and source errors fail closed. Derived
evidence and unsupported profiles/selectors do not become resolved raw evidence.
The implementation intentionally substitutes zero for integer JSON values
because it resolves existence only; it is not suitable for semantic comparison.
No algorithmic correction was needed for the tested contract. ChatGPT fixed
two Ruff line-length issues/formatting, expanded the independent suite and
exported resolve_evidence_provenance and its four supporting public models
and error type from srf.knowledge.

## Results

- Original focused suite: 81 passed in 0.98 s; 239/254 lines (94% rounded).
- Final focused suite: 106 passed in 1.08 s; 245/254 lines (96% rounded).
- Added 25 independent test cases, including exact resource bounds, malformed
  graph fields, Unicode, escaped JSON keys, pointer escapes, array index
  validation, source parse count and public exports.
- Full regression: 2550 passed, 0 failed, 0 skipped in 28.69 s.
- Ruff, scoped format, compileall, pip check and public export test passed.
- Earlier preparation Tk skip did not recur.
- No new dependencies, real captures, target requests or external data transfer.

## Limitations and next work

Membership and integrity relative to a supplied local case are not
authentication of that case or exporter. Only raw HAR JSON Pointer node
existence is resolved, not normalized/redacted transformations, native DSL,
embedded body JSON, assertion truth or accepted context authority. No automatic
readiness, authorization, finding promotion, dispatch, GUI or pipeline
integration. All corresponding flags stay false. Existing native engines remain
unchanged. No detection effectiveness benchmark was performed.

Next PHASE 16.9: passive hypothesis discovery. Any integration of provenance
into semantic readiness must use an explicit reviewed transformation/authority
contract; do not promote a source-linked record into a verified assertion.
See docs/specs/PHASE_16_8F_EVIDENCE_PROVENANCE.md.
