# PHASE 16.9A - Passive catalog acceptance

Date: 2026-12-10
Status: accepted as native-signal projection only.

Recovered clean baseline c43c133026dc7ad2cec3b44a812dba123e9f2f0e and
matching origin/main. ChatGPT implemented passive_catalog.py, public analyzer
exports and independent tests without Codex. Existing analyzer logic unchanged.
Initial 12 tests passed (96% line coverage), then 17 passed (99%). Added
failed-stage handling test and reran all checks. Final focused suite:
18 passed in 2.19 seconds; 101/101 executable lines covered (100%).
Full regression: 2568 passed, 0 failed, 0 skipped in 29.78 seconds.
Ruff, scoped format, compileall and pip check passed. Import order/format
issues corrected during implementation.

Synthetic real-import tests cover review-only labels, normal success,
mixed and unknown scope, exclusion precedence, native identity and business
records, all projected transition references, workflow projection with a
synthetic custom native profile, truncation, async records, invalid references,
duplicate rows, cap, invalid acceptance, partial capture, failed stage,
model constraints, public exports and absence of I/O or case mutation.
The standalone API analyzes the complete supplied capture locally and
filters returned signal references; it does not isolate native input scope,
verify raw evidence or execute reviewed rules. No finding, dispatch, new
detector, ranking, GUI integration, real traffic or new dependency. Coverage
does not measure vulnerability detection accuracy.

See docs/specs/PHASE_16_9A_PASSIVE_SIGNAL_CATALOG.md for trust boundaries.
Next PHASE 16.9B: bounded hypothesis model and reviewed rule application
contract, then main algorithm as necessary. ChatGPT handles auxiliary work.
