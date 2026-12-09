# PHASE 16.8A - Reviewed rule metadata registry

Date: 2026-12-09
Status: bounded offline in-memory registry locally accepted; remote publication verification follows.

## Implementation and trust boundary

ChatGPT implemented routine registry storage, schema, authored metadata, public exports, all independent tests and release documentation. No Codex run was necessary for this storage-only phase; complex evidence assessment belongs to Codex in 16.8B.

New src/srf/knowledge/rule_registry.py defines frozen strict RuleDescriptor and RuleRecord, canonical semantic SHA-256, exact version lookup, deterministic listing, latest revision and atomic JSON bundle import. Limits: 256 KiB, 64 descriptors per bundle, 1024 total revisions, finite bounded fields. Canonicalization sorts unordered metadata collections, rejects duplicates, and includes the versioned schema. Raw JSON bytes are not retained. Existing exact revision imports are idempotent; same revision with changed content and new historical revisions below the latest are rejected. The registry is single-thread-owned, in-memory only, with no disk or network I/O; no persistent revision history across process restart yet.

Seven compiled metadata records describe existing guided verification rule IDs, methods, member counts and security properties. Tests compare these against the native catalog. Requirement, alternative and abstention labels are bounded authored summaries, not complete native proof predicates. CWE/OWASP labels on access/disclosure rules are classification metadata; uncertain business mappings are left empty. No new vulnerability classes implemented.

External descriptors cannot claim review, native binding, digest authority or dispatch. Only metadata_only is importable. All revisions of built-in IDs are reserved case-insensitively; exact lookup of other IDs is case-sensitive. Registry-generated reviewed_builtin describes authored built-in metadata, not independent certification. All records have dispatch_enabled=false. No review/activation or evaluator exists in this phase. Native decision engines are unchanged and remain authoritative. Titles/IDs are bounded inert text, not a credential scrubber. Do not import sensitive information.

## Independent verification

- 66 new focused tests passed in 1.66 s; line coverage 138/138 (100%).
- Exact seven-rule catalog comparison, immutability, canonicalization, reserved-ID impersonation, forged review/native/code fields, version conflict and rollback, atomic import, strict bounded decoder, no-I/O/no-dispatch checks.
- Full regression: 2270 passed, 1 skipped in 28.20 s. Existing GUI test skipped at tests/test_gui.py:38 because Tcl/Tk session was unavailable (invalid command name tcl_findLibrary). No new failure or skip; no GUI fix made.
- Ruff, scoped format, compileall, pip check and git diff --check passed. Initial test formatting errors were corrected before successful runs.
- No actual target data, active requests or new dependencies. Test coverage is not production accuracy.

## Next step

16.8B: finalize the concrete typed evidence input/output API and delegate only its pure algorithm to Codex at High. Proposed contract docs/specs/PHASE_16_8B_EVIDENCE_GATE_ALGORITHM.md. ChatGPT owns adapter verification, tests, integration and release. 16.8C integrates native registry metadata. Persistent storage, explicit review/activation, passive discovery, finding promotion, live NVD access, NVD affected-data evaluation and 16.6.2B remain outside this accepted slice.
