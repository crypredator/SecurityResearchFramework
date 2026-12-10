# PHASE 16.8C - Compiled Rule Identity Adapter

Date: 2026-12-10
Status: implemented and independently tested; evidence provenance and scope attestation remain separate.

## 1. Purpose

Expose a registry-bound entry point that does not accept a caller-authored RuleEvidenceSpec. It accepts only a rule identity, expected descriptor digest, evidence binding and normalized assertion models. It resolves the identity against both the supplied local RuleRegistry and a fresh compiled native catalog, then projects the exact compiled descriptor into the pure 16.8B evaluator.

Public API:
- RegisteredRuleEvidenceInput
- evaluate_registered_rule_evidence(registry, request)

The low-level evaluate_rule_evidence(request) remains a pure algorithm and is not itself a registry trust boundary.

## 2. Trust checks

The adapter requires:
- exact RuleRegistry and RegisteredRuleEvidenceInput types;
- full request revalidation from a Python-mode dump, including nested assertions;
- exact lookup by rule_id and revision;
- exact RuleRecord equality with the same identity from a fresh RuleRegistry compiled catalog;
- exact built-in flags: compiled_native_catalog, reviewed_builtin, native_rule_id == rule_id, existing_evidence_gate and dispatch_enabled is False;
- descriptor identity and revision equal the request;
- recomputed descriptor_digest equals both registry record digest and caller-supplied digest.

Unknown rule IDs, unknown revisions, imported metadata, mismatched digest, mutated built-in records, and corrupted registry state are rejected with fixed RuleEvidenceError codes. The adapter does not mutate the registry. Extra metadata-only imports may coexist; they cannot be elevated or passed as native rules.

The adapter never dispatches native engines, creates Findings or modifies analyst assessments. READY_FOR_NATIVE_REVIEW remains a readiness state only.

## 3. What this adapter does not prove

This is a compiled rule identity adapter, not an evidence provenance or authorization-scope adapter.

It does NOT:
- prove that evidence_ids exist in a ResearchCase;
- inspect or hash HAR, HTTP messages, local source bytes or Evidence selectors;
- verify that an assertion state (satisfied/excluded/etc.) is semantically correct;
- authenticate the caller's EvidenceBinding.case_id, scope_id or context_digest;
- establish that a target or operation is in the user's authorized testing scope;
- infer that an accepted fixture document is a real program's authorization policy.

The current ResearchCase stores Evidence references and source occurrence links, while AcceptedContext binds a local case to a digest of an accepted context document. There is no single generic authorized target-scope object in the current core model. Therefore this adapter deliberately does not invent a scope digest or claim that EvidenceBinding.scope_id proves authorization.

A later Evidence Provenance Adapter must define a concrete source for each binding component, verify evidence IDs against the immutable ResearchCase and receipt/occurrence graph, bind evidence to the exact accepted context, and consume an explicit authorized scope object. It must not infer authorized_scope merely from AcceptedContext or from the caller-supplied digest.

## 4. Defensive behavior

- Bypassed Pydantic construction is revalidated by dumping to primitive Python values and rebuilding the strict request model.
- Fixed errors are raised outside exception handlers so the public error has no chained context or input echo.
- Registry lookup corruption, forged review flags, forged capability and descriptor digest failures are rejected.
- The adapter only uses local in-memory RuleRegistry and hashing/serialization; no filesystem, network, subprocess, clock or native engine access.

## 5. Independent tests and verification

tests/test_rule_evidence_adapter.py covers all seven compiled rules, exact revision/digest, unknown IDs/revisions, imported metadata rejection, registry record tampering, authority flag re-checks, descriptor digest failure, corrupted registry, exact type checks, direct pure-input rejection, model_construct revalidation, extra-field rejection and no-I/O/no-dispatch behavior.

Focused adapter tests: 20 passed; line coverage 50/50 (100%).
Full project regression after this phase: 2339 passed, 1 skipped (existing Tk desktop test unavailable because tcl_findLibrary is not available in the test session). Ruff, format, compileall and pip check passed. No new dependencies, target traffic, HAR, private captures or external network access.

## 6. Next phase

PHASE 16.8D - Evidence Reference and Scope Binding Adapter. Before implementing it, define the exact mapping from existing ResearchCase evidence/receipt/occurrence objects, accepted context and an explicit authorized-scope object to EvidenceBinding and the normalized assertion states. Do not claim provenance validation until this mapping and its adversarial tests exist.
