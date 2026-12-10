# PHASE 16.8B - API and truth-table checkpoint

Date: 2026-12-10
Status: API, models and independent test contract prepared; Codex pure algorithm pending.

Reviewed current commit 0f6797d, the existing seven-rule Guided Verification catalog, native decision models and registry. The original draft incorrectly treated explicit_analyst_assessment as a pre-review requirement. It is now separated into post_readiness_gates; the readiness evaluator must not require a human decision that logically follows native review.

New strict frozen models in src/srf/knowledge/rule_evidence_models.py define RuleEvidenceSpec, EvidenceBinding, RequirementAssertion, AlternativeAssertion, RuleEvidenceInput and RuleEvidenceAssessment. Evidence references are opaque Digest IDs only. All assertions bind to exact case, scope and accepted-context digests. Verified states require evidence IDs. Limits are 32 requirements, 16 alternatives and 32 evidence IDs per assertion. The evaluator's exact API is specified in docs/specs/PHASE_16_8B_EVIDENCE_GATE_ALGORITHM.md.

Truth table: missing requirement => NOT_READY; verified unmet requirement => NOT_READY; unknown/conflicting requirement => UNKNOWN; missing alternative => UNKNOWN; excluded alternative => support; established alternative => NOT_READY; possible/unknown/conflicting alternative => UNKNOWN; any binding mismatch => UNKNOWN and foreign evidence IDs are excluded. Unresolved evidence outranks known blockers. Duplicate or extra assertions, unsupported native rule IDs, empty/duplicate specs => UNSUPPORTED. READY_FOR_NATIVE_REVIEW requires all requirements satisfied and all alternatives excluded. It never creates a Finding, confirms a vulnerability, or dispatches a native engine. The future ChatGPT adapter must resolve exact compiled registry identity and validate evidence provenance before invoking the pure evaluator; the algorithm itself does not authenticate assertions.

The seven compiled built-in descriptor revisions were advanced from 1 to 2 because the descriptor semantics changed; native engine IDs keep their v1 suffix. The registry was introduced in the immediately preceding phase and has no persisted production history. This preserves immutable revision identity.

66 registry tests passed. Full existing suite excluding the new unimplemented test_rule_evidence.py: 2271 passed, 0 skipped, 0 failed in 33.80 s. Ruff, format, compileall and pip check passed. The new independent truth-table/adversarial tests are present locally but are not run or committed until Codex supplies rule_evidence.py. No algorithm has yet been implemented or accepted.

Next: user runs the narrowly scoped Codex prompt in Extra High mode; Codex may edit only src/srf/knowledge/rule_evidence.py. ChatGPT will review the diff, extend independent tests, implement the registry trust adapter, run the full suite and publish the completed phase. No target traffic, private captures, credentials or new dependencies.
