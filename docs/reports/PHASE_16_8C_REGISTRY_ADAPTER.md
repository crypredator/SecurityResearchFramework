# PHASE 16.8C - Compiled Rule Identity Adapter Acceptance

Date: 2026-12-10
Status: accepted as a rule metadata trust adapter; not accepted as evidence provenance validation.

## Implementation

Added RegisteredRuleEvidenceInput and evaluate_registered_rule_evidence(registry, request). The adapter does not accept a caller-provided RuleEvidenceSpec. It revalidates the request and resolves the exact rule/revision in the caller's RuleRegistry, then compares the result with a fresh compiled RuleRegistry. It requires exact compiled descriptor equality, recomputed SHA-256 digest, reviewed_builtin, compiled_native_catalog, native_rule_id matching the rule ID, existing_evidence_gate capability and dispatch_enabled=False. It then projects the compiled descriptor into RuleEvidenceSpec and calls the pure readiness evaluator.

All seven existing compiled rules pass through this entry point. Imported metadata-only rules, wrong revisions/digests, unknown IDs, forged records/authority flags, mutated descriptor capability and corrupted registry internals are rejected. Fixed errors have no exception context or input echo. Registry contents are not mutated.

## Independent tests

- 20 adapter-specific tests passed.
- Adapter line coverage: 50/50 (100%).
- Full regression: 2339 passed, 1 skipped, 0 failed, 36.82 seconds.
- Ruff, format check, compileall and pip check passed.
- No new dependencies, target requests or external network activity.

## Explicit limitation

The adapter authenticates the rule descriptor only. It does not prove evidence IDs exist in ResearchCase, validate Evidence selectors or raw source content, authenticate assertion states, or establish authorized target scope. EvidenceBinding values remain caller-supplied and only compared consistently by the pure evaluator. Current ResearchCase and AcceptedContext models do not provide one generic authorized target-scope object; no synthetic authorization scope is invented.

Next: PHASE 16.8D must define and test exact evidence membership/provenance and explicit authorized-scope binding using ResearchCase, receipts, occurrences and an authoritative scope object. Until then, the adapter must not be described as a complete evidence trust boundary.
