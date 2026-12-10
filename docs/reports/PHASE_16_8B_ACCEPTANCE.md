# PHASE 16.8B - Independent acceptance report

Date: 2026-12-10
Status: pure evidence-readiness evaluator independently accepted.

## Scope and implementation

Codex was instructed to create only src/srf/knowledge/rule_evidence.py and reported changing only that file. ChatGPT reviewed the actual Git working tree and source, then independently fixed formatting, completed the public package export and expanded tests. No Codex tests or self-acceptance were relied upon.

The evaluator is pure, deterministic and bounded. It accepts exact RuleEvidenceInput and returns RuleEvidenceAssessment. It validates/reconstructs nested strict models, enforces NativeId membership, checks case/scope/context binding equality, separates supporting, blocking and unresolved references, enforces missing/duplicate/out-of-spec handling, applies UNKNOWN precedence over known blockers, sorts all output deterministically and keeps finding_created and dispatch_enabled false.

The built-in descriptor revision is 2. The test originally expected revision 1 despite constructing revision 2; that test expectation was corrected to 2. No production identity or registry revision was rewritten by this correction.

## Adversarial review

Added independent tests for:
- model_construct() bypass with an oversized post_readiness_gates tuple;
- malformed assertions injected through model_construct(), with fixed error and no input echo;
- malformed scalar types, bool revision, wrong collection type;
- over-limit requirement collection and evidence reference set;
- fixed no-cause/no-context errors;
- no Finding or dispatch across READY, NOT_READY, UNKNOWN and UNSUPPORTED;
- public package exports for evaluate_rule_evidence and RuleEvidenceError.

The post_readiness_gates bound has a special safe behavior. The input and output models both cap this tuple at 32 and the result must preserve it unchanged. If model_construct bypasses validation and injects more than 32 entries, no valid RuleEvidenceAssessment can represent the value; the evaluator raises only RuleEvidenceError("invalid_input") rather than truncating or returning a misleading assessment. Other bounded collections/evidence limits that can be represented return UNSUPPORTED with LIMIT_REACHED.

## Verification

- Focused PHASE 16.8B tests: 49 passed.
- Line coverage for rule_evidence.py: 122/122 (100%).
- Full project regression: 2320 passed, 0 failed, 0 skipped, 36.43 seconds.
- Ruff check: passed.
- Ruff format check: passed.
- compileall: passed.
- pip check: no broken requirements.
- Public import smoke test: evaluate_rule_evidence and RuleEvidenceError load from srf.knowledge.
- Pure algorithm tests monkeypatch file open, sockets and subprocess process creation to fail; evaluation still succeeds.
- No new dependencies, target requests, HAR files, private captures, credentials, or external network access.

## Boundaries and next step

This is readiness assessment only. It does not verify provenance of evidence IDs, establish the registry identity/digest trust boundary, invoke native engines, create or confirm Findings, or prove detection accuracy. A caller can construct RuleEvidenceSpec directly, so production integration MUST use a separate adapter that resolves the exact reviewed compiled record in RuleRegistry and validates every evidence reference and case/scope/context binding before calling this pure evaluator.

Next: PHASE 16.8C trusted registry adapter and provenance boundary. Define the adapter input contract before implementation. Codex is not required for this integration layer unless a later isolated complex algorithm warrants it.
