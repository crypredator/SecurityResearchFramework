# PHASE 16.11A - False positive review disposition

Date: 2026-12-10
Status: accepted bounded standalone workflow policy.

review_false_positives(source, *, raw, manifest, acceptance, selection,
scenarios=(ReasoningScenario(),)) -> FalsePositiveReview

Always recompute the existing conditional native reasoning pipeline from
the original local HAR and explicit scope/rule/context selection. Do not
accept a caller-provided report as authority. Preserve the full conditional
reasoning report and one review action for every submitted context.
The closed disposition table maps blocked to BLOCKED, unresolved to
HOLD_UNRESOLVED, context-dependent to HOLD_CONFLICTING_CONTEXT_OUTCOMES,
conditional support to HOLD_CONDITIONAL_SUPPORT and conditional refutation
to CONDITIONAL_REFUTATION_ONLY. No promotion or global suppression.
The confirmation_allowed and global_suppression_allowed fields are exactly
false. These are local workflow metadata, not global enforcement or a
signed authorization decision.

For each scenario preserve the submitted digest and classify the native
diagnostic into a closed review action: scope/selection, policy context,
context binding, capture coverage, dependency, input/configuration,
conditional support or conditional refutation. Only refuted rows carry a
conditional refutation code, exactly the existing native diagnostic.
A refuted relationship is not proof of a non-authoritative projection;
a consistent outcome is not proof that dual outcomes were permitted.
Do not invent alternative exclusions, counterevidence references or
independently verified policy facts. Existing negative native results
do not materialize proof cases. All unresolved requirements and alternatives
remain in the embedded reasoning report.

Synthetic validation uses seven labelled positive and seven benign controls
from existing native fixtures, plus missing/stale/misbound context controls.
Each benign control matches the existing guided rule's structural shape
but is conditionally refuted by native evaluation. This tests that shape
is not a verdict, not incremental detector accuracy relative to the prior
native engines. No real-world false-positive rate or competitor comparison.

No new semantic detector or complex reasoning algorithm. This is a fixed
workflow projection; no Codex required. No independent proof of policy
authority, automatic context discovery or generic alternative exclusion.
No active requests. Existing GUI verification/assessment entry points
are unchanged and do not yet enforce this review policy. Next 16.11B:
integrate the replayed review gate with the actual verification workflow;
explicitly retain conditional status and prevent bypass/stale-result
promotion, without removing legitimate analyst review semantics.
Then run representative labelled evaluation and final integration.
