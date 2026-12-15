# H13c - Authored conditional reasoning diagnostic V11

Date: 2026-12-11. Scope: synthetic offline evaluation only.
H13b2 accepted locally. Alpha NO-GO. No Codex for test/benchmark work.

## Evaluation contract
Freeze scripts/conditional_reasoning_v11.json before first execution.
SHA256 7f132683faeea198a4176f82c8b8b8faf36d931cae681bd564b49557d84810f8.
Four authored main HTTP captures with nine scenarios per capture:
I01 owner, I02 operation, I03 property, D01 credential target propositions.
Independent fixture policy documents/overrides kept outside HTTP capture.
Explicit selected question family/kind, target position and locators.
Receipt-bound IDs are resolved against fresh source; D01 exact redacted
detector locator is resolved from its known field and detector code.
The rule/property, policy values and expected outcome labels are authored,
not obtained from native outcomes. All targets are synthetic .invalid.
Assert identical raw digest across all nine scenarios of each profile.
No network, source mutation, authority, confirmation or suppression.
Context-specific outcomes must match by context digest, not by sort order.
Opposed contexts must differ by one declared premise and yield invariant
reasoning on reversed scenario order. No causal inference.
H13a and H13b2 rows preserved, exact source membership and excluded
members checked; H13b1 separately covered by existing tests.
Nine controls: incorrect question/rule/locators/raw/scope, unsupported
tenant/nested/noncredential/business window, retain H12 interleaving.
Score exact conclusion AND per-context outcome, separately score conclusion
and controls. Target 36/36 and 9/9; CLI nonzero if target not met.
This is a narrow authored diagnostic, not independent holdout or real FPR.
Four main HARs are not 36 independent captures. Reused V10 capture builder
and current native redacted evidence adapter are dependencies.

## Documented post-run errata
Initial corpus wrote support-and-missing outcomes in reverse context order
for four profiles. Preserve original bytes/hash and original score.
Separate frozen scripts/conditional_reasoning_v11_errata.json
SHA256 501f9efb96df15f89a5fb043915ce7bffa393ed08e62af40368eb5334bab680f.
Only association of the same expected statuses to contexts is corrected;
no outcome category or aggregate conclusion changes. Report both scores.
Do not classify remaining native coverage abstentions as correct merely
to pass the target. Post-run string-ID isolation checks separate from score.
Record known limitations as regression assertions, not a passed benchmark.
No changes to V1-V10, native rules, privacy gates or Discovery algorithms.
