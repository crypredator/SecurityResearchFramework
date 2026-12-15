# V7 — paired policy-question coverage diagnostic

Frozen before first analysis: scripts/policy_question_holdout_v7.json
SHA-256: 2f2d40dcdc79fe0eb72ba87b8bbecb4d1f658885fb71d5d4d987738066d53ed5
Published base: 924aab57a237a583261c999a4a7013497aea40aa
H1a/H1b are accepted locally, unpublished.

Four synthetic GET-only HARs, 24 physical occurrences. Each occurrence
has two hypothetical oracle worlds with exactly the same captured bytes.
Labels violation/benign/unknown and target question kind are stipulated
by the author, not independently attested backend truth. The author
knows H1b; this is a new post-implementation diagnostic, not blind,
external, representative or a measurement of actual vulnerability recall.

Use V6 make_har on visible fields only. Oracle metadata never reaches
the analyzer. Analyze each physical capture once using the public
build_policy_question_review with exact accepted host scope. Require
complete physical import, exact row/message correspondence, no case
mutation or authority promotion. Disable sockets/DNS during analysis.
Report physical import completeness and analytical incompleteness.

## Fixed metrics
- Prior inventory: any native_task/structural/business_data membership.
- Broad inventory: prior OR A1 reference OR G3b identity membership.
- H1b question inventory: at least one emitted review question.
- Union: prior OR H1b question inventory.
- For each inventory and each world separately, summarize marked
  modeled violations, benign and unknown, unique occurrence workload,
  labelled yield and modeled review coverage (reuse V1 summarize).
- Exact target-kind coverage for modeled violations: emit the oracle's
  kind (object_policy, tenant_policy, function_policy, property_policy,
  sensitive_policy); report separately from any-question coverage.
- Total emitted questions, kind counts and disposition counts.
- Paired flip cases: same physical row, violation in A and benign in B.
  Report number marked in each inventory; identical review output by
  construction, not separate independent votes or confirmed findings.

No threshold tuning, corpus label edits or detector changes after seeing
results. Unsupported categories remain in the denominator of all-kind
coverage, with supported-only exact coverage additionally reported.
A question on a benign row is review workload, not a false positive
finding. No claim that question selection proves rule applicability.
Hash guard allows only LF/CRLF checkout equivalence. Test oracle
isolation, deterministic accounting, tamper rejection and exact scope.
No Codex, network requests, real credentials or active target testing.
