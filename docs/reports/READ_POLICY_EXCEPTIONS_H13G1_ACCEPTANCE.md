# H13g1 - Explicit read policy exceptions acceptance

Date: 2026-12-11. Accepted locally. Alpha NO-GO.
Published base: 924aab57a237a583261c999a4a7013497aea40aa.
Branch phase-16-9c-review-discovery. GitHub independently confirmed
main equals local HEAD and origin/main. No commit/push.

## Implementation
New src/srf/engines/read_policy_exceptions.py; exports AcceptedReadPolicy,
ReadPolicyScenario, ReadPolicyOutcome, ReadPolicyExceptionReport and
review_read_policy_exceptions. Separate opt-in policy-description
comparison for one related I01/I02/I03 root target. No native evaluator,
registry, evidence coverage, proof gate, scheduler, discovery, GUI or
persistence change. No native claim, suppression, dispatch or finding.
Reuses fresh source replay, fully matched observed scope, H13b2 question
and rule descriptor binding; exact selected occurrence/message IDs, GET,
URL, revision, two distinct root ordinals, protected ordinal constraint
for capability/property. Strict bounded JSON representation and
application-status semantics, exact typed resource value and selected
field names/type; numeric resource requires explicit sequence_number.
Protected field value is not exported or used as native proof.

Local independently supplied description accepted by exact digest and
scope, <=16KiB/document, <=8 scenarios. Strict unique-key JSON, no extra
fields, exact nested scope booleans. Complete declared same-tenant
authenticated owner or single-role context, explicit exception_state
none/granted/unknown. None requires no grant. Granted requires exact
resource identity/field, protected field, GET, tenant and policy version,
active grant declared valid at observation. Public grant requires no
grantee/grantor; owner-delegated I01 requires exact owner as grantor and
effective subject as grantee, distinct. Incomplete/mismatched/unknown
grant or policy never falls back to deny or permit. No real-time grant
validity, independent policy authority, identity, authorization or
delivery truth verification. No shared cross-tenant, role delegation,
D01, nested or business rules. Conditional permit/deny only the
declared target read policy, not actual execution, native refutation,
whole-question conclusion or proof sufficiency. Other original
members and unverified obligations/alternatives preserved. Aggregates
all permit/all deny or opposed resolved contexts as context dependent;
unresolved without opposition remains unresolved. No cross-context
merging. Export only fixed codes, digests, IDs, ordinals and premise
tokens; no raw document, identity labels or operand values.

## Frozen diagnostic
scripts/policy_exceptions_v12_extension.json frozen before first
implementation, SHA256
eba7057c41828163313b975545f2e2366459c94732b086d0d49e35c2fd2b219d.
35/35 expected aggregate outcomes, 41 individual descriptions,
3 conditional permit, 3 conditional deny, 3 context dependent,
26 unresolved; 9 declared permit, 6 declared deny, 26 unresolved.
15/15 separately provided fixture contexts match fixture reference
policy; six aggregate resolved, zero incorrect resolved, zero native
proofs and confirmed findings. Three unique HAR and three hidden
pairs byte-equal with equal default discovery before context supplied.
Opposite policy descriptions are separate conditional scenarios,
not authenticated contradiction. Model is authored by us; no external
or representative holdout. No measured real-world FPR reduction,
native refutation or single-HAR recall gain. Original V12 and native
outcomes unchanged, including three unrepresentable policy contexts.

## QA
49 new tests. First run 37 passed / 1 failed: negative test expected
a binding for conflicting ok/success response, but default discovery
correctly emitted none. Corrected test to require selection rejection;
38 passed. Added exact scope boolean / grant / role / protected
locator / no-native-invocation / unsupported family / frozen
integrity tests. Final focused new 49 passed (3.82s), combined
441 passed (24.10s). Isolated statement coverage 226/234 = 97%,
8 statements not covered; no branch coverage claim.
Full regression 3880 passed, 0 failed/skipped (76.75s), exit 0.
Ruff full, four-file format, compileall, pip check, git diff --check
passed; CRLF warnings only. Actual source and public export diff
reviewed. V12 original TP12 FP6 TN15 FN9, 6 native conditional
support, zero refutations; schema extension 16/16, coverage extension
14/14, policy extension 35/35. V11 original 29/36, corrected 32/36
exact, 33/36 conclusions, 9/9 controls, NOT MET; numeric extension
13/13. V10 6/8 exact, V9 5/7 exact. V9-V12, errata, numeric and all
three V12 extension hashes and original V12 application/runner
hashes verified. V1-V8 separate rehash not performed. No manual GUI
inspection, actual HAR, active requests, dependencies, external
audit, publication or Codex.

## Next
H13g2: explicit shared-tenant read policy context, separate from
same-tenant owner/role contracts. Bind exact subject/resource tenant,
membership and sharing grant to replayed target and independently
accepted context. No general cross-tenant access inference or native
proof bypass. Freeze separate controlled fixture cases before
implementation; preserve V12 baseline. Keep nested and business
native coverage separate. External independent evaluation and review
remain Alpha blockers.
