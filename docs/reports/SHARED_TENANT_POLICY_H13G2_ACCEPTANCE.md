# H13g2 - Explicit shared-tenant read policy acceptance

Date: 2026-12-11. Accepted locally. Alpha NO-GO.
Published base: 924aab57a237a583261c999a4a7013497aea40aa.
Branch phase-16-9c-review-discovery. GitHub independently confirmed
main equals local HEAD and origin/main. No commit/push.

## Implementation
New src/srf/engines/shared_tenant_policy.py; exports TenantPolicyMember,
TenantPolicyOutcome, TenantPolicyReport and review_shared_tenant_policy.
Opt-in exact response_identity tenant_policy question, canonical
root anchor and target, fresh replay, fully matched observed scope,
exact H13a membership and both request/response pairs. Strict GET 200
JSON application semantics, same captured context, strict exporter
position/time, distinct bounded string tenant assertions, canonical
anchor user_id and tenant_id, target tenant_id. Explicit protected
scalar ordinal excludes identity and application marker fields.
Selected tenant-partition projection (exact target URL, tenant and
field), not fabricated object ID. No identity truth inferred.
Nested or numeric tenant identifiers, missing anchor, noncontrast
and unrelated questions intentionally unsupported.

Reuse H13g1 AcceptedReadPolicy/ReadPolicyScenario envelope. Distinct
tenant-read-policy.h13g2.v1 document contract, max 8 scenarios and
16KiB/document, unique-key JSON, exact accepted digest/scope and
strict nested booleans. Independent policy description bound to
both occurrence/request/response pairs, GET URL, selected field/type,
declared subject and both tenant assertions. Explicit complete
authenticated policy for tenant-partition members or exact sharing.
Membership records separately bind subject/tenant and declared
validity at observation. Active source membership required; resource
membership active/absent only. Unknown/inactive/invalid abstains.
None exception requires no grant; granted requires exact active
source-tenant audience, resource-tenant grantor, selected GET URL
and field, namespace, policy version, declared valid-at-observation
and grantor authority. No wildcard, transitive grant, role delegation
or public inference. Complete valid resource membership or sharing
grant permits; complete explicitly absent membership/no grant denies.
Unknown/mismatched context cannot fall back to permit or deny even
when another premise would permit. No real-time grant verification.

Separate conditional proposition and fixed diagnostics; all original
members and unverified obligations/alternatives preserved. No raw
identity or policy labels, documents or operand values in portable
report. No native evaluator, registry, discovery, proof, GUI or
scheduler changes. No proof sufficiency, actual delivery, membership,
authorization or policy truth verified. No native proof, finding,
suppression or dispatch. Source case unmodified.

## Frozen diagnostic
scripts/tenant_policy_v12_extension.json frozen before implementation,
SHA256 447a1d8abc751e922de8c1f684c6378ceea7d82201ddfaa227b4b38beea24bc6.
24/24 expected aggregate results, 26 individual scenarios: 2 permit,
1 deny, 1 context dependent, 20 unresolved; individual outcomes
4 declared permit, 2 declared deny, 20 unresolved. Five fixture
context checks correct; two original single fixture contexts resolved,
zero incorrect. One separately counterfactual multiple-membership
permit is not fixture truth. One unique HAR, one byte-identical hidden
pair with identical default discovery before context supplied.
Zero native proofs/confirmed findings. Same-tenant native proof rules
unchanged. Self-authored fixture descriptions, not an external holdout.
No measured real-world FPR reduction or single-HAR recall gain.

## QA
51 new independent tests, initial 43 passed (3.03s), final 51 passed
(3.42s); combined focused 492 passed (31.55s). Isolated statement
coverage 193/198 = 97%, five uncovered statements, no branch claim.
Full regression 3929 passed, 2 skipped, 0 failed (82.12s), exit 0.
Two skips tests/test_gui.py:38, Tk desktop session unavailable,
cannot read C:/Program Files/Python312/tcl/tcl8.6/init.tcl.
Ruff full, four-file format, compileall, pip check, git diff --check
passed; CRLF warnings only. V12 original metrics unchanged:
TP12 FP6 TN15 FN9, recall 57.14%, precision 66.67%, six native
conditional support, zero refutations; schema extension 16/16,
coverage extension 14/14, policy extension 35/35, tenant extension
24/24. V11 original 29/36, corrected 32/36 exact, 33/36 conclusions,
9/9 controls, NOT MET; numeric extension 13/13. V10 6/8 exact,
V9 5/7 exact. V9-V12, errata, numeric and four V12 extension hashes
and original V12 application/runner hashes verified. V1-V8 separate
rehash not performed. No manual GUI inspection, actual HAR, active
requests, dependencies, external audit, publication or Codex.

## Next
H13g3: bounded explicitly accepted business-policy applicability
for exact H12 transition/repeat windows, independently specified
allowed transitions/repeat entitlement, exact observed window and
intervening membership retained. Separate declared policy from
actual backend effect, causal proof and authorization. Freeze
controls before implementation. Do not equate acknowledgements
or state observations with verified mutations. Native proof gates
and original benchmark remain unchanged. Independent external
validation and review remain Alpha blockers.
