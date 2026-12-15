# H13f - Schema identity and selected-target evidence coverage acceptance

Date: 2026-12-11. H13f1/H13f2 accepted locally. Alpha NO-GO.
Published base: 924aab57a237a583261c999a4a7013497aea40aa.
Branch phase-16-9c-review-discovery. GitHub independently confirmed
main equals local HEAD and origin/main. No commit/push.

## H13f1 implementation
New src/srf/analyzers/schema_bound_identity.py and public analyzer
exports AcceptedIdentitySchema, SchemaLocator, SchemaIdentityReport,
review_schema_bound_identity. Explicit opt-in single selected pair,
not default discovery. Fresh replay, whole observed request scope,
digest-accepted strict local schema document (max 16 KiB, unique
JSON keys, extra forbidden). Document and acceptance bind exact
AcceptedScope and receipt. Subject, owner, resource mappings bind
exact occurrence/request/response IDs, object-only ordinal path
(depth <=16), member ordinal, expected name, typed scalar, namespace.
Subject/owner declared namespace and scalar type equal; owner and
resource distinct locators in same object and exchange. Separate
object resolution does not flatten arrays or rewrite evidence.
Reuse existing bounded response frames, strict JSON and application
signal checks at each traversed layer. Require GET 200, no redirect,
same visible request metadata, strict temporal order and distinct
exporter positions. Unknown, wrong, failed/conflicting or incompatible
mapping abstains. No raw fields, values or namespace strings in
portable report; only digest, IDs, paths, ordinals and types.
Statuses CONTRAST_REVIEW_ONLY / NO_CONTRAST / UNRESOLVED. Equal
mapped assertions not a refutation. Analyst schema declaration is
not independently verified schema/identity/namespace truth or policy.
Unverified premises and alternatives retained; exact false authority
flags. No native binding, GUI, scheduler, finding or suppression.
No alias dictionary, automatic inference or new policy engine.

Frozen scripts/schema_identity_v12_extension.json SHA256
1cb6f1a78902d3b125cc532035772d5ab445728c2d37c134bf5ca9ca0882dc8e.
16/16 exact expected statuses, four unique HAR; three conditional
contrast rows (two violating worlds, one legitimate public world),
one equal mapped assertion, twelve unresolved. Faulty and hidden
faulty share the same HAR; hidden authorized is also byte-identical.
Same mapping yields equal contrast and locator projection across
hidden policy pair. Original default candidates zero on this matrix.
Schema-assisted comparison only, explicit additional input; not
automated single-HAR recall gain or independent validation. No
mapping source authenticity, truth, policy or finding confirmed.

## H13f2 implementation
New src/srf/analyzers/target_evidence_coverage.py and public exports
EvidenceMember, EvidenceRequirement, TargetEvidencePlan,
plan_target_evidence. Explicit receipt-bound target occurrence and
closed goal (object/tenant/function/property policy, business transition
or repeat). Source replay, complete observed-request scope, fresh review
and exact existing question membership. Works with no candidate.
Order-sensitive plans require strict global exporter chronology in
capture position order; unavailable/overlapping intervals abstain.
OBSERVED_SHAPE target only; LINKED_REVIEW exact existing member;
POSSIBLE_CONTEXT_ONLY eligible observed candidate; NOT_OBSERVED
capture-relative absence of matching observed exchange; UNAVAILABLE
insufficient eligible shape/time/context; INDEPENDENT_REQUIRED
unverified semantic, policy, identity/resource or causal premise.
Read plans check prior eligible same visible-context GET; no inference
that arbitrary read is actual authenticated principal/permission anchor.
Business plans use exact URL and existing business metadata context key
plus canonical state/ledger shapes. Repeat plan includes prior mutation,
baseline and prior/post state reads. Prior mutation candidates are not
proof of equal requests, effect, noninterference or same resource.
Native exact invariant window preserved, including exact intervening
member IDs; intervening context remains independently unverified.
At most eight shown members per requirement, full matching count
retained. Plan validation checks membership/authority/independent
requirements. No guessed traffic, generated HTTP requests, replay
dispatch, automatic question creation, evidence sufficiency or optimal
minimal collection claims. Both APIs offline only and no production
detector changes beyond adding opt-in analyzer modules/exports.

Frozen scripts/evidence_coverage_v12_extension.json SHA256
ebfd2b7cbc62befbf4cdeac1fe06bf28137fc4fd8ab19c36bd6575218b68ed6c.
14/14 exact expected requirement statuses, 14 unique HAR:
7 limited gaps NOT_OBSERVED (five missing anchor and two missing
final read), 6 LINKED_REVIEW, one POSSIBLE_CONTEXT_ONLY for nested
owner. All limited worlds still have zero original exact candidates.
No new discovery or vulnerability confirmation claimed. Selected
target and research goal supplied by evaluator; does not automatically
identify unseen traffic or propose endpoints. No external traffic.

## QA and regressions
52 independent new tests (28 schema, 24 coverage). Initial schema
24 passed; Ruff before formatting flagged long lines/import ordering,
corrected. Final focused new 52 passed (4.48s); combined focused
392 passed (19.76s). Statement coverage via isolated temp file:
schema 149/158 = 94%, planning 172/183 = 94%, total 321/341 = 94%.
20 lines not covered; no branch coverage claim. Full regression
3830 passed, 1 skipped, 0 failed (74.56s), exit 0.
Skip tests/test_gui.py:38, Tk desktop session unavailable, cannot read
C:/Program Files/Python312/tcl/tcl8.6/init.tcl. No manual GUI inspection.
Ruff full, seven-file format, compileall, pip check, git diff --check
passed; CRLF warnings only. Actual source and export diff reviewed.
V12 unchanged: TP12 FP6 TN15 FN9, recall 57.14%, precision 66.67%,
six conditional supports, zero refutations, nine unsupported, three
unrepresentable, 24 no candidate; seven hidden pairs equal.
V11 original 29/36, corrected 32/36 exact, 33/36 conclusions,
9/9 controls, NOT MET; numeric extension 13/13. V10 6/8 exact,
V9 5/7 exact. V9/V10/V11/errata/numeric extension/V12 hashes and
original V12 application/runner hashes verified, both new extensions
unchanged. V1-V8 separate rehash not performed.
No actual HAR, active requests, dependencies, external audit,
publication, Codex or changes to native proof gates. No measured
real-world recall/precision/FPR improvement.

## Next
H13g1: explicit accepted policy applicability/exception contract for
public/delegated read contexts, without misrepresenting them as
owner-only/role-only native documents. Separate narrow conditional
policy analysis from proof and global suppression. Test same-byte
hidden pairs with verified source and separately supplied accepted
policy; keep unsupported, incomplete and ambiguous cases unresolved.
Freeze new oracle controls before implementation. Existing nested,
tenant and business native coverage gaps remain separate future work.
Independent controlled application evaluation and external review
remain Alpha blockers.
