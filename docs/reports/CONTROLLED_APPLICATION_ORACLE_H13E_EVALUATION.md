# H13e - Controlled in-memory application oracle V12 evaluation

Date: 2026-12-11. Diagnostic accepted locally; Alpha NO-GO.
Published base: 924aab57a237a583261c999a4a7013497aea40aa.
Branch phase-16-9c-review-discovery. GitHub independently confirmed
main equals local HEAD and origin/main. No commit/push.

## Artifacts and isolation
Scenario matrix frozen before first execution: 42 scenarios, seven
families, 21 violations and 21 legitimate worlds. Corpus SHA256
51bf38a2e5b71afa9636b4140370977c8312d52e1db534b7827bd015b35fd3a1.
Final controlled_application_v12.py SHA256
f7da93d2044467b175c007aec8c22a2a494290118294a6a1cd9c88704d446345.
Final benchmark_controlled_application_v12.py SHA256
5cfffcad373bf4e13cbf212ed87684918290b896467204a9769f199efc2b6146.
Scenario matrix unchanged. Application and harness refined after first
run to explicitly record actual delivered payload fields, same-tenant
fixture context and declared numeric domain, and finish every discovery
run and verify paired observations before any oracle/context evaluation.
All metrics unchanged. Final code hashes recorded after refinement.
No SRF imports in application model. In-memory methods, no actual
HTTP server, external requests or credentials. Policy and actual
effects separate from HAR projection; fixture labels not supplied
to SRF. Model and reference policy evaluator self-authored and shared
with enforced implementation, NOT independent external oracle.
Frozen labels cross-check computed actual effects: 42/42 agreement.
107 exchanges, 27 unique HAR; worlds and repeated observations are
not independent samples. All 42 imports complete, including seven
intentional partial observations (omitted anchor/final read).
Scope accepted only for synthetic .invalid fixture. Sockets blocked
during evaluation. No source mutation, authority escalation, confirmed
findings, suppression or dispatch. Production code unchanged.

## Discovery metrics
Scoring unit: one exact target position/kind per world, deduplicated.
TP 12, FP 6, TN 15, FN 9; recall 12/21 = 57.14%; precision 12/18
= 66.67%; legitimate-target marking rate 6/21 = 28.57%.
These are candidate metrics, NOT vulnerability confirmation precision,
real FPR or evidence of safety for unmarked targets. Zero unlabelled
other questions in this matrix. 18 marked worlds correspond to six
unique captures. Seven visible pairs distinct, seven hidden pairs
byte-identical and discovery-equivalent before context evaluation.

Stratum       Worlds TP FP TN FN   Recall   Precision  Legit marking
Visible          21   6  0 14  1    6/7      6/6          0/14
Hidden           14   6  6  1  1    6/7      6/12         6/7
Limited           7   0  0  0  7    0/7      undefined    undefined

Nested owner: TP 0 FP 0 TN 3 FN 3. Other six families each
TP 2 FP 1 TN 2 FN 1. All six legitimate markings in identical
hidden-policy pairs, not proven vulnerability false positives.
Seven limited observations miss the target; missing data cannot
be filled in or interpreted as proof of safety.
Nested owner diagnostic: existing H11 envelope allowlist data/result/
payload does not recognize identity as envelope; canonical anchor
requires user_id/tenant_id/role and target id/owner_id. Original
nested aliases not mapped. Post-run differential experiment with
canonical anchor alone or target alone still no question; both
canonical nested objects produce response_identity object_policy
but native binding UNSUPPORTED. Four supplemental projections not
counted in V12. Do not equate arbitrary aliases or tune detector
against this fixture. No claims of measured improvement.

## Conditional evaluation
Exact candidates: 18 worlds, 6 resolved conditional support (three
unique HAR), 12 abstentions: 9 unsupported binding (tenant/workflow/
ledger), 3 unrepresentable policy exceptions (public/delegated).
24 no candidate; distinct from explicit candidate abstention.
9 contextless evaluations all UNRESOLVED. Six resolved match fixture
truth, zero unsafe resolved, zero confirmed findings. No refutation
obtained: legitimate representable controls had no candidate; policy
exceptions cannot be represented by current owner/role-only documents.
Thus 6/42 resolution = 14.29%, 36/42 non-resolution = 85.71%,
12/18 candidate abstention = 66.67%, positive resolved 6/21 and
negative resolved 0/21. No estimate of negative/refutation accuracy.
Fixture context supplied after discovery only and fixed declared
family/rule/locators; no truth-derived oracle labels passed to native.
Conditional results refer to narrower target proposition, not whole
question proof. This diagnostic is not independent validation or
representative of real applications; no claim of real FPR reduction.

## Quality
30 new tests in test_controlled_application_v12.py. Initial 21 passed;
final 244 combined focused passed (11.46s), full regression 3779
passed, 0 failed/skipped (70.00s), exit 0. Ruff full, three-file format,
compileall, pip check, git diff --check passed (CRLF warnings only).
Frozen V9 5/7 exact, V10 6/8 exact, V11 original 29/36 and corrected
32/36 exact, 33/36 conclusions, 9/9 controls (NOT MET), numeric
extension 13/13. V9/V10/V11/errata/extension and V12 hashes verified;
V1-V8 separate rehash not performed. No separate coverage measurement,
manual GUI inspection, external audit, actual HAR, dependencies or
publication. No Codex. All new code under scripts/tests, not production.

## Next
H13f: design schema-bound identity alias evidence and missing-evidence
coverage planning. Keep unknown mappings unresolved; require exact
object paths, typed namespace and source provenance, distinguish
schema observations from independently accepted semantic claims.
Do not globally infer subject/organization/record/owner equivalence.
For missing anchors or final reads, produce explicit bounded evidence
requirements, never fabricate findings or dispatch automatically.
Prepare independent tests and a separate frozen extension before
changes; preserve original V12 metrics and report new results separately.
Codex only if genuinely complex inference required. External controlled
application evaluation and independent review remain Alpha blockers.
