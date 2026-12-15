# H13d - Numeric identity semantic domain: local acceptance

Date: 2026-12-11. H13d accepted locally. Original V11 target NOT MET.
Alpha NO-GO. Published base 924aab57a237a583261c999a4a7013497aea40aa.
Local branch phase-16-9c-review-discovery. GitHub independently confirmed
main equals local HEAD and origin/main. No commit/push.

## Implementation
ChatGPT extended existing I01/I02/I03/D01 context documents with
resource_numeric_domain = unspecified | sequence_number, optional
default unspecified. Exact int required for sequence_number. Existing
context bytes remain valid and missing domain never authorizes numeric
identity. Guided draft default unspecified. Explicit accepted sequence
domain maps to corresponding coverage domain only for integer resource
identity; legacy omitted/unspecified uses old fail-closed quantity
mapping. State comparisons unchanged.
Native _operands independently checks unique resource mapping, exact
document numeric type and accepted domain, matching mapping type/domain
before constructing CoverageContext. Direct native API cannot attest
semantics through caller-controlled SourceMapping. Existing accepted
context digest, case/receipt/request/response, typed exact operand,
privacy, numeric range, name/value detectors, scope and policy gates
unchanged. No Source Coverage or core inference algorithm edits.
Typed premise vectors now include resource_numeric_domain, adapter
normalizes missing context field to unspecified. Legacy uniform exact
old vectors supported; mixed formats, invalid domain labels, sequence
with non-int resource rejected. Registry metadata unchanged; descriptor
digest is not implementation hash. Two existing test fixture defaults
extended, no assertions removed. No Codex.

QuestionRuleBinding now projects root_locator_status and integer root
ordinals only, with bounded strict JSON parse, shared 8 MiB total budget,
one inspection per related target, no raw names/values or ID inference.
Unsupported rows not inspected; unavailable is not integer absence.
Explicit selected resource locator type and numeric-domain requirement
exposed in QuestionRuleReasoning. No semantic applicability, policy
truth, authorization, finding confirmation, suppression or dispatch.
No default GUI, scheduling, persistence or detector changes. Native
transient potential evidence under accepted fixture context remains
existing behavior; original case unchanged.

## Independent QA
30 new tests in test_numeric_identity_domain.py. Four pre-implementation
tests failed (field not yet accepted); first implementation 24 passed,
Ruff import grouping initially failed and was corrected. Final focused
457 passed (9.48s). Full 3749 passed, 0 failed/skipped (68.70s).
Ruff full check, nine-file format, compileall, pip check, git diff --check
passed; CRLF warnings only. Reviewed actual production diff and new
binding module. Tests exercise all four rules with support/refutation
and absent domain, direct mapping bypass prevention before coverage,
wrong mapping, wrong digest/locator/value, invalid types/domains,
negative/large/synthetic sensitive integer cases, metadata dedup and
unavailable/boolean controls, premise domain change and legacy vector
compatibility, frozen extension integrity. No separate coverage
measurement or manual GUI inspection; no external audit.

## Frozen evaluation
Separate scripts/numeric_identity_v11_extension.json frozen after V11
diagnosis but before H13d implementation. SHA256
dadaa9c4da776dd8bc03d3b4782d7ad64eabf426f781d73cdfca697ce4fb372e.
New benchmark_numeric_identity_v11_extension.py uses original V11
property HAR exactly (raw digest equality checked) and independently
authored explicit fixture context overrides. 13/13 exact outcomes
and conclusions: 1 support, 1 refutation, 1 context-dependent,
10 unresolved. 16 individual context outcomes: 4 evidence_satisfied,
2 refuted, 8 inconclusive, 2 context_required. One unique main HAR,
not 13 independent captures; authored post-diagnosis diagnostic,
not independent blind holdout. Original V11 corpus/errata unchanged:
29/36 original oracle, 32/36 corrected exact, 33/36 conclusions,
9/9 controls, four known numeric-semantic abstentions retained.
Do not merge scores or call original V11 passed. V9 exact 5/7,
legitimate 0/7; V10 exact 6/8, legitimate 0/8. V9/V10/V11/errata
and extension hashes verified. V1-V8 separate rehash not performed.
No real-world FPR/precision/recall reduction demonstrated, no real
HAR, active traffic, new dependencies or publication.

## Next
H13e: design a controlled offline application oracle/evaluation harness
with fixture policy and actual state transitions separate from HAR
projection; broaden to public/authorized/delegated reads, nested and
unsupported tenant/business semantics, incomplete or misleading evidence.
Measure observed discovery and conditional reasoning separately from
fixture truth, report abstention and unsupported coverage explicitly.
Do not claim independent validation from self-authored fixtures.
No active external tests without separate consent. Existing
independent controlled evaluation and external review block Alpha.
