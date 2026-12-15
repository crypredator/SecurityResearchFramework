# V7 — paired policy-question coverage diagnostic

Date: 2026-12-11
Published base: 924aab57a237a583261c999a4a7013497aea40aa
Status: evaluated locally; not published.
Corpus SHA-256: 2f2d40dcdc79fe0eb72ba87b8bbecb4d1f658885fb71d5d4d987738066d53ed5
Corpus and protocol frozen before first analysis. Four synthetic HARs,
24 physical GET exchanges. Two oracle worlds over identical captured
bytes. World A: 8 stipulated violations, 10 benign, 6 unknown. World B:
0 violations, 18 benign, 6 unknown. Author knows H1b; post-implementation
diagnostic, not blind, external, representative or actual backend truth.
No production analyzer changes.

| Inventory | A violation | A benign | Unknown | Unique workload |
|---|---:|---:|---:|---:|
| Prior native/A2/B1 | 3/8 | 1/10 | 0/6 | 4/24 |
| Broad prior+A1+G3b | 7/8 | 6/10 | 6/6 | 19/24 |
| H1b questions | 6/8 | 4/10 | 3/6 | 13/24 |
| Prior + H1b | 7/8 | 4/10 | 3/6 | 14/24 |

Union versus broad: same modeled coverage, five fewer occurrences
(26.32% reduction), labelled yield 53.85% -> 63.64%. Versus prior:
four additional modeled violations, ten additional review occurrences.
These are inventory/coverage metrics, not confirmed vulnerabilities,
actual precision/recall, measured analyst time or false positive findings.

14 questions on 13 physical rows: 10 object, 4 tenant. Dispositions:
13 review_questions, 7 no_supported_anchor, 2 representation_unavailable,
2 unsupported_transport. Both denied controls and both scalar/non-container
responses abstained. Owner hint alone did not qualify. Empty JSON array
qualified with tenant reference; no policy/delivery proof follows.
Exact kind coverage 5/8 overall (3 object, 2 tenant); 5/5 supported.
Settings/e0 function-policy case unmarked even in union. Settings/e1
property-policy case has general object question only. Settings/e2
sensitive-policy case covered by prior observation only, no H1b question.
No specialized BFLA/BOPLA/sensitive-policy detector validated.

Paired flip cases 8: prior marks 3, broad 7, H1b 6, union 7; exact same
marks in both worlds by construction. World B benign workload:
4/18, 13/18, 10/18, 11/18 respectively; unknown workload unchanged.
No independent votes or inferred policy. All physical imports complete,
all analytical reports incomplete, exact scope and message accounting.
No findings or authority promotion; source cases unchanged. Sockets and
DNS disabled during analysis. No active requests or real credentials.

Four new tests passed (1.05s): oracle isolation, tamper rejection,
LF/CRLF checkout equivalence, deterministic paired accounting.
No corpus or detector tuning after results. Next: inspect existing typed
native observations for safe reuse in a bounded property/sensitive-policy
review extension; function-policy needs independently supplied policy
rather than names/role assertions. ChatGPT owns routine projection,
validation and testing; Codex only genuinely complex core if needed.
No Codex used for V7. No actual site, external audit or publication.

Full regression 3413 passed, 1 skipped (Tk init.tcl read error),
0 failed in 51.57 s. Ruff, two-file format, compileall, pip check,
git diff --check passed (CRLF warnings only). V1-V7 hashes verified.
No manual GUI inspection. Commander used locally; no external plugin
needed for this local diagnostic. No commit/push authorization this turn.
