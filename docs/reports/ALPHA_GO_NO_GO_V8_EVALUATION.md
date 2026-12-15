# Alpha release gate — NO-GO (V8)

Date: 2026-12-11
Published base and independently verified remote main: 924aab57a237a583261c999a4a7013497aea40aa
Local branch phase-16-9c-review-discovery. H1-H6 accepted locally;
no publication or Alpha build authorized/performed in this audit.

## Product alignment

Re-read project Master Prompt, PRODUCT_STRATEGY, REQUIREMENTS,
VULNERABILITY_COVERAGE_MATRIX, H1 design, actual integrated review
and verification code. The goal is intelligent discovery of complex
Web/API/business vulnerabilities with evidence and low false positives,
primarily from one account / one HAR. LEVEL 1/2 are offline; LEVEL 3
requires separate authorization. H1-H6 deliver conservative observations,
questions, grouped inventory and analyst-selected conditional verification.
They do not yet demonstrate effective autonomous vulnerability discovery.
A large passing test suite is not a detection-accuracy benchmark.
The README is also stale (1748 tests and earlier GUI status); update
when release criteria and public claims are settled.

## V8 results

New frozen synthetic corpus before analysis:
855ca45cbc5e62c8b0debcafc42c47b8798df9371fd1fc732374aa02e3c0ef24.
4 captures, 24 occurrences; world A 11 modeled violations, 9 benign,
4 unknown; identical bytes world B 0/20/4. Author knows implementation;
not blind, external, representative, or backend-verified. No oracle
labels/kinds supplied to analyzer. Sockets and DNS blocked. No tuning.

| Inventory | Modeled positives | Benign | Unknown | Unique workload |
|---|---:|---:|---:|---:|
| Native tasks | 1/11 | 2/9 | 0/4 | 3/24 |
| Prior native/A2/B1 | 3/11 | 5/9 | 1/4 | 9/24 |
| H1/H2 questions | 4/11 | 5/9 | 0/4 | 9/24 |
| Prior + H1/H2 | 4/11 | 7/9 | 1/4 | 12/24 |
| H6 group membership | 6/11 | 8/9 | 2/4 | 16/24 |

H6 group coverage 54.55%, labelled yield 42.86%, benign review rate
88.89%. H1/H2 exact target question 4/11 (36.36%). H6 includes
inventory-only references and C2 abstentions; 6/11 is not six
detected vulnerabilities. BOLA 2/2, tenant 1/1, function 0/2,
property 0/2, business 2/3 (one resolved snapshot comparison and
one abstention), sensitive 1/1. Five missed rows: teams/e2,e4,
billing/e4, delivery/e4,e5. No confirmed findings (intended gate).
All four imports complete; all reports analytically incomplete.
World B same marked rows; H6 marks 14/20 benign and 2/4 unknown.
V8 and V7 use different corpora, not a measured regression.
Neither V8 nor V7 is evidence of real-world recall or superiority.

Conditional benchmark rerun: 56/56 controls passed. Complete supplied
fixture context: 7 conditional supports for positives, 7 refutations
for negatives, zero incorrect decisions. Missing context: all 14
abstain; combined effective conditional recall/specificity 50%,
not automatic detection recall. Shape-only 7/7 positives and 7/7
negatives marked. GUI preserves explicit analyst decision, source replay
and conditional-only conclusions. No independent real application tested.

## Decision and next development

NO-GO for Alpha marketed as the intended vulnerability-search product.
Do not spend time on cosmetic polish, packaging, extra grouping or
unjustified stage-count completion. Preserve existing source/scope/proof
gates and prior tests. Reorient development toward useful, specific
hypotheses and reduced analyst workload. First establish a benchmark
using separately labelled vulnerable/fixed controlled applications and
realistic captured interactions, with accessible evidence separated
from policy-dependent unidentifiable cases. Include scope/partial
captures and independent negative controls. Predefine acceptance metrics
for review coverage, exact class, workload, abstention and actual
verified decisions with necessary evidence; avoid retroactive tuning.
Compare same evidence access and budget with existing SRF baseline.
Then prioritize missing function/property/business hypotheses and
broader passive artifact support only where evidence warrants it.
One HAR cannot distinguish two identical captures with different hidden
policies. No lowering proof threshold to manufacture findings; request
only necessary additional local evidence. No active target tests without
separate permission. Codex only if genuinely complex core needed.
No Alpha date promised. External security audit, real-app pilot and
comparative accuracy remain unperformed. This is product-goal/code-path
review plus synthetic tests, not exhaustive source audit or pentest.

Commander used locally; GitHub read-only remote verification.
No private source uploaded to external audit tools, no Codex.
