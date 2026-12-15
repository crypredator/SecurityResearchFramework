# H8 Capability and permission assertion contrasts — local acceptance

Date: 2026-12-11. Published base 924aab57a237a583261c999a4a7013497aea40aa.
Local branch phase-16-9c-review-discovery. Alpha remains NO-GO.

## Implementation and limits
New capability_contrasts.py compares an explicit false can_<operation>
boolean assertion with an explicit same-token operation and enabled=true
response. Exact operation tokens only, no route/role-name policy inference.
Property questions require an explicit boolean property_permissions map,
same typed resource ID and resource_type, and exact denied property names
with non-null/nonempty delivered values. Boolean false and numeric zero
are eligible. Conflicting/malformed maps and ambiguous contracts abstain.
H7/H8 share one bounded transient response-frame preparation; original H7
semantics preserved. Existing scope, exact message bindings, visible
request context, exporter interval order, representation and application
failure gates reused. Earliest completed equivalent anchor, no all-pairs
expansion. Report contains closed relation, typed ordinal pairs and exact
anchor/target response IDs; no raw identifiers, field names, values or
credentials. The relationship is a conditional review question, not proof
of authenticated identity, applicable permission policy, restricted data,
actual execution, vulnerability, or independently corroborated evidence.
Feature flags, advertised operation descriptions, public/redacted data,
delegation, context switching and stale policy remain alternatives.

Local ResearchReview/ScopedInventoryReview schema h8.v1 incorporates
CapabilityReport; no persisted migration. Policy Review shows target
labels and Cross-evidence preserves exact source pairs. No new native
pipeline pass or verification rule, automatic dispatch or finding.
No Codex; deterministic bounded matching and routine integration only.

## V9 comparison
Frozen model, oracle, manifest and original runners unchanged.
Separate evaluate_capability_contrasts_v9.py; H7 evaluator preserved.
16 model runs, 15 distinct captures, 50 exchange instances.
| Metric | H1/H2 | +H7 | +H8 |
|---|---:|---:|---:|
| Exact positive target questions | 2/7 | 3/7 | 4/7 |
| Positive targets with any question | 2/7 | 3/7 | 4/7 |
| Fixed targets with any question | 0/7 | 0/7 | 0/7 |
| Question-bearing exchanges | 4/50 | 5/50 | 6/50 |
| Question-bearing background | 2/34 | 2/34 | 2/34 |

H8 adds one function-policy question and one source pair at V9 faulty
function positions (1,2). +14.29 percentage points vs H7; +100% relative
vs original H1/H2 V9 baseline. BOPLA case remains missed: generic
can_view_internal assertion does not bind internal_note to a specific
resource/field visibility restriction. Explicit property-map capability
is validated on additional authored fixtures only. Workflow and billing
remain uncovered by exact questions. Hidden-policy pair unchanged.
V9 is seen, author-created, nonrepresentative, not independent ground
truth. No real-world detection precision/recall claim. No findings.

## Acceptance
51 new tests. Focused 106 passed in 15.03s; H8 165/167 executable lines
covered (99%). Two uncovered lines remain. Initial Ruff import and
line-length issues corrected. Existing H7 tests retained. Tested strict
operation tokens, matching false/true claims, exact typed resource and
property ordinal pairs, empty and missing projections, malformed maps,
conflicting contracts, context/time/transport/semantic and scope gates,
raw-value omission, exact source-pair membership, authority flags,
adversarial nested model substitutions, V9 gain and baseline preservation.
Full regression 3571 passed, 1 skipped, 0 failed (57.06s). Tk skip:
unavailable init.tcl in remote session. Ruff full, format 46 changed/new
Python files, compileall, pip check, git diff --check all passed.
Exact V1-V9 corpus/freeze hashes verified unchanged. CRLF warnings only.
Commander used locally. No new dependencies, real HAR, active requests,
external source transfer, external audit, manual GUI review, commit or
push. H8 accepted technically, release gate not passed.

Next: business invariant candidate discovery from observable state and
operation relationships; do not assume transition or repeat semantics
without evidence. Evaluate exact workflow/billing questions, negative
controls and additional review burden on V9 and diverse fixtures.
