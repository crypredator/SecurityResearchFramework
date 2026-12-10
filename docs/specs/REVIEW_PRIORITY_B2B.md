# B2b - bounded review-context diversity prioritization

Date: 2026-12-10
Published base: c448ecc68f274434bbb872f5300d9083cd5c05d7
Status: preparation; algorithm pending Codex.

## Purpose and limits

V3 showed that B1 coverage comes with substantial additional workload.
B2a preserves all retained observations and budgets optional review
using arbitrary stable occurrence IDs. B2b replaces that arbitrary
selection with a deterministic diversity heuristic. It is not a
vulnerability probability, severity, policy, sensitivity or confidence
ranking. B1-only candidates have no existing native lead or A2 shape
by definition; do not pretend they have independent corroboration.
A shared request target is NOT proof of resource, subject, response,
authorization or semantic equivalence. Repeated observations remain
individually accessible. Alternative public/authorized explanations
and provenance verification remain open.

Public guidance reviewed via Firecrawl: OWASP API3:2023 Broken Object
Property Level Authorization (https://api-security.owasp.org/editions/2023/en/0xa3-broken-object-property-level-authorization/)
distinguishes unauthorized property access from property presence.
This motivates retaining policy questions; it does not prescribe
the ranking algorithm below, which is an SRF design decision.

## Ownership

ChatGPT owns context/models, tests, acceptance, integration and
publication. Codex may create only
src/srf/analyzers/review_priority.py.
Do not modify existing files, tests, docs, package exports, other
analyzers or benchmark corpora. Do not run tests/format/linters,
install dependencies, stage, commit, push or make network requests.
Preserve existing uncommitted changes. Synthetic fixtures only.

## Prepared context

prepare_review_priority_context(source, manifest=..., acceptance=...)
uses a fresh B2a report with extra_budget=0. It includes every retained
B1 observation, including those already covered by prior review.
Rows contain exact occurrence/business/request/response IDs, category,
existing_review flag and target_group_id. Exact captured GET URL
string equality (including query, host and scheme) defines a group;
no URI normalization or inference of identity. Group ID is the
minimum occurrence ID of its members, not a hash of the URL.
No URL, raw field names or values in context or result.
Only scoped B1 rows, at most 512, canonical occurrence ID order.
Existing_review is true for B1 rows also covered by native tasks/A2.
Prior tasks without B1 rows stay in B2a, outside this selection input.
Upstream incompleteness carried forward. Omitted upstream observations
cannot be recovered. No cryptographic raw-source attestation.

## Required algorithm API

    prioritize_review(context: ReviewPriorityContext, *, budget: int)
        -> ReviewPriorityPlan

Use existing review_priority_models.py classes/constants; do not
create another schema or alter model definitions.

Validation precedence: validate budget first. Require exact int
(not bool) 0..MAX_PRIORITY_ROWS inclusive; otherwise raise
ReviewPriorityError("invalid_priority_budget"). Then validate context.
Require exact ReviewPriorityContext, AcceptedScope and ReviewPriorityRow
types and exact declared field sets (reject unknown/missing fields).
Do not trust model_copy/model_construct or nested existing instances.
Check rows is tuple, length <=MAX_PRIORITY_ROWS before traversing.
For all digest fields require exact str length 64 then model validation.
For category require exact str in the four Category values; for flags
require exact bool; schema_version exact str with required literal.
Acceptance has five digest fields and analyst_accepted is True,
authorization_verified is False. Reconstruct nested models with
validated actual fields and then context, so validators enforce
canonical unique occurrences, distinct business IDs, globally unique
message IDs and minimum-member group IDs. No unbounded serialization
or arbitrary object equality. Reject malformed context with fixed
ReviewPriorityError("invalid_priority_context"), raised after except
so __context__ is None; do not disclose input values.

## Greedy selection

Initialize coverage from ALL rows with existing_review=True.
For each target/category pair and target, count covered rows;
track the set of covered categories. Candidates are all rows with
existing_review=False. Do not select or remove existing review.

For each step until min(budget, candidate_count) picks:
calculate the following lexicographic ascending key for every
remaining candidate, using counts BEFORE this pick:

    (
        pair_count != 0,
        category already covered,
        target_count != 0,
        pair_count,
        target_count,
        occurrence_id,
    )

Choose the minimum. Thus uncovered target/category pairs first,
then uncovered categories, then uncovered targets, then fewer
previously covered pair/target rows; exact ID is only final tie-break.
Emit ReviewPrioritySelection with occurrence ID, novel_target_category
=(pair_count==0), novel_category=(category not covered),
novel_target=(target_count==0), prior_pair_count, prior_target_count,
state REVIEW_ONLY. Update coverage with the selected row, remove only
that candidate. No lookahead, randomness, tuning on labels, risk weights,
sensitivity inference or per-category vulnerability assumptions.

Return ReviewPriorityPlan with validated context, requested budget,
selected tuple in actual greedy order, deferred tuple of all remaining
candidate occurrence IDs in sorted order, incomplete exactly equal to
context.upstream_incomplete. All authority flags false. The context
retains all rows including existing and deferred. Budget 0 is valid,
empty and existing-only contexts valid. Selection for smaller budget
must be exact prefix of selection for larger budget. No silent discard.
Bounded O(n * min(n,budget)) time, O(n) auxiliary memory is sufficient
at n<=512; use counters/sets, no combinatorial search or I/O.

## Acceptance

ChatGPT prepared tests/test_review_priority_context.py and
tests/acceptance_review_priority.py. The latter is deliberately not
auto-collected until implementation is present. It includes an
independent small-set oracle, 64 three-row combinations with three
budgets each, prefix checks, maximum capacity, scope/model/error
controls and offline checks. Codex may read but never write/run them.
ChatGPT will inspect implementation, run and extend tests, integrate
only after acceptance, and compare at equal per-HAR budgets against
B2a ID order on a separate frozen workload. Predeclare metrics:
distinct target/category coverage, distinct target coverage,
violation review recall, benign/unknown review burden and deferred
cases, at equal physical occurrence budgets. No real-world accuracy
claim or automated GUI enablement. More expressive evidence features,
multi-category/validated-value semantics and business effect analysis
are not implemented here.


## Accepted integration interface

After independent algorithm acceptance, ChatGPT added the public
build_prioritized_review(source, *, manifest, acceptance, extra_budget=0)
companion returning PrioritizedReview(inventory, plan). A single fresh
B2a zero-budget report is shared with the internal priority-context
projection. The original task membership and inventory are unchanged;
selected and deferred references are represented separately in the plan.
Validate common acceptance, completeness, category, source message IDs,
business observation IDs, existing-review membership and requested
budget. The public builder checks exact budget before analysis and
verifies that the algorithm returns the original context and budget.
Existing non-B1 native/A2 review is preserved in inventory and is not
part of optional selection. No default queue or GUI behavior changes.
This integration does not authenticate caller-constructed output models
or establish raw-source provenance. Use the fresh-source builder for
local analysis. The prepared acceptance module is now collected as
 tests/test_review_priority.py.
