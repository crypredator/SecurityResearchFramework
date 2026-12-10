# Business Effect Correlation C2 - bounded adjacent snapshot correlation

Date: 2026-12-10
Published base: c448ecc68f274434bbb872f5300d9083cd5c05d7
Status: preparation; algorithm pending Codex.

## Purpose and ownership

Correlate captured state-string observations around a captured
mutation-method response, without inferring actual state change,
causality, resource or subject identity, business success, policy,
invariant violation or vulnerability. Existing lifecycle, workflow,
idempotency and invariant engines stay unchanged. C1 has already
projected scoped rows and bounded padded exporter intervals.
See BUSINESS_EFFECT_CONTEXT_C1.md.

ChatGPT owns context/models/tests/acceptance/integration/docs and release.
Codex may create only src/srf/analyzers/business_effect_correlation.py.
Do not modify existing files or tests, run acceptance, use network,
install dependencies, stage, commit, push or access actual research data.
Preserve existing uncommitted changes.

## Required API

    correlate_business_effects(context: BusinessEffectContext)
        -> BusinessEffectReport

Use existing business_effect_context.py and business_effect_models.py.
Accept only the provided metadata context; no raw HAR, URL, state
values, request bodies, replay or external data.

## Defensive validation

Reject invalid input with BusinessEffectError("invalid_effect_context")
and no retained exception context (raise after except).
Require exact BusinessEffectContext, BusinessEffectRow, AcceptedScope
types and exact declared field sets with no missing/extra fields.
Do not trust model_copy/model_construct or frozen nested objects.
Check exact tuple rows and <= MAX_ROWS (2048) before iteration.
Require exact str of length 64 for all digests, including optional
response_message_id/state_group_id when present. Validate digest
alphabet through models. Check all Literal strings by exact type
and closed membership (schema_version, method, role, snapshot).
Response status exact int 100..599 or None; redirect_observed exact
bool; exporter_bounds_us exact tuple of two exact integers within
Timestamp bounds or None. Counts exact int 0..MAX_ROWS; import_complete
and incomplete exact bool; all context authority flags exactly False.
AcceptedScope five digest fields exact str length 64; analyst_accepted
exactly True and authorization_verified exactly False. Reconstruct
validated nested rows, acceptance and context from actual fields.
Existing validators check role/status consistency, canonical ordering,
uniqueness, exact group anchors, accounting and completeness.
No unbounded serialization, equality on arbitrary objects, or
private values in diagnostics. This is metadata validation, not
verification of raw-source provenance.

## Correlation algorithm (normative precedence)

Evaluate EVERY row with role mutation_response, exactly once.
Output in canonical occurrence-ID order, including abstentions.
No evaluation for read_snapshot or barrier rows.

1. If import_complete is false OR excluded_exchanges > 0 OR
   unknown_exchanges > 0 OR unprojected_exchanges > 0: abstain with
   capture_scope_gap for every mutation. This intentionally conservative
   global gate applies even when the excluded target looks unrelated.
2. Otherwise, partition ALL rows by target_group_id. If ANY row of
   a mutation's group has exporter_bounds_us=None: abstain with
   unknown_order for every mutation in that group.
3. Otherwise, sort the group by (start_us, end_us, occurrence_id).
   If ANY consecutive intervals touch or overlap
   (previous.end >= next.start), abstain with overlapping_intervals
   for every mutation in that group. Do not repair or disambiguate by
   capture position. Whole-cohort abstention is a conservative choice.
4. For each mutation in a strictly ordered group, inspect its immediate
   predecessor and immediate successor in that group. If either is
   absent: abstain with missing_neighbor.
5. If either neighbor's role is not read_snapshot: abstain with
   barrier_neighbor. This includes other mutation responses, 202,
   redirects, unknown responses and denied/error responses. Do not skip
   over rows to find a more distant snapshot.
6. If either read_snapshot neighbor has snapshot != available:
   abstain with unavailable_snapshot.
7. Otherwise emit a resolved evaluation with exact predecessor,
   mutation and successor occurrence IDs. If before.state_group_id
   equals after.state_group_id, outcome equal_snapshot_values;
   otherwise different_snapshot_values. Reason ordered_adjacent_snapshots.

Steps 1..7 have strict precedence. Unknown intervals in a different
group do not by themselves block local resolution; a global gap does.
Unavailable snapshots elsewhere do not by themselves block local
resolution. A known invalid response status becomes a barrier; partial
import invokes global gap. A shared snapshot can serve adjacent
mutation evaluations. No scanning through intervening barriers.
All resolved observations concern literal captured state strings,
not backend state, verified business effects or proven transition.
Equal strings are NOT proof of no effect. Different strings are NOT
proof of effect. Distinct groups are not necessarily distinct resources.
No arbitrary temporal window, URL normalization, identity inference,
confidence score, request generation or new policy rules.

## Output and limits

BusinessEffectReport.context is the freshly revalidated context.
Exactly one BusinessEffectEvaluation per mutation, sorted by
operation_id (same order as canonical context rows). For abstention:
outcome abstained, before_id=None, after_id=None, exact reason above.
For resolved: exact before_id/after_id, outcome and ordered reason.
Use effect_evaluation_id(context.acceptance, operation_id, before_id,
after_id, outcome, reason). Fixed REVIEW_ONLY state and questions
(resource/subject identity, cache/projection, concurrent/unobserved
operations, asynchronous processing, business policy/backend effect).
No raw data in output. Counts mutation_rows, different_rows, equal_rows,
abstained_rows exactly conserved. incomplete = bool(context.incomplete
or abstained_rows). All authority flags false. The context retains exact
request/response membership and group/bounds metadata. No extra
observation truncation: at most 2048 evaluations, bounded by input rows.
Time O(n log n), memory O(n), including grouping, sorting, validation
and output. Do not use Cartesian products or scan all rows per mutation.
No I/O, network, clock, random or dependencies.

The report model verifies evaluation membership, IDs, counts, authority,
local triple ordering/roles and observed equality. It is not a second
independent implementation of the global abstention/adjacency algorithm,
and arbitrary caller-constructed output is not authenticated. Actual
algorithm choice is checked by independent acceptance tests. Public
fresh-source integration will be owned by ChatGPT after acceptance.

## Acceptance

ChatGPT prepared tests/test_business_effect_models.py and
tests/acceptance_business_effect_correlation.py (pending, deliberately
not auto-collected before delivery), and extended C1 tests. Codex may
read, not write/run them. Pending suite covers exact references,
reversed HAR position, equal/different, all reason precedence,
touching intervals, whole-cohort ambiguity, cross-target separation,
partial scope, exhaustive 25 local neighbor combinations, max rows,
malformed contexts and no I/O. ChatGPT will independently inspect,
run/extend tests, integrate and benchmark on a separately frozen
synthetic workload. No efficacy claim, no default GUI or native
verification changes. Financial effects and business policy inference
are separate future contracts.


## Accepted integration interface

ChatGPT added analyze_business_effects(source, *, manifest, acceptance)
as a standalone fresh-source API. It prepares C1 once, correlates the
fresh context, and rejects a report bound to a different context.
The low-level correlate_business_effects metadata API remains available;
neither API authenticates arbitrary caller-constructed output or proves
raw-source provenance. The pending acceptance module is now collected
as tests/test_business_effect_correlation.py. No default queue, GUI,
workflow, invariant or verification behavior changes. The next gate is
an independently scored frozen synthetic benchmark of correlation
coverage and abstentions, with matched benign/unknown controls. Actual
backend effects and policy remain independently unverified.
