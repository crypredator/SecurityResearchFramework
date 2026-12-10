# Review Priority Benchmark V4 protocol

Date: 2026-12-10
Published base: c448ecc68f274434bbb872f5300d9083cd5c05d7
Evaluated local implementation: accepted B2a and B2b.
Frozen corpus: scripts/priority_holdout_v4.json
SHA-256 before first evaluation:
367e4c032aba3e47b8443e8a0f299dd39bf27868d9db8cf725c4e49febf0463e

## Design

Six physical synthetic HARs, 12 exchanges each, 72 total.
24 modeled policy violations, 36 benign and 12 unknown.
Budgets 0, 1, 2, 4, 8, 512 additional occurrences per HAR,
predeclared in the frozen corpus. Budget 512 means all retained
candidates for these small captures. Preserve all prior review.

Include repeated exact URLs with identical payloads and differing
oracle policy, same target with multiple B1 categories, separate query
strings, all-distinct targets, single homogeneous cohort, clustered
modeled violations, prior A2-covered observations, public controls,
multi-category abstention, missing response body and denied response.
No real authentication, backend execution or independently verified
policy. Corpus authored by ChatGPT with knowledge of B2b design, not
external, blind or representative. Do not select only favorable budgets.

## Execution

Run from repository root with existing development interpreter:

    python -m scripts.benchmark_review_priority_v4

Use the project venv. Reject modified corpus (allow LF/CRLF checkout
equivalence). Existing HAR constructor excludes oracle labels and
rationales; sockets and DNS blocked during evaluation.
Import each physical capture once, check positions/method/URL/status.
Call actual public build_contextual_review and build_prioritized_review
with same source, scope, acceptance and budgets. Compare original
analysis, exact candidate membership and prior review. Verify equal
selection counts, B2a ID order, B2b prefix invariance, deferred
conservation, exact captured URL cohort membership and authority flags.
No finding creation or case mutation. No production algorithm tuning.

## Metrics

Workload = unique prior plus selected optional occurrences; not
elapsed manual review time, task count or analyzer resource use.
Review recall = marked modeled violation occurrences / all modeled
violation occurrences, including any upstream unmarked violations.
Keep marked benign and unknown counts separate. Deferred counts
apply to retained B1-only candidates, not upstream misses.
Diversity counts only B1-covered occurrences in the marked set:
distinct (exact URL, category) pairs, distinct exact URLs and distinct
categories, summed per capture. These are local workload properties,
not resource identities, policy identities or independent evidence.
Report each budget, per-capture metrics and selected-ID set differences.
No global superiority claim from a single authored diagnostic. At full
budget the two methods should select identical occurrence sets.
The B2a final tie-break and B2b remaining ties depend on occurrence
IDs, which can change with capture identity; no general random baseline
or invariance under arbitrary capture edits is established.

## Interpretation

Compare all fixed budgets at equal physical workload. Diversity is
the direct algorithm objective; modeled policy recall is a separate
diagnostic that can improve or regress. Deferred inventory is not a
negative security classification. After evaluation V4 is a seen
diagnostic, not an unseen holdout. External representative evaluation,
independent policy evidence, GUI design and release gates remain open.
