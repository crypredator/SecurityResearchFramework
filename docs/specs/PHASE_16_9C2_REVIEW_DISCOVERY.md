# PHASE 16.9C.2 - Bounded passive review hypothesis discovery

Status: implemented and accepted as a bounded offline review correlation core.

## Ownership and scope

Implement only src/srf/analyzers/review_discovery.py. The main algorithm
consumes DiscoveryContext prepared by 16.9C.1. It produces review leads,
not vulnerability findings, rule applicability, exploit instructions,
temporal conclusions or verified evidence. No active requests. No raw HAR,
network, filesystem, native dispatch or new dependencies. Only synthetic tests.
Codex owns the algorithm only; ChatGPT owns testing, integration and release.

API:
    discover_review_leads(context: DiscoveryContext) -> ReviewDiscoveryReport

Use the existing models, questions_for(), review_lead_id() and directly
imported MAX_LEADS, MAX_ANCHORS, MAX_RELATED in review_lead_models.py.
Use existing HypothesisError for fixed invalid_discovery_context errors.

## Input boundary

DiscoveryContext is an internal local projection, not a signed attestation.
Revalidate it defensively before algorithm execution, including the relevant
nested catalog, acceptance, signal, detail and occurrence fields. Require exact
types, field sets, canonical references and bounded tuple collections before
expensive validation or serialization. Rebuild relevant models from actual
fields rather than trusting model_copy/model_construct. Do not silently coerce
invalid values. Require all authority flags to remain exactly False and the
analyst_accepted flag exactly True. Require unique signal identities, matching
kind/stage, exactly one canonical detail per signal, exactly the occurrence
union in facts. Validate each signal ID by recomputing the existing
identity("passive-signal", receipt_id, snapshot_digest, scope_digest,
stage, kind, native_id, *occurrence_ids) formula. Catalog item ordering may
vary and must not affect output. Reject corrupt or oversized input with fixed
HypothesisError("invalid_discovery_context") without exception context or
echoing input. Do not claim authentication of underlying raw data or case.

## Exact algorithm

Group signals by exact occurrence tuple. Never form arbitrary cross-products
of exchanges and never use graph transitive closure as proof of causation.
Each output group key is (kind, detail, occurrence_ids).

1. response_consistency_review: one occurrence only; at least one
   response_conflict signal on that occurrence. Anchor all such conflict
   signals. Detail is not_available.
2. sensitive_delivery_review: one occurrence only; at least one
   sensitive_response_pattern with a known class (credential, personal_data,
   financial_data, cryptographic_material). Group separately by class.
   Anchor all same-class patterns on that occurrence. Do not infer restriction,
   ownership, delivery or leakage; HTTP status class does not prove delivery
   or non-delivery. Unknown class does not create a lead.
3. state_response_review: exact two-occurrence state_transition_hint with
   detail exporter_interval_ordering_candidate, plus at least one singleton
   response_conflict on either of those occurrences. Anchor all eligible
   transitions for the exact pair and all singleton conflicts on its two
   members. Detail is not_available. No inferred temporal order, resource
   ownership, backend effect or causal connection. A conflict outside the
   pair cannot trigger the pair. A chain A-B/B-C must never expand A-B to C.

No other signals create anchors. Failure signals, identity equality,
resource hints, ordinary state transitions, workflow and async candidates
are context only. For each lead, related signals are all non-anchor signals
whose occurrence tuple equals the lead tuple or is a singleton within it.
Do not include references that extend the lead occurrence set. Related
signals are not verified support or counterevidence.

Sort unique anchors and related IDs lexicographically. If a group's anchor
count exceeds MAX_ANCHORS, omit the entire group and increment oversized_groups.
Do not truncate mandatory anchors. For related signals keep the first
MAX_RELATED sorted IDs and report exact omitted_related. Emit at most
MAX_LEADS eligible groups sorted lexicographically by group key; count
remaining eligible groups as omitted_leads. Oversized groups are excluded
before cap accounting. Use questions_for(kind), review_lead_id(acceptance,
kind, detail, refs, anchors), exact sorted tuples and existing output models.
Use fixed output ordering; it is not prioritization or confidence.

input_incomplete is True if import_complete is false, pipeline_status differs
from complete, omitted_signals/unresolved_signals/scope_excluded_signals/
excluded_exchanges/unknown_exchanges is nonzero, or a signal of kind
sensitive_response_pattern, identity_relation or state_transition_hint
has detail not_available. The final incomplete flag is True exactly when
input_incomplete, oversized_groups, omitted_leads or any returned lead's
omitted_related is nonzero. Empty results are not a clean bill of health.
All semantic/authorization/provenance/finding/dispatch flags remain false.

## Complexity and safety

Build bounded indexes over at most 2000 signals and 2048 occurrences.
Process exact reference groups and singleton groups; no all-pairs exchange
correlation, recursion, arbitrary graph growth or repeated native analysis.
Bound output by the supplied limits. No filesystem, network, clock, random,
process, environment, case mutation, native proof dispatch or external inputs.
No new vulnerability findings, no active exploitation and no severity score.
Use tests/test_review_discovery.py as acceptance contract; do not modify or
execute it. ChatGPT will independently run and extend it.

## Limitations

This is bounded observation-grounded review correlation, not general
vulnerability discovery. Existing native analyzers may process the entire
local import before filtering; transitive dependencies and semantic
provenance are not established. A subsequent integration may let an analyst
select a compiled rule using 16.9B; never infer rule applicability from method
or count alone. Benchmark only labelled review leads, not confirmed CVEs.


## Independent implementation and acceptance (2026-12-10)

At the user's explicit instruction, ChatGPT implemented this narrowly bounded
algorithm directly instead of involving Codex. The original implementation
target was review_discovery.py; subsequent acceptance added independent tests
and public exports. The existing contract, model and baseline analyzer
semantics were preserved. Input validation reconstructs exact bounded nested
models from actual fields, rejects non-boolean authority flags, verifies
signal identities, and requires the occurrence union not to exceed the
reported scoped exchange count. Stage summaries are bounded to six stages
and 23 metrics per stage. The report remains a local projection, not a signed
attestation. Direct grouping uses exact occurrence tuples and singleton
conflicts; oversized pair anchors are counted before constructing repeated
large unions. Related signal caps and omitted groups remain visible.

Initial focused suite: 33 passed, 104/112 lines covered (93% rounded).
After 17 additional adversarial/integration cases and bounded pair-union
optimization: 50 passed in 2.63 seconds, 118/118 executable lines covered.
Full regression: 2668 passed, 0 failed, 0 skipped in 30.96 seconds.
Ruff, scoped format, compileall and pip check passed. Additional tests
exercise malformed nested models, field and collection bounds, false
authority flags, exact references, missing details, oversized pair groups,
both-member conflicts, nontransitive context and public exports. No external
targets, real captures, new dependencies or Codex execution.

The accepted core creates only review leads, with no rule applicability,
semantic proof, actual authorization, temporal proof or Findings. A 100%
line coverage result is not a detection-accuracy benchmark. Existing
output-only scope filtering and semantic provenance limitations remain.
Next 16.9D: prioritization and integration with existing research workflow,
followed by Security Reasoning and False Positive Reduction. Do not equate
review lead prioritization with vulnerability confidence.
