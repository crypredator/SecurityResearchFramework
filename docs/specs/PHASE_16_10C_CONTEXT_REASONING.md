# PHASE 16.10C - Conditional context reasoning core

Date: 2026-12-10
Status: accepted bounded offline reasoning over existing native outcomes.

## Public API and semantics

reason_over_contexts(source, *, raw, manifest, acceptance, selection,
scenarios=(ReasoningScenario(),)) -> ContextReasoningReport

The caller selects one exact existing compiled rule, ordered exchange
positions and member ordinals. All submissions use that same selection,
scope and single original HAR. Replay the original source once using the
16.10B verified replay API. Evaluate each explicitly submitted context
through the existing scoped native engine on that freshly reproduced
source. No generated policy premises, no new detector and no external I/O.
Limits: 1..8 scenarios, each document at most 16384 bytes, at most 64
native claim evidence references per positive outcome. Exact duplicate
document digests are rejected; one missing document scenario is permitted.
Context bytes and acceptance documents are excluded from serialization.
Byte-distinct equivalent submissions are not independent votes.

The deterministic aggregate is a small closed outcome table:
all blocked -> BLOCKED; both support and refutation -> CONTEXT_DEPENDENT
(including when additional scenarios are unresolved); all support ->
CONDITIONAL_SUPPORT; all refuted -> CONDITIONAL_REFUTATION; every other
combination -> UNRESOLVED. Mixed blocked and evaluated outcomes are not
permitted because selection/scope is fixed. Missing context and native
abstentions are retained, never outvoted by repeated support. Outcomes are
sorted by submitted context digest, with missing document first. Different
documents can change the allegation itself, not just its premises; mixed
outcomes do not prove a logical contradiction in one proposition.

For positive native results, reconstruct the expected native context artifact,
receipt and occurrence using the existing rule-specific registration/profile
contract and exact submitted document. Check the original source graph plus
that extension. Retain all bounded claim evidence references, partitioned by
selected HAR occurrence versus the exact added context occurrence. Reject
invalid dependency outputs and never truncate mandatory claim references.
Refutations and abstentions retain native diagnostics, but no invented
opposing evidence IDs: current negative native outputs do not materialize
a proof case. References are identifiers, not full evidence payloads.
The report does not retain the native case; recomputation with the same
inputs is needed to inspect it. No generic verification of every semantic
selector or transformation is implied.

Preserve all compiled requirements as independently unverified, alternatives
as independently unassessed and explicit post-readiness gates. Native checks
remain conditional on the supplied policy document. No majority vote,
confidence, severity, context authenticity, legal authority, independently
verified contradiction, automatic confirmation or active dispatch.
The existing native engines may materialize temporary Potential Findings;
the aggregate does not return or promote them. A refutation concerns only
the selected native allegation and its supplied context, not the security
of the application. No automatic discovery of policy alternatives.
Existing 16.10B replay and complete whole-request scope constraints apply.

## Remaining work

Proceed to 16.11 False Positive Reduction on these conditional results,
including labelled negative controls and abstentions. General cross-rule
reasoning, independently authenticated policy, semantic transformation replay,
native negative proof materialization and GUI integration are not established
by this bounded core. Benchmark detection accuracy before competitive claims.
A single HAR/account remains the default; optional policy documents are
not second HAR captures. Additional premises may be required by a specific
native rule. Do not equate absence of those premises with proof of security.
