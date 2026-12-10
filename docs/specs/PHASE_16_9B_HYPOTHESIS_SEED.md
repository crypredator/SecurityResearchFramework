# PHASE 16.9B - Explicit hypothesis review seed

Date: 2026-12-10
Status: accepted standalone offline preparation adapter.

## Contract

prepare_hypothesis_seed(source, *, manifest, acceptance, registry, selection)
returns a HypothesisSeed. HypothesisSelection names an exact rule ID, revision,
descriptor digest and 1..16 distinct passive signal IDs. Selection is explicit;
this adapter does not discover hypotheses automatically. It revalidates the
selection and checks the registry record against a fresh compiled built-in
registry, rejecting unreviewed rules and tampered records. It recomputes the
passive catalog using the supplied accepted scope, rather than accepting a
caller-provided catalog as evidence. Selected signals must be present in that
catalog. Their occurrence union is bounded to 256 and canonicalized.
The compiled rule's required exchange count and exact request method are
checked independently. Shape blockers are explicit, not semantic decisions.

The result includes exact rule and scope/import binding, selected signal and
occurrence references, every compiled requirement as missing, every alternative
as unassessed and the post-readiness gates. Catalog incompleteness is visible.
All results are UNASSESSED even when no shape blocker exists. Flags for semantic
applicability, contradiction assessment, authorization, source provenance,
scope isolation, finding and dispatch are false. No severity or score.
Canonical bounded models prevent duplicate references and authority flags
at ordinary validation boundaries. No new native detector or dependencies.

## Trust boundaries

Native signal IDs are not necessarily core Evidence IDs. A selected signal is
not proof that a requirement holds or that an alternative is excluded.
A shape match is not semantic applicability. The accepted scope snapshot
does not commit every body field; recomputation checks the current projection,
not source-byte integrity or a signed immutable snapshot. The baseline still
processes the entire supplied local capture before output filtering.
No assertion truth, transitive provenance, legal authorization, GUI or
automatic pipeline enforcement. Model instances are not signed attestations.
No arbitrary executable external rules, active requests or finding promotion.

## Next

16.9C: design a bounded offline discovery contract that explicitly separates
native observation linkage, unresolved predicates, counterevidence and
hypothesis status. Do not equate method/count matches with vulnerability
evidence. ChatGPT implements auxiliary models, adapters and test infrastructure;
Codex only the complex main algorithm if required by AGENTS.md. Assess
precision and recall on labelled synthetic positive and negative controls
before accuracy claims. Retain the single-account/single-HAR baseline and
request additional context only when justified. Existing semantic provenance,
scope isolation and GUI integration tasks remain open.
