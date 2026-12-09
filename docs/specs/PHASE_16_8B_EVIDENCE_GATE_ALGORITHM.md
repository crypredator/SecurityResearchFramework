# PHASE 16.8B - Pure evidence requirement assessment algorithm

Date: 2026-12-09
Status: proposed algorithm contract; implementation not started.

## Ownership

Codex implements only one pure deterministic algorithm module, src/srf/knowledge/rule_evidence.py, at High reasoning effort. ChatGPT defines the exact API, authors all tests, reviews source, integrates typed adapters, verifies native contracts, documents and publishes. No tests, unrelated edits, documentation, commits or pushes by Codex. Use synthetic data only. Do not access HAR, private evidence, credentials, network or filesystem at runtime. Stay within ordinary sandbox controls.

## Scope

Read AGENTS.md, docs/specs/PHASE_16_8_REVIEWED_RULE_REPOSITORY.md and src/srf/knowledge/rule_registry.py. The registry descriptors are metadata, not executable predicates. Assess readiness to invoke a separately trusted native decision contract in a later integration. No finding creation, promotion, automatic dispatch, policy inference or evidence inference.

A pure evaluator must consume a bounded normalized input from an adapter, including exact rule ID/revision/digest, one local case/scope/context binding, and fixed requirement/alternative keys drawn from the existing registry vocabulary. Evidence assertions must carry explicit state and opaque evidence reference IDs; the adapter, not this algorithm, verifies provenance and case binding. Treat an absent, unverified, contradictory or mismatched assertion as unresolved, never as proof. Reject unknown keys, duplicate conflicting assertions and foreign-context evidence. Distinguish:
- missing prerequisite,
- verified unmet prerequisite,
- unresolved/contradictory assertion,
- excluded alternative,
- alternative still possible or positively established.
A positive prerequisite does not prove a vulnerability; a verified alternative can defeat readiness for the selected allegation without proving the target safe.

Only a registry-resolved exact reviewed native descriptor can be considered for readiness; an imported metadata-only descriptor must abstain. A bare boolean, digest or self-asserted reviewed flag must not be interpreted as review authority. The integration boundary must obtain the actual record from the trusted registry by exact identity, not deserialize review authority from an input. Do not add a review/activation mechanism here. Readiness is descriptive and cannot enable dispatch (dispatch_enabled remains false).

Define closed output states and fixed diagnostic codes for READY_FOR_NATIVE_REVIEW, NOT_READY, UNKNOWN and UNSUPPORTED. READY requires all required assertions verified and all declared alternatives explicitly excluded, and has advisory/assessment-only semantics. Preserve supporting and missing evidence separately, deterministic order, no raw evidence values. Empty requirements or alternatives do not confer readiness; no guessing unsupported rule semantics. Native engines and their own explicit analyst acceptance are still required. No temporal proof inference or weakening of provenance gates.

Before assigning the algorithm, ChatGPT will finalize concrete dataclasses, enum values, resource limits and truth table against the actual 16.8A implementation. Codex must not invent trust or source parsing APIs. Independent acceptance will include exhaustive state combinations, missing/duplicate/conflicting/cross-context evidence, digest/revision mismatch, unreviewed imports, empty requirements, alternative exclusion, no I/O, and proof that no result creates a Finding or dispatches a native engine.
