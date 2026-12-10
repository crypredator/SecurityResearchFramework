# PHASE 16.8 - Reviewed Security Detection Rule Repository

Status: implementation contract; no new detectors or repository implementation accepted yet.
Date: 2026-12-09

## Objective

Create an immutable, versioned registry of reviewed security rule descriptors that connects SRF's existing evidence contracts to future passive discovery and reasoning. A rule descriptor is not executable code, proof of vulnerability, or authority to act on a target. Preserve the one-account, one-HAR baseline. A second account or independent authorized context is required only when a specific rule cannot establish the required security property without it.

## Ownership and sequence

16.8A: ChatGPT implements bounded storage, strict descriptor schema, version/digest identity, exact lookup and publication/review metadata. First inventory existing guided_verification.py, _decision_models.py, native decision engines and their tests; use existing supported IDs rather than inventing detector coverage. Existing engines remain authoritative and unchanged. ChatGPT writes and runs independent acceptance tests.

16.8B: Codex implements only a narrowly specified pure rule applicability / evidence-requirement evaluation algorithm against a closed, typed predicate vocabulary. ChatGPT establishes interfaces, adapters and independently authored tests, performs integration, code review, regression, documentation, commit and push. No automatic execution of downloaded rule text, no active target actions. Design the precise algorithm contract after 16.8A establishes the registry schema; use High reasoning effort. No Codex tests or phase orchestration.

16.8C: ChatGPT integrates reviewed built-in descriptors with existing guided verification and exposes the rule inventory as read-only metadata; any new complex correlation algorithm belongs to Codex. Validate exact version/implementation binding and preserve existing decision/evidence gates. Phase 16.9 applies reviewed rules to passive observations only after acceptance.

## Descriptor contract

Strict immutable DomainModel, versioned schema and finite bounded fields. A stable rule ID plus explicit positive revision and canonical digest identify the exact descriptor; no in-place replacement or silent rollback. Retain rule family, title, explicit capability level (metadata-only, observation, hypothesis, or existing evidence-gated decision binding), violated security property, structured applicability requirements, required evidence categories, missing-evidence/abstention codes, alternative-explanation requirements, CWE/OWASP references, source provenance and review status. Design exact enums and bounds from current code, rather than arbitrary free text for predicates. No raw HAR, headers, cookies, credentials, actual target identifiers or executable strings in rule data.

Only compiled allowlisted implementation IDs may reference trusted existing decision engines. Imported metadata is untrusted/unreviewed by default. Import never confers review or binding authority, even when a digest matches, a version is higher or a JSON field claims approval. Review/activation is separate, explicit and local; do not make reviewed status a user-controlled field. Reject unknown schema fields, duplicate JSON keys, malformed types, non-finite numeric values, oversized inputs and conflicting same-ID/revision/digest metadata. Idempotent exact re-import; preserve immutable revision history. No arbitrary Python, regex execution, dynamic imports, expressions, shell commands, SQL fragments or HTTP request templates. No automatically downloaded or executed external rules. No network or target requests.

Initial registry population maps only existing verified rule subsets, such as I01.owner-only-read.v1, I02.privileged-read.v1, I03.protected-field-read.v1 and D01.restricted-credential-read.v1, with the exact native accepted evidence requirements and explicit limits. Inspect and enumerate the remaining supported native subsets before binding. Planned detector families must be marked metadata-only, never advertised as implemented. An advisory or CWE match may inform a hypothesis but cannot create or promote a finding. Existing temporal/clock provenance gate remains unchanged.

## Independent acceptance

- Canonical identity determinism, strict schema validation and bounds, immutable revisions, idempotence, conflict rejection, exact lookups and deterministic ordering.
- Imported unreviewed content cannot activate a rule, bind an engine, cause I/O, invoke code, or promote an observation.
- Explicit evidence requirement and alternative-explanation labels are bounded and closed. Unknown inputs or unsupported rules abstain, missing data cannot establish a violated security property.
- Existing native rule IDs and decision results remain unchanged; no bypass of accepted context, provenance, scope, ownership, privilege or effect evidence.
- Tests use synthetic data only. Keep the existing 2205-test baseline passing (GUI availability tracked separately), run static gates and independent negative/metamorphic cases. No detection superiority or production precision/recall claim from test counts. Record gaps and next task before release.
- No automatic active verification, no target traffic, no real captures or sensitive research data in Git or Codex prompts.

## Forward boundary

16.9 passive hypothesis discovery, 16.10 evidence correlation, 16.11 alternative-explanation/false-positive reduction, and 17 separately authorized active verification remain separate phases. The registry must not make any of those capabilities appear implemented. Live NVD retrieval and NVD affected-data interpretation remain backlog; existing advisory-only and CPE-statement-only results are distinct from findings.


## 16.8A implemented schema and trust boundary

The first registry is a single-thread-owned bounded in-memory metadata store (not SQLite persistence). RuleDescriptor is strict/frozen, schema srf-rule-descriptor.v1, rule ID and integer revision. Semantic SHA-256 covers canonical JSON of the validated descriptor; unordered requirement/classification tuples are sorted and duplicates rejected. The external bundle schema is srf-rule-bundle.v1, at most 256 KiB and 64 descriptors; at most 1024 total records including seven compiled built-ins. Imports are atomic, exact duplicates idempotent, new historical revisions below the latest rejected, existing revisions immutable. Lookup is exact and case-sensitive; built-in IDs are reserved case-insensitively at every revision. Imported descriptors are metadata_only and unreviewed; reviewed_builtin and compiled_native_catalog are assigned by the registry only, not accepted from JSON. Existing evidence-gate capability describes a native rule; all registry records have dispatch_enabled=false. There is deliberately no local review/activation method in this slice. Storage does not survive process exit; persistence and explicit review/activation require a separate trust contract. No native decision engine is called by the registry.

The seven built-in descriptors are authored summaries of existing Guided Verification policies, not complete executable predicate definitions. Their IDs, methods, member counts and policy names are checked against the actual native catalog. Requirement and alternative codes are a closed descriptive vocabulary; they cannot replace native proof requirements. Classifications are metadata, not proof; no speculative CWE/OWASP labels on the three business rules. Titles and IDs are bounded inert text, not a credential scrubber. Do not import sensitive data. This slice does not implement predicate evaluation, GUI binding, automatic findings or new vulnerability detection.


## 2026-12-10 - Evidence readiness and post-readiness gates

The explicit_analyst_assessment requirement was moved out of each built-in descriptor's pre-review requirements and into post_readiness_gates. Evidence readiness must not require a human decision that logically happens after native review. A READY_FOR_NATIVE_REVIEW result never means analyst acceptance or vulnerability confirmation. Exact API/truth table for the pure 16.8B evaluator is in docs/specs/PHASE_16_8B_EVIDENCE_GATE_ALGORITHM.md. Its normalized assertion states are adapter outputs, not independently authenticated facts; the later ChatGPT adapter must verify the exact compiled registry record and every evidence/case/scope/context binding before invoking the pure evaluator.


## Descriptor revision note

The compiled built-in descriptors now use descriptor revision 2 (native engine IDs retain their v1 suffix). Revision 2 records the semantic correction separating pre-review evidence requirements from post-readiness analyst gates. The 16.8A registry was newly introduced and has no persisted production history; no existing local or imported revision is rewritten. The descriptor schema identifier remains v1 because the new post_readiness_gates field is additive and has a safe default for metadata-only imported v1 bundles.
