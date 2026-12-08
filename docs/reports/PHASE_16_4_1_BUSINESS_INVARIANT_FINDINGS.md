# PHASE 16.4.1 - Business Invariant Findings

Date: 2026-12-08. Published parent: 6b7932c3d5e32d156eafc8018ba59d4918468c02. Local technical acceptance passed. Implementation and review by ChatGPT through Commander, without Codex; not reviewed independently by another author.

## Implemented subset

New srf.engines.invariant_decision module and public RelationshipDocument, RelationshipAssessment, RelationshipDecision, evaluate_required_relationship and assess_required_relationship APIs. The original Core, HTTP importer, stateful analyzers, pipelines and previous decision APIs are unchanged. No new dependencies.

This first subset evaluates an accepted, digest-bound, independent synthetic fixture policy requiring equality between the phase and status fields of a security-relevant authoritative orders projection. Requires one fresh complete single-exchange HAR, PATCH/HTTP 200, exact origin/path with no query, known tenant and resource, five distinct exact top-level member ordinals for id, tenant_id, phase, status and projection, and a positive boolean projection guard. The two state fields must have supported enum semantics. The closed mapping and RequiredRelationship equality profile are built inside the engine, not accepted as external verdicts. The native analyzer is re-run with one profile/rule. Native manifest, semantic profile identity, source/evaluation/role/coverage bindings, scope identifiers, completeness and absence of suppressed or contradictory evidence are checked. Nonsecret resource and tenant values are independently compared to the accepted context using the bounded source resolver. This is a conservative schema-specific subset, not arbitrary business-policy inference.

The positive fixture materializes seven source-bound evidence records and direct observations, one inferred conditional claim and one Potential Finding in a new ResearchCase, with a separate accepted context receipt. A separate evidence-bound assessment reruns the evaluation and creates one Confirmed Vulnerability with the same stable identity. Original input and earlier derived case remain immutable. A consistent projection refutes only the selected allegation; incomplete evidence abstains. Safe result serialization contains fixed rule/status/diagnostic only.

## Technical verification

57 new tests passed in 1.20 s. Full regression: 1509 passed in 20.08 s, including all 1452 previous tests. Ruff check, scoped Ruff format (5 files), compileall, pip check and git diff check passed. The previously documented unrelated repository-wide formatting drift was not rechecked.

Tests exercise positive/consistent/inconclusive decisions, independent context digest and authority, wrong tenant/resource/origin/path/receipt/blob/message, duplicate or wrong ordinals, projection guard, typed values, partial/multi-exchange/over-limit input, prior semantic entities, native result mismatch and suppression, contradictory/incorrect proof, assessment binding, reimport stability and offline sockets/DNS denial. Actual synthetic HAR imports cover malformed and duplicate JSON, absent body/member, non-200 status and wrong HTTP method. Reordered fields with exact declared locators remain supported. Initial lint/format issues were corrected.

## Limits

Only a synthetic readout of an explicitly declared security projection is evaluated. No evidence of actual backend commit, workflow bypass, financial loss, unauthorized write or real application vulnerability is established. Authority acceptance is not source authentication. No real capture, credentials, network requests, temporal promotion, automatic policy discovery, batch workflow, GUI/CLI integration or representative precision/recall benchmark. The rule is a first vertical slice, not all Business Invariants. Idempotency and non-temporal conflict finding decisions remain pending. Existing G0 clock-provenance gate is unchanged.

Next: PHASE 16.4.2, only with explicit accepted policy and independently justified final-effect semantics. Do not equate distinct response IDs with duplicate backend effects. Preserve guided workflow and representative benchmark requirements.

## 2026-12-08 - PHASE 16.4.1 and 16.4.2 release

User authorized publication of the two locally accepted slices. Parent main 6b7932c3d5e32d156eafc8018ba59d4918468c02 verified before staging. Final combined verification: 1602 pytest passed in 25.45 s (150 new tests across the two slices), Ruff/scoped format, compileall, pip check and diff check passed. RequiredRelationship and Idempotency Findings now provide narrowly scoped synthetic offline policy decisions, exact source binding and explicit analyst assessment. No backend execution, financial loss, real-world accuracy, general schema coverage or active verification claim. No new dependencies or changes to existing analyzer semantics. Implementation and review not author-independent. The commit containing this record is intended for main, subject to remote verification. Earlier pending-publication statements are historical. Next: PHASE 16.4.3 non-temporal Conflicting State Transition Findings; preserve the G0 clock provenance gate.
