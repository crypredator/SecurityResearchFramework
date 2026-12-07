# PHASE 16.3 - Authorization and Data Exposure Decisions

Date: 2026-12-07. Published parent: 68ddb2480ec6d3d45f0e4b764227f313ba384899. Local implementation and technical checks completed by ChatGPT through Commander. No author-independent review. Publication pending authorization.

## Scope and trust boundary

Extend the existing PHASE 16.2 offline vertical slice rather than duplicate the Core, provenance, coverage or finding lifecycle. All rules are conditional on explicitly accepted, digest-bound, independent fixture context. The accepted document establishes the asserted policy, effective subject and role or audience; hashing does not establish authenticity. A pattern, JWT claim, caller-controlled header or HTTP status is not authority. All rules still require one selected canonical GET/HTTP 200 exchange in a fresh complete single-capture case, same exact declared origin/path and tenant, no delegation, and applicable protected response evidence. No query, multi-role, cross-tenant, cross-capture, write, backend effect or active network semantics. Existing import, source coverage and bounded resolver contracts are unchanged.

## Class-specific rules

| Rule | Accepted context and violation | Required captured evidence |
|---|---|---|
| I01.owner-only-read.v1 | Owner-only policy and effective subject different from owner | Two positive exact resource/state operands |
| I02.privileged-read.v1 | Two explicitly declared roles, one allowed and one denied; one known authenticated effective role; operation policy allowed_role_only; denied role | Matching resource and protected read projection, two positive exact operands |
| I03.protected-field-read.v1 | Same role-context requirements; operation_policy both_declared_roles, one role allowed to read protected field and the other denied | Matching resource and protected field, two positive exact operands |
| D01.restricted-credential-read.v1 | Explicit owner-only credential audience, owner/excluded subject known, operation allowed for both declared subjects, owner-attested nonplaceholder restricted fixture credential classification | One positive nonsecret resource identity operand and exactly one fresh native redacted high-confidence bearer_credential match in top-level authorization response member |

Role policy uses only the explicitly declared two roles, not an arbitrary mismatch. Unknown labels, conflicting or unlisted roles, false/numeric substitutes for explicit authentication/single-role assertions, unknown delegation, mismatched source and incomplete evidence abstain. Owner/effective-subject/tenant/policy version unknown sentinel labels also abstain. I01 keeps its existing field names, rule identifier, stable ID namespace, summary and function signatures; input label and origin-port validation are more conservative. I02 and I03 documents are not interchangeable. No general role hierarchy, wildcard ACL, BFLA write effect or mass assignment support.

## D01 privacy and proof

SecretReadDocument contains no credential value or credential-value digest. It binds the accepted independent classification and audience to the exact HAR receipt/blob, occurrence/message IDs, sensitive evidence ID, scalar match ordinal, detector/ruleset versions and fixed authorization field. Owner classification is required; the detector pattern cannot establish credential validity or nonplaceholder status independently. No online credential validation, retrieval of additional data or account access.

Use existing positive coverage for the nonsecret resource field. Never request a secret operand or relax the existing detector/coverage policy. Re-run analyze_sensitive_data on the current import with 1000 exchange / 2048 evidence / 64 diagnostic limits and other native defaults. Require complete analysis and import, no diagnostics, exact receipt/blob/case, supported analyzer/ruleset versions, coherent exchange/evidence counts and one matching redacted native record. Recompute the native evidence identity using its published source-based formula. Require exact selected response, source field body, JSON pointer /authorization, high confidence bearer_credential, bearer_token kind, credential class, scalar match ordinal, fixed redaction and no offsets. Duplicate matches, malformed/duplicate JSON, missing or different source evidence, partial native results, invalid budgets and incompatible versions abstain. The strict positive nonsecret resource coverage additionally checks the full selected representation. This is a redacted detector-based evidence path, not a bypass of privacy comparison. A captured string pattern plus accepted owner attestation supports only the specific conditional disclosure claim, not a real token-validity or backend compromise claim.

## API and materialization

Existing evaluate_owner_only_read / assess_owner_only_read remain. Added evaluate_privileged_read / assess_privileged_read, evaluate_protected_field_read / assess_protected_field_read, evaluate_restricted_credential_read / assess_restricted_credential_read. Shared exact source binding, coverage, provenance, case immutability and explicit assessment. New RoleReadDocument and SecretReadDocument use strict bounded typed inputs. All functions use import_result, context_bytes, accepted_context, requests, policy, options=None. Assess functions additionally require assessment. No externally constructed decision/proof is accepted. Assessment re-evaluates the source, checks exact claim/evidence IDs, applicable policy version and rule-specific impact. D01 requires disclosure_of_attested_restricted_credential; I01-I03 require disclosure_of_bound_protected_state. No automatic confirmation.

One conditional positive result derives four source-bound evidence records, four separate observations, one inferred claim and one Potential Finding. D01 records the selected credential-pattern evidence as redacted with native evidence identity and transformation history. Separate assessment returns a new immutable case with one Confirmed Vulnerability of the same stable identity. Rule namespaces are isolated. Refutation applies only to the selected allegation. Inconclusive results produce no finding. Only fixed rule/status/diagnostic are serialized in safe DecisionResult; native case and claim ID remain local.

## Limits and next step

No new dependencies, Core, HAR, previous analyzers, pipeline, GUI or CLI changes. One decision per call; no automatic candidate selection or multi-finding aggregation, cross-receipt comparison, automatic policy discovery or real-world accuracy claim. Accepted independent authority is a trust assumption, not cryptographic source authentication. No real credentials or capture data in tests. Scope intentionally covers the first read-only slices, not full I02/I03/D01 classes; I04 remains deferred. Guided evidence/context assembly and usable findings views remain necessary. Next planned stage PHASE 16.4 business-logic finding materialization, with explicit policy and effect evidence. Do not lose the practical guided workflow and representative benchmark requirements.

## 2026-12-07 - PHASE 16.3 release

Publication authorized. Final full verification: 1452 passed in 18.52 s; all release gates passed. The commit containing this record identifies the intended release; remote verification follows. Previous pending statements are historical.
