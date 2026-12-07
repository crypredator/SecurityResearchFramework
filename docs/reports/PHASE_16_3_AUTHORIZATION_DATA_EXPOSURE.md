# PHASE 16.3 - Authorization and Data Exposure

Date: 2026-12-07. Baseline: 68ddb2480ec6d3d45f0e4b764227f313ba384899. Status: local technical checks passed, pending explicit publication approval. Implementation and review by ChatGPT through Commander; Codex not used. No independent review by a different author.

## Implementation

Reused the PHASE 16.2 evidence decision engine for I02 role-restricted operation reads, I03 role-restricted protected field reads, and D01 restricted credential response reads. Read-only synthetic owner/role policies are explicit and evidence-bound. Role contexts require one authenticated effective role selected from two declared distinct roles, consistent operation/field policy, same tenant and absent delegation. D01 uses one positive nonsecret resource coverage request plus one fresh redacted bearer credential match from existing SensitiveDataAnalysis; no secret operand or value/hash in the accepted context. It requires explicit classification of the exact evidence and a credential-specific impact assessment. No detector/coverage, Core, HAR, pipeline, GUI or CLI contract changes. I01 identity namespace is preserved; unknown context labels and invalid origin ports now abstain.

Materialized findings remain conditional on the accepted policy context until a separate analyst assessment. Rule-specific assessment prevents cross-class promotion. Existing one-finding identity, immutable case, explicit source provenance, safe fixed-code serialization and positive evidence requirements retained. See docs/PHASE_16_3_AUTHORIZATION_DATA_EXPOSURE_SCOPE.md for the precise bounded subset.

## Technical verification

149 targeted decision tests passed in 1.04 s, including 46 previous and 103 new (role/owner hardening and credential evidence). Full pytest: 1452 passed in 19.86 s, all 1349 previous tests retained. Ruff check, scoped Ruff format, compileall, pip check and git diff check passed. Repository-wide format was not rechecked because previously documented unrelated format drift is outside this scope. Intermediate formatting/lint issues were corrected. A Commander output-storage failure during initial inspection was worked around by reading the published commit; the local source and test results were subsequently read directly. No real traffic or credentials were used.

Tests include valid and denied role controls, cross-policy mismatch, unknown/unlisted roles, false and numeric authentication assertions, unknown tenant/subject/policy, source/receipt mismatch, exact typed resource/state comparison, missing/partial evidence, explicit assessment and cross-rule rejection, I01 stable identity, D01 absent/empty/non-string/malformed/duplicate/nested/multiple pattern evidence, wrong detector identity/version/receipt/summary/redaction, secret-operand refusal and no detector dispatch on failed resource binding. D01 test instruments SourceResolver.resolve to verify only the nonsecret id field is resolved; tests forbid Python sockets and DNS. This is not a system-wide network isolation proof.

## Labelled synthetic smoke

One selected one-exchange case for each of positive, authorized and incomplete context, per rule. Expected and observed decisions agreed in all 12 cases; 4 evidence_satisfied, 4 refuted, 4 inconclusive, zero automatic confirmed findings. Positive wall times excluding fixture construction were I01 5.18 ms, I02 3.50 ms, I03 3.51 ms, D01 3.78 ms. Small repeated fixture controls are not a representative benchmark and do not establish production precision, recall or latency. Separate positive unit tests exercise explicit assessment into Confirmed Vulnerability.

## Limitations

This is not autonomous vulnerability discovery. Each decision still requires an explicitly selected exchange, a complete fresh capture and an independent accepted fixture context. No automatic discovery of ownership, effective role, policies or hidden resources; no live credential validation or active requests. D01 detects a credential-shaped match, and its actual restricted classification is owner-attested, not inferred from the pattern. Field rule is a read-only two-role subset; no write, mass assignment or arbitrary policy evaluation. The new rules are Python APIs only. Native cases from different calls cannot yet be merged into one reviewed finding set. Real-world evaluation and usable guided context/GUI workflow remain outstanding. No claim of a newly discovered real application vulnerability.

Next: publish after authorization; PHASE 16.4 business-logic finding materialization. Retain the guided verification and representative benchmark gates. No commit/push performed by this implementation.

## PHASE 16.3 - Post-interruption verification

On 2026-12-07 the local PHASE 16.3 implementation and acceptance report were recovered from the working tree after interrupted tool responses. The targeted 149 tests passed again in 1.17 s; full regression 1452 passed in 18.66 s. Ruff, scoped format (6 files), compileall, pip check and git diff check passed. The exact 12-file local changeset and high-confidence secret-pattern scan passed. The reviewed role and credential decision models and fresh detector evidence gate remain within the declared synthetic offline scope. No source or test changes were necessary in this follow-up. Some large Commander reads failed; targeted source reads and final test results succeeded. This follow-up is not an independent review by a different author and does not establish real-world detection accuracy. Local technical acceptance retained. No commit/push; publication pending explicit authorization.

## 2026-12-07 - PHASE 16.3 release

Publication authorized. Final full verification: 1452 passed in 18.52 s; all release gates passed. The commit containing this record identifies the intended release; remote verification follows. Previous pending statements are historical.
