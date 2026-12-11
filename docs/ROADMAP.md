# Дорожная карта

Основание — каркас v0.1.0. Порядок ниже задаёт зависимости разработки до v1.0. Привязка к будущим версиям предварительна.

| № | Приоритет | Ориентир | Проверяемый результат |
| --- | --- | --- | --- |
| 1 | Core Observation Model | v0.2 | Наблюдения с источником, независимыми статусами, контекстом и явной неопределённостью. |
| 2 | Format-Agnostic HTTP Import | v0.2 | Общий import contract и HAR 1.2 offline adapter; Provenance, body states, structured fields, resource limits и повторный импорт. CLI workflow и дополнительные adapters — отдельно. |
| 3 | Endpoint & API Inventory + Import CLI | v0.3 | Реализовано в PHASE 10: локальный HAR CLI, conservative origin + exact path grouping, operations by observed method, query/form parameter names, response status evidence и source provenance. Route-template inference не выполняется. |
| 4 | Semantic Response Analysis | v0.3 | Реализовано в PHASE 11: HTTP status, conservative top-level JSON application signals, evidence, uncertainty и alternatives. Business operation status остаётся unknown без endpoint-specific contract; intermediary attribution не выполняется. |
| 5 | Identity & Authorization Correlation | v0.4 | Реализовано в PHASE 12: allowlisted identity hints, unverified JWT claims, session/token hints, exact equality groups и candidate relations; ownership/authentication/authorization не подтверждаются. |
| 6 | Sensitive Data & Secret Analysis | v0.5–0.7 | Реализовано в PHASE 13: offline detection credentials, PII и financial-data candidates с redaction-only evidence, safe selectors, charset validation и bounded scanning. JS/Android adapters и sanitized export pipeline остаются отдельными этапами. |
| 7 | Business Logic & Stateful Analysis | v0.8 | PHASE 14.1 реализует offline Stateful Observation. PHASE 14.2 Workflow Correlation прошла independent review и final regression acceptance локально: explicit typed correlation, tenant/origin isolation, strict provenance, bounded workflow graph, async 202/Location candidates и отдельная trace context plane. PHASE 14.2 опубликована в GitHub main commit a55189ab6150bf9b57549246ac05eb673e7c4f0f. PHASE 14.3 architecture contract v1.0 утверждён; implementation pending. Prerequisite — PHASE 13 Source Coverage & Privacy Policy Hardening, затем 14.3.1 Foundation, 14.3.2 Business Invariants, 14.3.3 Idempotency и 14.3.4 Concurrency. |
| 8 | Protocol & Infrastructure Analysis | v0.8 | Учёт видимости на каждом узле, протокола, CDN, кеша и нормализации при экспорте. |
| 9 | Evidence Correlation | v0.9 | Прослеживаемая цепочка от вывода к источнику и записи решения исследователя. |
| 10 | Findings & Reporting | v0.9–1.0 | Очищенный отчёт с классом, влиянием, ограничениями и проверяемыми ссылками. |

Локальные справочники OWASP, CWE, CVE и версии CVSS поддерживают классификацию по мере готовности данных. К v1.0 требуется сквозная проверка от синтетического импорта до отчёта, в том числе на неполном и противоречивом evidence. Базовые ссылки на источник нужны с этапа 1. Возможный LEVEL 3 согласуется отдельно.

Объём реализации каждого движка согласуется отдельно.


**Local checkpoint (2026-12-05):** PHASE 13.1 Source Coverage & Privacy Policy implemented, locally verified (884 full / 170 targeted), publication pending. PHASE 14.3 contract approved; PHASE 14.3.1 Analysis Foundation is next after prerequisite acceptance/publication. No changes to planned 14.3.2–14.3.4 scope.

**Release decision (2026-12-05):** PHASE 13.1 accepted for publication. The next separate implementation stage is PHASE 14.3.1 Analysis Foundation, followed by 14.3.2 Business Invariants, 14.3.3 Idempotency and 14.3.4 Concurrency. Existing limits and real-capture validation remain open.

**Current release decision (2026-12-05):** PHASE 13.1 published (9c9c407); PHASE 14.3.1 Analysis Foundation implemented, local technical acceptance 972 full / 88 targeted tests and synthetic benchmark PASS, release authorized. Next separately scoped PHASE 14.3.2 Business Invariants, then 14.3.3 Idempotency and 14.3.4 Concurrency. Foundation emits no domain candidates. Real capture validation, author-independent review, CI and production limits remain open.

**Current release decision (2026-12-05):** PHASE 14.3.1 published (00fce16); PHASE 14.3.2 Business Invariants implemented, local technical acceptance 1049 full / 77 targeted tests and synthetic benchmark PASS, release authorized. Next separately scoped PHASE 14.3.3 Idempotency, then 14.3.4 Concurrency. Typed invariant candidates are observed hypotheses, not confirmed vulnerabilities. Real capture validation, author-independent review, CI and production limits remain open.

**Current release decision (2026-12-05):** Stage C Idempotency implemented; local technical verification 1191 full / 142 targeted tests, all 1049 prior tests retained; Ruff, scoped format, compileall, pip check, diff check and seven synthetic workloads passed. Mixed 1000 exchanges (100 applicable, 1700 locators) 3.9293 s, peak Python bytes 35143317 excluding import. Fully applicable 500/1000 capacity workloads abstain because of existing coverage/request limits. Closed explicit profiles, exact locators, narrow item routes/tenant binding/authoritative relative clock/final record semantics, conservative group taint, complete shared proofs and atomic evidence limits. No author-independent review, actual HAR validation or measured production accuracy. Next separately scoped PHASE 14.3.4 Concurrency. Release authorized. No Stage D code yet.

## 2026-12-07 - Product alignment correction and PHASE 16.2 scope

Published baseline a033dba497263e5b29e710b1304211bfecec6e7d. Architecture review read the original product strategy, requirements, roadmap, coverage matrix, Core models/validation and relevant analyzer contracts from this commit. Original LEVEL 1/2/3 distinction and requirement for analyst-confirmed evidence are retained. The missing layer is Evidence Correlation / Security Decision / Guided Verification / Findings & Reporting. PHASE 16.1 is a GUI foundation only, not a finished vulnerability-finding product.

Next implementation: PHASE 16.2, a narrowly scoped I01 owner-only read vertical slice on controlled synthetic local evidence. It must distinguish evidence_satisfied, refuted and inconclusive, materialize valid Core claims and require explicit assessment for confirmation. No network execution or automatic promotion. Preserve existing analyzer and temporal contracts. Follow with class-specific authorization/data-exposure rules, business-logic findings, guided verification, Findings GUI, reporting, practical accuracy benchmark and packaging. LEVEL 3 separately scoped and authorized; no blanket active testing. Other matrix classes and protocol/infrastructure coverage remain backlog.

See docs/PHASE_16_2_EVIDENCE_DECISION_SCOPE.md for traceability, implementation boundary and acceptance. This supersedes older GUI-only next-step directions without removing historical records. No source code or tests changed in this architecture preparation; no commit/push. Codex receives strict implementation-only assignment; reviewer executes the test matrix and full acceptance.

## 2026-12-07 - PHASE 16.3 local technical acceptance

Published parent 68ddb2480ec6d3d45f0e4b764227f313ba384899. ChatGPT implemented and tested this phase through Commander without Codex. 1452 full pytest passed in 19.86 s; 149 targeted decision tests in 1.04 s, 103 new, prior 1349 retained. Ruff/scoped format, compileall, pip check and diff check passed. I02 privileged GET, I03 protected-field GET and D01 redacted credential GET supported as narrow explicit synthetic policy decisions. Reuse shared evidence materialization and separate assessment; I01 namespace retained. D01 re-runs redacted detector with positive nonsecret resource coverage; no secret operand, no credential validation and no network. Unknown labels, ambiguous contexts and incomplete proofs abstain. 12 labelled synthetic controls agreed with expected results, no automatic confirmations; not production accuracy. No author-independent review of this implementation. See docs/PHASE_16_3_AUTHORIZATION_DATA_EXPOSURE_SCOPE.md and docs/reports/PHASE_16_3_AUTHORIZATION_DATA_EXPOSURE.md. No Core/HAR/analyzer/pipeline/GUI changes. Still requires selected exchange and accepted context, no automatic discovery or GUI integration. Next PHASE 16.4 business-logic finding materialization, then usable guided workflow. Local acceptance only; publication pending explicit authorization.

## 2026-12-08 - PHASE 16.5 local technical acceptance

Published parent 581ed297ff921365a719e225e6a8a6add16a2d38; local predecessor 16.4.3 remains uncommitted. Unified seven existing decision APIs with bounded shape-only rule catalog, explicit exchange selection, incomplete context drafts with canonical source bindings, fixed missing-evidence guidance, accepted context digest/schema validation, explicit read locator preparation, fresh native evaluation and separately typed assessment. Stateless replacement-context re-evaluation, no carryover of stale acceptance/assessment. Safe projections exclude draft bytes/native cases/results. No new dependencies, no existing analyzer/Core/GUI changes, no automatic policy inference or network. 1748 full pytest passed in 26.19 s; 64 new targeted tests in 1.81 s; Ruff/scoped format, compileall, pip check and diff check passed. Synthetic controls only, no second-author review or representative accuracy/effort measurements. See docs/PHASE_16_5_GUIDED_VERIFICATION_SCOPE.md and docs/reports/PHASE_16_5_GUIDED_VERIFICATION.md. Next PHASE 16.6 Findings & Evidence GUI. Multi-capture merge, persistence, broader rule schemas and benchmark remain pending. 16.4.3 and 16.5 are accepted locally; publication pending explicit authorization.

## 2026-12-08 - PHASE 16.4.3 and 16.5 release

User authorized publication of the two locally accepted phases. Parent main 581ed297ff921365a719e225e6a8a6add16a2d38 verified before staging. Final combined verification: 1748 pytest passed in 26.19 s (146 new tests across the two phases), Ruff/scoped format, compileall, pip check and diff check passed. Non-temporal conflict decisions and Guided Verification now support the seven existing narrow synthetic offline policy rule subsets. Shape suggestions are not findings; independent accepted context and explicit assessment remain mandatory. No automatic policy inference, active verification, backend-effect, real-world accuracy or general schema coverage claim. Implementation and review not author-independent. The commit containing this record is intended for main, subject to remote verification. Earlier pending-publication statements are historical. Next: PHASE 16.6 Findings & Evidence GUI; preserve source and privacy boundaries and G0 clock gate.

## 2026-12-08 - PHASE 16.6.1 local technical acceptance

Published parent 8a9fdaf5b17cb8b9a8ab88be1456ce5db1bdb4bb contains 16.4.3 and 16.5; ordinary push and exact remote main verified. First GUI workspace slice implemented through Commander: one current imported session, seven guided rule options, safe position/method/status exchange list, draft/local UTF-8 context editor, explicit digest acceptance, current decision/evidence selectors, explicit impact review and assessment, background worker, same-session navigation retention and stale input invalidation. 1770 full pytest passed in 26.86 s, 22 new tests in 2.10 s; Ruff/scoped format, compileall, pip check and diff check passed. Actual synthetic HAR import-to-GUI finding and minimum visible Tk geometry verified. No changes to existing analyzer/decision contracts, no new dependencies. Review not author-independent. No real-world accuracy claim or automatic policy/active execution. See docs/PHASE_16_6_FINDINGS_EVIDENCE_GUI_SCOPE.md and docs/reports/PHASE_16_6_1_GUIDED_FINDINGS_WORKSPACE.md. Overall 16.6 remains incomplete: next 16.6.2 in-memory collection, filters, deduplication and stale lifecycle. No persistent history or arbitrary capture/schema support. Local first slice accepted; commit/push pending explicit authorization.

## 2026-12-08 - PHASE 16.6.2A local technical acceptance

Published parent 8a9fdaf5b17cb8b9a8ab88be1456ce5db1bdb4bb; accepted 16.6.1 still local. Corrected dark theme and connected seven previously placeholder pages to existing baseline native results. Local route metadata excludes query/fragment/userinfo but can contain private path identifiers; not sanitized export. Findings exchanges show routes; existing native observation/candidate records link to guided source positions. No new detection logic, automatic policy inference, ranking or vulnerability promotion. Per-view 2000-record display cap and stage completeness visible. 1787 full pytest passed in 26.85 s, 17 additional tests; Ruff/scoped format, compileall, pip check and diff check passed. Synthetic tests only; no manual screenshot review, independent review or real-world accuracy claim. See docs/reports/PHASE_16_6_2A_RESEARCH_EXPLORER.md. Next 16.6.2B finding collection/dedup/stale lifecycle; then response structure/locator usability. 16.7-16.9 knowledge base, rule repository and passive prioritization planned before separately authorized active verification. No feed implementation yet. No commit/push.

## Forward roadmap revision: knowledge and practical discovery before active verification

- 16.7 Security Knowledge Base and CVE Intelligence: local versioned SQLite advisory/classification data, source provenance and timestamps, validated bounded import of offline snapshots first. Candidate sources NVD/CVE, CWE, GitHub Advisory Database, CISA KEV and OWASP references. External updates explicitly initiated and isolated from research traffic. Version matching must distinguish exact supported evidence from uncertain fingerprints; advisory match is not proof of vulnerability. Verify source contracts, license and data integrity before implementation.
- 16.8 Extensible Security Rule Repository: declarative versioned rule metadata, reviewed evidence predicates, applicability, alternatives, abstention and regression controls; map CWE/OWASP and research references. External text is not executable code. Preserve existing rule trust boundaries.
- 16.9 Passive Hypothesis Discovery and Prioritization: apply supported reviewed rules to captured authorized evidence; distinguish factual signals, hypotheses, candidates and findings; explain missing evidence, coverage and uncertainty. Measure precision/recall and analyst effort on labelled controls. Do not equate score with severity or confirmation.
- 17 Controlled Active Verification remains separately authorized and disabled by default. No automatic target traffic or exploitation is introduced by 16.7-16.9.

This is a plan, not implemented feed integrations or detection coverage. Later reporting, benchmark and packaging milestones remain.

## 2026-12-08 - PHASE 16.7.1 local technical acceptance

Published parent 8a9fdaf5b17cb8b9a8ab88be1456ce5db1bdb4bb. Accepted local 16.6.1 and 16.6.2A retained; 16.6.2B still open, intelligence prioritized per user feedback. Added bounded in-memory SQLite KEV catalog ingestion and exact CVE lookup, 39 new tests, 1826 full pytest passed in 26.97 s, Ruff/scoped format, compileall, pip check, diff check passed. Official schema inspected, synthetic inputs only; no public snapshot import validation, persistence, updates, target applicability or new detector yet. No source authentication claim, no network/active verification, no real-world accuracy claim. See docs/SECURITY_INTELLIGENCE_ACCEPTANCE.md, docs/PHASE_16_7_KNOWLEDGE_BASE_SCOPE.md and docs/reports/PHASE_16_7_1_KEV_CATALOG.md. One-HAR/one-account baseline, evidence-based confirmed findings and measured precision/recall/analyst effort; 100x aspiration not demonstrated. Next 16.7.2 persistent local lifecycle and actual public feed compatibility. 16.10 reasoning/evidence correlation and 16.11 alternative-explanation checks/prioritization planned before separately authorized active verification. No commit/push.


## 2026-12-09 - PHASE 16.7.3 local technical acceptance

Codex authored the core offline CVE/GHSA parser and applicability evaluator plus the narrow CVE version-semantics correction; Codex ran read-only because workspace-write was unavailable, and the reviewed diff was applied through normal repository tooling without bypassing controls. ChatGPT performed schema integration/review and authored independent adversarial tests. Added explicit packaging dependency. Supports CVE 5.x and GHSA normalized records, exact caller-supplied identity, SemVer/PEP 440, CVE version=0 sentinel, lessThan=* and SemVer N.* upper bounds, sorted changes, strict GHSA range subset and first-patched consistency. Unknown schema fields, CPE applicability/configuration trees, non-empty GHSA vulnerable_functions and unsupported versions abstain. No raw advisory prose/URLs retained; source_authenticated=false and advisory_match_only=true; no target finding promotion or target traffic.

Public compatibility: CVE-2025-54236 (CVEProject cvelistV5, 7580 bytes, SHA-256 c0985fb4b15ed09490a838b6de058304b73223f2f2f48095ba0b81b482d21623) parsed; exact Adobe Commerce 2.4.4-p15 identity produced advisory-only AFFECTED. GHSA-qmhq-mh7j-xr7c (GitHub REST, 3237 bytes, SHA-256 ec5bccb94446fe22722df3185e5428461900a9a2794e330d00634dc3f186f287) parsed; exact npm mongodb 4.0.0 identity produced advisory-only AFFECTED. These are source compatibility checks, not target tests. Temporary raw public samples are not release artifacts.

66 focused tests passed; structured module line coverage 96%. Full suite: 1907 passed, 1 skipped in 32.03 s. Ruff, scoped format, compileall, pip check, git diff --check, packaging 26.4 smoke check and normal isolated pip install -e . passed. Editable-install smoke check with --no-build-isolation could not run because the existing venv lacks build-time setuptools; no package download/bootstrap was attempted. Clean isolated installation remains to be verified. No production precision/recall, coverage or 100x claim. See docs/reports/PHASE_16_7_3_STRUCTURED_ADVISORY_APPLICABILITY.md and docs/specs/PHASE_16_7_3_STRUCTURED_ADVISORY_APPLICABILITY.md. Next: PHASE 16.7.4 CPE Applicability Tree Evaluator, implemented by Codex; 16.6.2B remains open.


## 2026-12-09 - PHASE 16.7.3 GitHub publication

Published commit `77ebcd4dd951e9d86660f22e28900b72a78b0cae` to `origin/main`; `git ls-remote` confirmed the remote SHA exactly matches. No force push. The 13-file phase commit contains 2,125 insertions and 3 deletions. The local working tree was clean immediately after publication. Temporary public CVE/GHSA JSON and Codex patch files were removed from `.srf-tmp` and were never staged. Next: PHASE 16.7.4 CPE Applicability Tree Evaluator, implemented by Codex.


## 2026-12-09 - PHASE 16.7.4A local technical acceptance

Codex authored only the bounded CPE 2.3 name parsing/matching algorithm in read-only mode (exit 0); ChatGPT reviewed the output, wrote all tests and integrated the public exports. AGENTS.md and 16.7.4 spec explicitly assign tests, integration, review and release to ChatGPT. New module cpe_names.py supports strict 11-attribute formatted names, ANY/NA, escaping, bounded edge wildcards and EQUAL/SUPERSET/SUBSET/DISJOINT/UNDEFINED relations. 129 focused tests passed (100% line coverage; 152/152 statements), including 2016 independent small wildcard-oracle comparisons. Full suite: 2037 passed in 32.18 s, no skips. Ruff, scoped format, compileall, pip check and diff check passed. No new dependencies or changes to existing structured-advisory evaluation; no target data or traffic. See docs/reports/PHASE_16_7_4A_CPE_NAME_MATCHING.md. Only the name-matching slice is accepted, not the full applicability engine. Next: 16.7.4B version ranges and three-valued tree algorithm by Codex; ChatGPT source models/parsers, tests, integration and release. Existing CPE context abstention is retained; 16.6.2B remains open. Publication requires exact remote verification.


## 2026-12-09 - PHASE 16.7.4B supported offline subset

Codex supplied only cpe_tree_engine.py; ChatGPT independently found a false-positive applicability bug in a negated contradictory range with no compatible asset (110 passed, 1 failed). Codex returned a narrow correction using read-only High mode, exit 0; ChatGPT reviewed/applied it, authored all tests and integrated cpe_sources.py, public exports and structured Advisory context gating. Ranged leaves with no compatible candidate stay UNKNOWN instead of proving absence without an explicit comparator. CNA/ADP/NVD statements remain independent; vulnerable and environmental witnesses are separate; source_authenticated=false, advisory_match_only=true. 115 algorithm tests passed (100% line coverage); 43 integration tests passed (99% rounded); 158 total focused. Full regression 2194 passed, 1 skipped in 30.10 s (existing Tk desktop init.tcl failure); Ruff, format, compileall, pip check and diff check passed. Official CVE schema advanced example produced advisory-only APPLICABLE on explicit synthetic inventory. Direct NVD API URLError; archive checks verify abstention for ineligible states and unimplemented additional affected field; positive actual NVD compatibility remains open. No target traffic, raw advisories or secrets in Git. See docs/reports/PHASE_16_7_4B_CPE_TREE_ENGINE.md. Next: verify current NVD affected semantics and positive public NVD fixture before closing full 16.7.4, then 16.8. 16.6.2B remains open. Publication requires independent remote SHA verification.


## 2026-12-09 - PHASE 16.7.4C offline NVD compatibility and 16.8 contract

Official NVD schema/API docs distinguish configurations from provider affected data. ChatGPT updated source integration only: affected presence is explicitly retained, envelope shape checked, overall UNKNOWN/NVD_AFFECTED_NOT_EVALUATED retained, diagnostic proof scoped CPE_STATEMENT_ONLY. No interpretation or storage of raw affected data, no merging. Two digest-pinned public archived NVD responses (CVE-2023-29357 and CVE-2024-7102) produced positive CPE-only proofs with explicit example inventories and overall UNKNOWN. 10 new tests; 53 source tests passed, 99% rounded line coverage. Full regression 2205 passed in 29.10 s, no skips; prior Tcl/Tk skip did not recur and no GUI fix was made. Ruff, format, compileall and pip check passed. Codex algorithm unchanged; no new complex algorithm or Codex run. Live NVD access and full affected evaluation remain backlog; close bounded archived CPE compatibility gate and proceed to 16.8. See docs/reports/PHASE_16_7_4C_NVD_COMPATIBILITY.md. New docs/specs/PHASE_16_8_REVIEWED_RULE_REPOSITORY.md defines 16.8A strict descriptor registry, 16.8B Codex-only evidence algorithm, 16.8C ChatGPT integration. No registry implementation yet. 16.6.2B remains open. Publication requires independent remote SHA verification.


## 2026-12-09 - PHASE 16.8A local technical acceptance

ChatGPT implemented bounded in-memory versioned rule metadata registry (rule_registry.py, public exports), not a new detector or execution engine. Seven compiled existing guided rules match native IDs, methods, member counts and policy names; metadata labels do not replace native proof requirements. Strict frozen descriptors, canonical SHA-256, exact lookup, immutable revisions within registry lifetime, atomic bounded imports, idempotence, conflict/rollback rejection. Imported metadata is unreviewed and metadata_only, built-in IDs reserved, no review/activation API, all dispatch disabled. Single-thread-owned, no persistence across restart; title/ID fields are inert metadata, not a secret scrubber. 66 new tests passed, 138/138 statements (100% line coverage). Full regression 2270 passed, 1 skipped in 28.20 s (existing Tk desktop unavailable, invalid command name tcl_findLibrary); no new failures/skips. Ruff, scoped format, compileall, pip check and diff check passed. No Codex run for storage-only work. No target traffic, private research data, new dependencies or detection-accuracy claims. See docs/reports/PHASE_16_8A_RULE_REGISTRY.md. Next: finalize exact 16.8B evidence algorithm API from proposed spec and delegate only algorithm to Codex High; ChatGPT tests and integrates. 16.8C native metadata integration, persistence/review activation, 16.6.2B, live NVD and affected-data evaluation remain open. Remote publication requires SHA verification.


## 2026-12-10 - PHASE 16.8B API and algorithm contract prepared (Codex pending)

Reviewed actual seven-rule Guided Verification catalog and native assessment models. Corrected contract: explicit_analyst_assessment is post-readiness, not a prerequisite to native review. Added strict typed models for RuleEvidenceSpec, EvidenceBinding, RequirementAssertion, AlternativeAssertion, RuleEvidenceInput and RuleEvidenceAssessment; exact case/scope/context binding; opaque digest references; bounded inputs; separate supporting, blocking and unresolved evidence. Final truth table in docs/specs/PHASE_16_8B_EVIDENCE_GATE_ALGORITHM.md. Built-in descriptor revisions advanced to 2 to preserve immutable version semantics after this metadata change; native engine IDs remain v1. 66 registry tests passed; existing full suite excluding the new pending test_rule_evidence.py: 2271 passed, 0 skipped, 0 failed in 33.80 s. Ruff, format, compileall, pip check passed. ChatGPT-authored adversarial tests exist locally but are intentionally uncommitted until Codex supplies src/srf/knowledge/rule_evidence.py. Codex has not yet been run. Next user runs the narrow algorithm-only prompt in Extra High mode; ChatGPT independently reviews/tests, builds trusted registry adapter and publishes. No target data or network in the algorithm. See docs/reports/PHASE_16_8B_API_CONTRACT.md. 16.8A storage remains in-memory only; 16.8C integration and 16.6.2B remain open.


## 2026-12-10 - PHASE 16.8B pure evaluator independently accepted

Codex supplied only src/srf/knowledge/rule_evidence.py. ChatGPT independently reviewed, corrected Ruff issues, fixed the stale test expectation to descriptor revision 2, added model_construct() bypass/limit tests, and exported evaluate_rule_evidence and RuleEvidenceError from srf.knowledge. Focused suite 49 passed; line coverage 122/122 (100%). Full regression 2320 passed, 0 failed, 0 skipped in 36.43 s. Ruff, format, compileall, pip check passed. post_readiness_gates >32 from bypassed Pydantic validation raises fixed invalid_input because input/output models both cap it at 32 and output must preserve it unchanged; other representable over-limit collections return UNSUPPORTED/LIMIT_REACHED. Algorithm remains pure readiness only: it does not authenticate evidence provenance, resolve registry trust, invoke native engines, create Findings or prove detection accuracy. Next PHASE 16.8C defines and implements a trusted registry/provenance adapter. See docs/reports/PHASE_16_8B_ACCEPTANCE.md. No new dependencies, target traffic, HAR or private captures.


## 2026-12-10 - PHASE 16.8C compiled rule identity adapter implemented

Added RegisteredRuleEvidenceInput and evaluate_registered_rule_evidence(registry, request). Adapter rejects caller-authored specs, revalidates nested request models, resolves exact rule/revision in local RuleRegistry, compares the full record to a fresh compiled catalog, recomputes descriptor digest, and enforces compiled_native_catalog/reviewed_builtin/native_rule_id/existing_evidence_gate/dispatch_enabled=False. Rejects imported metadata, unknown IDs/revisions, digest mismatch, mutated records/flags and corrupted registry. 20 adapter tests passed; adapter line coverage 50/50 (100%). Full regression 2339 passed, 1 skipped (existing Tk GUI unavailable: tcl_findLibrary), 0 failed in 36.82 s. Ruff, format, compileall, pip check passed. No new dependencies, target traffic, HAR or external network. CRITICAL LIMITATION: this is only rule metadata trust, not evidence provenance or authorization scope. It does not check evidence IDs against ResearchCase, verify assertion truth, or authenticate EvidenceBinding scope_id. No generic authorized target-scope object exists in current core model; do not invent one. Next PHASE 16.8D defines evidence membership and explicit authorized-scope binding before claiming a complete trust boundary. See docs/specs/PHASE_16_8C_TRUSTED_RULE_ADAPTER.md and docs/reports/PHASE_16_8C_REGISTRY_ADAPTER.md.


## 2026-12-10 - PHASE 16.8D scope matcher API prepared (Codex pending)

Repository inspection confirmed ImportResult has normalized exchange/message URL and method fields, while ResearchCase has evidence-to-occurrence and receipt/blob provenance. There is no generic authorized target-scope object; AcceptedContext is fixture-context acceptance, not program authorization. Split work into 16.8D local ScopeManifest + pure URL matcher, 16.8E explicit analyst scope acceptance and ImportResult binding, 16.8F evidence-ID and receipt/occurrence provenance. Added ScopeRule, ScopeManifest, ScopeMatch and ScopeError models in scope_models.py, exported models, authored independent tests/test_scope_matcher.py and exact contract docs/specs/PHASE_16_8D_SCOPE_MATCHER.md. Matcher must support strict IDNA/IP, exact scheme/port, explicit subdomains, path-prefix boundaries, method allowlists, exclusion precedence, ambiguous URL rejection, no raw URL output and no I/O. Codex algorithm target only src/srf/knowledge/scope_matcher.py; recommended mode Ultra. No matcher implementation/acceptance yet. No target traffic or network. See docs/reports/PHASE_16_8D_SCOPE_API.md.


## 2026-12-10 - PHASE 16.8D bounded offline matcher accepted

Codex authored the original matcher. Independent review originally found 42 passed, 1 failed (malformed IDNA fixture), then 57 passed, 17 failed after model/fixture corrections and expanded conservative path tests. At the user's explicit request ChatGPT applied the narrow _path correction directly without another Codex run. Literal semicolon, percent-encoded non-unreserved ASCII and decoded whitespace are rejected; the other existing path checks remain. Formatted the module and exported match_scope and scope_manifest_digest. Focused suite 74 passed in 0.78 s, 194/208 executable lines covered (93% rounded). Full suite 2414 passed, zero failures or skips in 28.96 s. Ruff, scoped format, compileall, pip check, public import and diff check passed. Scope classification is against the supplied local manifest only; not a legal authorization verdict, not a server routing equivalence oracle. No target traffic, external scope fetching or HAR data used. Next 16.8E: explicit case-bound scope acceptance and ImportResult integration; 16.8F evidence provenance remains open.


## 2026-12-10 - PHASE 16.8E bounded offline scope/import adapter accepted

ChatGPT implemented scope_import.py and public exports, leaving existing Codex matcher and HAR importer unchanged. Explicit local analyst acceptance binds manifest, case-label digest, receipt/blob identity and ordered scope-relevant import snapshot/counters. Classifies observed requests separately; redirects are separate UNKNOWN/MISSING_METHOD markers, never inherit request scope. Rejects mismatched acceptance and relevant invalid graph links; partial imports are not complete. Bounds 2048 exchanges and 32768 exchange/rule pairs. 30 focused tests passed (94% line coverage); full regression 2444 passed, zero failures/skips in 28.26 s. Ruff, scoped format, compileall, pip check and import passed. No Codex run for routine integration. Local declaration is not authenticated authorization, raw-source integrity or generic evidence provenance; flags remain false. Standalone API, not automatic pipeline/GUI enforcement. No actual target traffic or real HAR. See docs/specs/PHASE_16_8E_SCOPE_IMPORT_BINDING.md and docs/reports/PHASE_16_8E_SCOPE_IMPORT_ACCEPTANCE.md. Next 16.8F exact evidence membership/receipt/occurrence/blob provenance contract and isolated Codex algorithm as needed.


## 2026-12-10 - PHASE 16.8F preparation (Codex pending)

Recovered clean main baseline 3315b096089ae496f01160f68431289fc787e83e.
ChatGPT prepared bounded provenance models, independent model and resolver tests,
and exact source provenance contract in docs/specs/PHASE_16_8F_EVIDENCE_PROVENANCE.md.
Existing graph validator and native proof engines remain unchanged. Resolver
must verify selected receipt membership and raw byte size/SHA-256, then resolve
only anchored raw HAR JSON Pointers. Derived/unsupported selectors and non-HAR
profiles remain source-bound only, not semantically verified. Scope and
accepted context/authorization remain independent. Models hardened for consistent
status/diagnostic, link presence, explicit boolean integrity and sorted unique
items. Final preparation regression excluding pending resolver test module:
2458 passed, 1 skipped (existing Tk desktop unavailable), 0 failed, 29.18 s.
15 new model tests passed in the full existing-suite run; Ruff, scoped format,
compileall, pip check passed. Resolver tests not run because implementation
is absent. WIP branch phase-16-8f-evidence-provenance; do not merge unaccepted
work to main. Next Codex Very High, only evidence_provenance.py. ChatGPT owns
independent acceptance and integration. See docs/reports/PHASE_16_8F_PROVENANCE_PREPARATION.md.


## 2026-12-10 - PHASE 16.8F bounded offline source provenance accepted

Codex implemented only evidence_provenance.py. ChatGPT reviewed actual source
and Git, independently tested 81 initial cases (94% line coverage), corrected
Ruff/formatting, added 25 test cases and public API exports. Final focused
106 passed in 1.08 s; 245/254 lines covered (96%). Full regression 2550 passed,
0 failed, 0 skipped in 28.69 s; Ruff, scoped format, compileall and pip check
passed. Earlier Tk skip did not recur. Resolver verifies relevant graph
membership, exact selected receipt, source byte size/SHA-256 and direct raw
HAR JSON Pointer existence. Derived/native/unsupported selectors remain
source-bound only; integer JSON values are deliberately not preserved.
Local case/source is a trust anchor, not signed proof. No assertion truth,
context authority, scope authorization, automatic readiness, native dispatch,
finding promotion or GUI/pipeline enforcement. No real captures or target
traffic. Next 16.9 passive hypothesis discovery; explicit semantic evidence
adapter and GUI/pipeline enforcement remain separate open integration tasks.
See docs/reports/PHASE_16_8F_PROVENANCE_ACCEPTANCE.md.


## 2026-12-10 - PHASE 16.9A passive native signal catalog accepted

ChatGPT implemented passive_catalog.py and public analyzer exports without
Codex. Explicit accepted manifest/import scope is recomputed; existing native
semantic, identity, sensitive, business and workflow outputs are projected as
REVIEW_ONLY rows with native IDs and occurrence references. Missing/unresolved,
out-of-manifest, truncated or over-limit reference sets are excluded with
counts. Maximum 2000 rows, 256 projected references per row; omission visible.
Stage status retained without full-capture metrics. 18 focused tests passed,
101/101 lines covered; full regression 2568 passed, 0 failed, 0 skipped in
29.78 s. Ruff, scoped format, compileall, pip check passed. No new dependencies
or actual target traffic. Output filtering only; baseline still analyzes
whole supplied capture locally. source_scope_isolated=false, no semantic
evidence proof, authorization, finding, dispatch, new detection or ranking.
GUI and semantic provenance integration remain open. Next PHASE 16.9B:
hypothesis contract with reviewed rule applicability and missing/contradictory
evidence; ChatGPT implements auxiliary components, Codex only the complex main
algorithm if needed. See docs/specs/PHASE_16_9A_PASSIVE_SIGNAL_CATALOG.md and
docs/reports/PHASE_16_9A_PASSIVE_CATALOG_ACCEPTANCE.md.


## 2026-12-10 - PHASE 16.9B explicit hypothesis seed accepted

ChatGPT implemented hypothesis_models.py, hypothesis_seed.py, public exports
and independent tests without Codex. Explicit rule/revision/digest and signal
selection; revalidate selection, compare registry to compiled built-ins,
recompute scoped passive catalog, bind current signal and occurrence union.
Check exact request method and exchange count; preserve all requirements as
missing and alternatives as unassessed. UNASSESSED only, all authority flags
false. No automatic discovery, semantic applicability, contradiction
assessment, finding, dispatch, GUI or new detection claim. Scope filtering
remains output-only; normalized body snapshot/source byte integrity unproven.
33 focused tests passed, 107/108 lines covered (99%); full regression 2601
passed, 0 failed/skipped in 30.03 seconds. Ruff, scoped format, compileall,
pip check passed. Next 16.9C bounded discovery contract and auxiliary
infrastructure, with Codex only for complex main algorithm as necessary.
See docs/specs/PHASE_16_9B_HYPOTHESIS_SEED.md and
docs/reports/PHASE_16_9B_HYPOTHESIS_SEED_ACCEPTANCE.md.


## 2026-12-10 - PHASE 16.9C.1 discovery context accepted

ChatGPT implemented discovery_context.py, shared private passive catalog
projection, exports and independent tests without Codex. Scope recomputed,
baseline runs once, admitted native signal labels and coarse HTTP facts only;
no raw values or semantic proof. 17 new tests, 68 combined focused passed,
102/103 lines (99%). Full regression 2617 passed, 1 skipped (Tcl/Tk GUI
initialization), 0 failed in 30.25 s; Ruff, scoped format, compileall and
pip check passed. Scope filtering remains output-only. No new detection
accuracy claim. Next: main 16.9C algorithm for bounded observation-grounded
review hypotheses; preserve benign explanations and unresolved policy,
provenance and counterevidence. See docs/specs/PHASE_16_9C1_DISCOVERY_CONTEXT.md
and docs/reports/PHASE_16_9C1_DISCOVERY_CONTEXT_ACCEPTANCE.md.


## 2026-12-10 - PHASE 16.9C.2 main review discovery preparation

Accepted context adapter remains on main ade6097a03ee4f75420b0dd5104aee22cd9899cd.
ChatGPT prepared review_lead_models.py, fixed unresolved-question sets,
identity helper, independent model and algorithm tests and exact main
algorithm contract docs/specs/PHASE_16_9C2_REVIEW_DISCOVERY.md. Three bounded
review lead kinds based on explicit response conflict, sensitive data class
or directly linked state transition plus response conflict. No arbitrary
pairing, transitive inference, rule applicability or findings. Eight model
tests passed. Existing suite excluding pending algorithm tests: 2625 passed,
1 skipped (Tcl/Tk initialization), 0 failed in 29.23 s. Ruff, scoped format,
compileall, pip check passed. WIP branch phase-16-9c-review-discovery;
algorithm module absent, algorithm tests not run, do not merge to main
until accepted. Codex High only review_discovery.py. ChatGPT owns all
review, testing, integration and release. No detection benchmark or active
target requests. See docs/reports/PHASE_16_9C2_DISCOVERY_PREPARATION.md.


## 2026-12-10 - PHASE 16.9C.2 bounded passive review discovery accepted

At the user's explicit request ChatGPT implemented the main bounded
review_discovery.py algorithm directly without Codex. Exact nested model
validation, signal identity verification, direct occurrence grouping,
three review lead families, bounded anchors/related/leads and visible
incompleteness. No transitive causation, rule applicability, semantic
proof or findings. Added 17 independent test cases and public exports;
optimized oversized pair anchor handling. Initial 33 focused tests passed;
final 50 passed, 118/118 executable lines covered (100%). Full regression
2668 passed, 0 failed, 0 skipped in 30.96 seconds. Ruff, scoped format,
compileall, pip check and diff check passed. No target traffic, real
captures, dependencies or Codex. No external reviewer, detection benchmark
or GUI/pipeline integration. Next PHASE 16.9D prioritization and integration;
retain semantic provenance and scope isolation limitations. See
docs/specs/PHASE_16_9C2_REVIEW_DISCOVERY.md and
docs/reports/PHASE_16_9C2_DISCOVERY_ACCEPTANCE.md.


## 2026-12-10 - PHASE 16.9D.1 review queue API accepted

ChatGPT implemented review_queue.py, public exports and synthetic tests
without Codex. Explicit accepted import scope, single discovery pass,
exact occurrence grouping, all returned leads retained, fixed questions
deduplicated and deterministic local review-effort ordering. Embedded
discovery report retains omissions and completeness; no risk/confidence
score, findings, dispatch or semantic authority. 8 focused passed,
43/43 lines (100%); full regression 2676 passed, zero failed/skipped in
30.10 s. Ruff, scoped format, compileall, pip check passed. No external
reviewer, target traffic, real HAR, new dependency or detection benchmark.
GUI has no explicit scope acceptance; do not silently infer scope from HAR.
Next 16.9D.2 explicit local scope acceptance and session/controller/GUI
integration; existing semantic provenance and source isolation limitations
remain. See docs/specs/PHASE_16_9D1_REVIEW_QUEUE.md and
docs/reports/PHASE_16_9D1_REVIEW_QUEUE_ACCEPTANCE.md.


## 2026-12-10 - PHASE 16.9D.2 review workspace accepted locally

ChatGPT implemented explicit ScopeManifest JSON submission, exact-text
confirmation, current-import acceptance, single-worker review queue job,
session reset and dedicated Review Queue GUI without Codex. Findings remain
separate. Last completed scope digest and completeness/omissions visible.
20 focused passed, 99/108 lines (92%); full regression 2696 passed,
0 failed/skipped in 31.30 s. Tk smoke tests ran. Ruff, scoped format,
compileall, pip check passed. No manual visual inspection, external reviewer,
real HAR, target traffic, dependencies or detection benchmark.
Manual manifest paste; no persistence or automatic authorization.
Scope remains output filtering, not source isolation or semantic proof.
Initial remote preflight failed DNS resolution of github.com; local changes
accepted, publication must be verified before closing release. Next
PHASE 16.10 Security Reasoning Engine after remote SHA verification.
See docs/specs/PHASE_16_9D2_REVIEW_WORKSPACE.md and
docs/reports/PHASE_16_9D2_REVIEW_WORKSPACE_ACCEPTANCE.md.


## 2026-12-10 - PHASE 16.10A scoped native reasoning bridge accepted

ChatGPT integrated existing seven native gates with explicit compiled rule
identity, accepted import scope and selected exchange/context binding without
Codex. Whole observed-request scope and complete import required; mixed or
unknown scope blocked before native evaluation. Submitted context digest is
not authority. Existing native Potential Finding/refutation/abstention
preserved, no confirmation or new detection logic. 36 focused passed,
82/82 lines (100%); full regression 2732 passed, 0 failed/skipped in
32.10 s. Ruff, scoped format, compileall, pip check passed. No actual
target traffic, external reviewer, real HAR, new dependencies or detection
benchmark. Original source-byte verification, semantic provenance,
general reasoning and GUI integration still open. Next PHASE 16.10B
source replay/provenance and explicit reasoning contract; keep semantic
authority and counterevidence distinct. See
docs/specs/PHASE_16_10A_SCOPED_REASONING.md and
docs/reports/PHASE_16_10A_SCOPED_REASONING_ACCEPTANCE.md.


## 2026-12-10 - PHASE 16.10B source replay and scoped integration accepted

ChatGPT implemented source_replay.py and replayed_reasoning.py, exports and
independent synthetic tests without Codex. Same caller-supplied HAR bytes,
exact SHA-256/size, single receipt, clean repeat import and exact modeled
graph/exchange/summary/metadata comparison except run timestamp. 32 MiB
and 2048 normalized exchange limits; existing importer discovered-entry
ceiling remains. Freshly reproduced import passed to existing scoped
native evaluation, all seven synthetic native rules preserved Potential
Finding only. Tampered body with unchanged scope snapshot rejected.
53 focused passed, 147/148 lines (99%); full regression 2785 passed,
0 failed/skipped in 31.59 s. Ruff, scoped format, compileall, pip check
passed. No actual target traffic, real HAR, external reviewer, dependency
or detection benchmark. Same importer, not independent wire proof;
semantic assertions, independent policy authority, generic transformation
replay and GUI wiring remain open. Next 16.10C reasoning contract over
source-replayed native evidence, explicit premises, refutation and
missing/contradictory evidence. See docs/specs/PHASE_16_10B_SOURCE_REPLAY.md
and docs/reports/PHASE_16_10B_SOURCE_REPLAY_ACCEPTANCE.md.


## 2026-12-10 - PHASE 16.10C conditional context reasoning accepted

ChatGPT implemented context_reasoning.py, exports and independent synthetic
tests without Codex. One verified HAR replay, fixed compiled rule and
selection, 1..8 explicitly supplied contexts, bounded exact digest/graph
binding and native outcomes. Closed conditional support/refutation,
context-dependent, unresolved and blocked aggregate, no voting or
automatic confirmation. Positive native claim evidence partitioned between
HAR and exact added context artifact; negative diagnostics preserved without
invented counterevidence IDs. Initial 32-reference cap and source-only
graph assumption caused test failures and were corrected; 64-reference cap
preserves the existing idempotency 41 references. Final 41 focused passed,
181/185 lines (98%); full regression 2826 passed, 0 failed/skipped in
33.57 s. Ruff, scoped format, compileall, pip check passed. All compiled
premises and alternatives remain independently unverified/unassessed.
No independent policy truth, verified semantic contradiction, real HAR,
target traffic, external reviewer, dependencies, GUI integration or
detection benchmark. Next PHASE 16.11 False Positive Reduction; retain
general reasoning, semantic provenance and integration limitations.
See docs/specs/PHASE_16_10C_CONTEXT_REASONING.md and
docs/reports/PHASE_16_10C_CONTEXT_REASONING_ACCEPTANCE.md.


## 2026-12-10 - PHASE 16.11A false positive review accepted

ChatGPT implemented false_positive_review.py, exports and synthetic tests
without Codex. Fresh conditional reasoning, fixed review disposition and
per-context diagnostic actions; all outcomes and unresolved prerequisites
retained. Conditional refutations are not global suppressions; all
confirmation/global suppression flags false. Seven positive and seven
benign shape-matching controls behaved as labelled; missing, stale and
misbound contexts abstained. 49 focused passed, 60/60 lines (100%).
Full regression 2873 passed, 2 skipped (Tcl/Tk initialization), 0 failed
in 34.48 s; Ruff, scoped format, compileall and pip check passed.
No new detector, independent policy proof, generic alternative exclusion,
real HAR, external reviewer, target traffic, dependencies or representative
accuracy benchmark. Existing GUI assessment path unchanged. Next 16.11B
enforce the replayed conditional review gate in the verification workflow,
preserving analyst semantics and preventing stale-result promotion.
See docs/specs/PHASE_16_11A_FALSE_POSITIVE_REVIEW.md and
docs/reports/PHASE_16_11A_FALSE_POSITIVE_REVIEW_ACCEPTANCE.md.


## 2026-12-10 - PHASE 16.11B verification workflow accepted

ChatGPT integrated replayed false positive review into desktop Findings
workflow without Codex. Current local HAR path and explicitly accepted
manifest bound to session; new scope/import/context/selection invalidates
old results. Existing direct GUI confirmation path replaced by local
analyst note on conditional support, not finding promotion. Native
assessment APIs unchanged. 65 focused GUI/controller tests passed;
controller 173/183 lines (95%), workspace 294/331 (89%). Full regression
2884 passed, 0 failed/skipped in 33.37 s. Ruff, scoped format, compileall,
pip check passed. Actual Tk tests ran, no manual visual review or external
reviewer. No real HAR, target requests, new dependency or detection
benchmark. GUI one context at a time, evidence IDs rather than selectors,
nonpersistent notes; independent policy truth and generic semantic
provenance remain open. Next final integration and representative labelled
benchmark, then release readiness. See
docs/specs/PHASE_16_11B_VERIFICATION_WORKFLOW.md and
docs/reports/PHASE_16_11B_VERIFICATION_WORKFLOW_ACCEPTANCE.md.


## 2026-12-10 - Final integration: evidence inspection and metadata report

ChatGPT connected Review Queue selected exchange navigation to verification,
retained bounded native Evidence descriptors locally and added explicit
Copy metadata JSON in GUI, without Codex. Local descriptors excluded from
serialization/repr; reports exclude raw HAR, context documents and notes.
Scope/replay/conditional review unchanged. Digests are not anonymization.
151 focused passed; context reasoning 185/190 lines (97%), verification
controller 177/187 (95%), workspace 315/355 (89%). Full regression 2894
passed, 0 failed/skipped in 34.91 s; Ruff, scoped format, compileall and
pip check passed. Actual Tk tests ran. No external reviewer, manual visual
review, real HAR, target requests, dependencies or accuracy benchmark.
Single-context GUI, nonpersistent notes, independent policy truth, generic
semantic provenance and legacy assessment boundary remain limitations.
Next representative labelled benchmark and release readiness. See
docs/specs/FINAL_INTEGRATION_EVIDENCE_REPORT.md and
docs/reports/FINAL_INTEGRATION_EVIDENCE_REPORT_ACCEPTANCE.md.


## 2026-12-10 - Release benchmark development baseline accepted locally

ChatGPT added offline benchmark script, independent accounting tests and
proposed holdout protocol without Codex or production code changes.
56/56 known synthetic scenario outcomes matched; complete-policy 7 TP,
7 TN, 0 FP/FN; shape-only baseline 7 TP/7 FP. Including missing context:
7 positive and 7 negative abstentions, effective recall and coverage
50%, precision 100% on this small reused-fixture workload only. No
independent holdout, autonomous discovery accuracy or scanner comparison.
First regression 2895 passed, 1 failed, 1 skipped; existing Sensitive Data
test had a short CVV substring collision with source_receipt_id (3 of
100 synthetic reproductions). Test corrected narrowly, production code
unchanged. Final 2896 passed, 1 skipped (Tcl init.tcl unavailable),
0 failed in 35.07 s; 3 focused passed, Ruff, scoped format, compileall,
pip check and diff check passed. Published baseline c448ecc68f274434bbb872f5300d9083cd5c05d7;
local changes uncommitted pending explicit permission per AGENTS.md.
No external targets, real HAR, dependencies or manual GUI inspection.
Next: independent frozen labelled holdout, separate discovery and
conditional verification metrics, then release readiness. See
 docs/specs/RELEASE_BENCHMARK_PROTOCOL.md and
 docs/reports/RELEASE_BENCHMARK_DEVELOPMENT_BASELINE.md.


## 2026-12-10 - Discovery holdout v1 evaluated locally

ChatGPT authored and froze a new 24-exchange synthetic corpus before
first evaluation, separate from regression fixtures but not externally
labelled or representative. No Codex or production code changes.
Public Review Queue without selected rule or policy context: 4/9
modeled violations queued (44.44% review recall), 6/11 benign queued,
0/4 unknown queued; labelled queue yield 40%, review fraction 41.67%.
Five misses have no passive catalog signals in separate diagnostics.
All imports complete; four discovery reports incomplete; business and
workflow partial throughout, payroll semantic/sensitive also partial.
No automatic confirmation or claim of actual vulnerability detection.
Five new benchmark tests; combined focused 8 passed, full regression
2901 passed, 1 skipped (Tcl init.tcl unavailable), 0 failed in 34.64 s.
Ruff, scoped format, compileall, pip check and diff check passed.
Corpus and previous benchmark work remain uncommitted locally; no
commit/push permission per AGENTS.md. No real HAR or target requests.
Next: proposed review-only observation coverage expansion with bounded
workload, matched benign controls and explicit missing evidence; do not
weaken proof gates. Freeze a different corpus for future evaluation.
Independent conditional verification corpus and external benchmark
remain open; release readiness not established. See
 docs/specs/DISCOVERY_HOLDOUT_V1_PROTOCOL.md and
 docs/reports/DISCOVERY_HOLDOUT_V1_EVALUATION.md.


## 2026-12-10 - Resource Discovery A1 accepted locally

ChatGPT added bounded standalone native reference observation adapter,
public exports and independent tests without Codex. Exact scoped request
membership and four existing reference roles, fixed source/trust labels,
2000 cap and visible completeness. No values, semantic proof, ownership,
authorization, finding or dispatch. Native pipeline/Review Queue/GUI unchanged.
14 focused passed, 94/95 lines (99%); full regression 2916 passed,
0 failed/skipped in 37.09 s; Ruff, scoped format, compileall, pip check
and diff check passed. All four frozen v1 captures yield zero existing
native references, so no claimed improvement in discovery recall.
Next structural observations contract, models and independent tests;
complex algorithm only via Codex. No active requests, real HAR or new
dependencies. Uncommitted local work preserved; no publication without
explicit authorization. See docs/specs/RESOURCE_DISCOVERY_A1_OBSERVATIONS.md
and docs/reports/RESOURCE_DISCOVERY_A1_ACCEPTANCE.md.


## 2026-12-10 - Resource Discovery A2 prepared (Codex pending)

ChatGPT added bounded local structural context and output models,
15 independent preparation tests and pending algorithm acceptance suite.
Spec docs/specs/RESOURCE_DISCOVERY_A2_STRUCTURAL_MATCHING.md defines exact
GET/200 terminal decimal/UUID-like path and top-level JSON scalar echo,
closed match/ambiguity semantics, validation, privacy and resource caps.
No rule applicability, identity, ownership, authorization or findings.
Preparation 15 passed, 181/199 lines (91%); full normal regression
2930 passed, 1 skipped (Tcl init.tcl unavailable), 0 failed in 37.61 s.
Ruff, scoped format, compileall, pip check and diff check passed.
Algorithm resource_shape_detection.py absent; pending acceptance module
not executed or auto-collected. No new detection result or integration.
Next Codex High only new algorithm file, then ChatGPT acceptance and
integration; no changes to existing tests, docs, baseline, or publication
by Codex. All previous local work and frozen corpus preserved. No commit,
push, real HAR, target traffic or dependency. See
 docs/reports/RESOURCE_DISCOVERY_A2_PREPARATION.md.


## 2026-12-10 - Resource Discovery A2 accepted locally

Codex algorithm inspected independently. Initial 51 passed (97% line
coverage); ChatGPT corrected two formatting E501 issues, added nine
adversarial/control tests and moved pending acceptance into normal pytest
collection. Opt-in StructuralReview combines unchanged ReviewQueue and
separate ResourceShapeReport; five integration tests, public API exports,
same acceptance binding, exact occurrence union and one baseline pipeline
pass. No new lead/task/finding promotion or default GUI integration.
Focused 94 passed (matcher 99%, companion 100%). Full regression 2996
passed, 0 failed/skipped in 35.98 s. Ruff, scoped format, compileall,
pip check and diff check passed. Old frozen v1 diagnostic: 4/9 -> 5/9
modeled violations marked; benign 6 -> 7, unknown 0 -> 1, total 10 -> 13
of 24. This is coverage at occurrence level, not independent accuracy
or actual queue task count. Corpus unchanged. Next new frozen labelled
benchmark with matched benign controls and evidence coverage, then GUI
integration decision. No real captures, target requests or dependencies.
No commit/push without explicit permission. See
 docs/reports/RESOURCE_DISCOVERY_A2_ACCEPTANCE.md.


## 2026-12-10 - Discovery paired V2 evaluated locally

ChatGPT added frozen new paired-policy synthetic corpus, runner, five
independent tests and protocol/report; no production detector changes.
15 physical captures / 57 exchanges; 12 paired violation/benign oracle
worlds on identical inputs, 3 unknown targets, 42 benign background.
Baseline 1/12 paired targets -> combined 6/12 (8.33% -> 50% review
recall); benign paired rate identical by construction, 50% paired yield
not real precision. Physical workload 1/57 -> 7/57; no background
marked, unknown 0 -> 1. Structural 54 assessed, 7 observations, 2
ambiguous, 45 no-match, 2 unassessed, 1 non-read, 0 omitted. New but
not blind/external/representative; V1 unchanged, no finding promotion.
Focused benchmark suite 13 passed, full 3000 passed, 1 skipped (Tcl),
0 failed in 36.29 s; Ruff, scoped format, compileall, pip check and
diff check passed. Next Contextual Data Classification design with
matched benign controls, evidence provenance and review burden;
Business Effect Discovery, GUI integration, external benchmark and
release readiness remain open. No real HAR, active traffic, dependency
or publication. See docs/specs/DISCOVERY_PAIRED_V2_PROTOCOL.md and
 docs/reports/DISCOVERY_PAIRED_V2_EVALUATION.md.


## 2026-12-10 - Contextual Data Classification B1 accepted locally

ChatGPT added bounded standalone business field context, closed output
models and eight exact type-compatible field pairs (monetary, quantity,
lifecycle, temporal). No value retention, raw keys excluded from output,
exact source ordinals, fixed REVIEW_ONLY questions, 512 cap and visible
ambiguity/omissions. No inferred sensitivity, authority or findings.
13 context + 25 classifier tests = 38 passed; combined 95% line
coverage, classifier 100%. Full regression 3038 passed, 1 skipped
(Tk tcl_findLibrary unavailable), 0 failed in 39.54 s. Ruff, scoped
format, compileall, pip check and diff check passed. Public standalone
API exported; existing discovery, StructuralReview, GUI and prior
corpora unchanged. No accuracy or recall claim. No Codex, active traffic,
real HAR, dependencies or publication. Next frozen matched-control
workload for B1 and workload union evaluation before integration,
then more expressive correlation and Business Effect Discovery.
See docs/specs/BUSINESS_DATA_CLASSIFICATION_B1.md and
 docs/reports/BUSINESS_DATA_CLASSIFICATION_B1_ACCEPTANCE.md.


## 2026-12-10 - Business Data Benchmark V3 evaluated locally

GitHub plugin read main SHA independently; Commander performed local
work. Frozen 32-exchange synthetic corpus, 11 violation/16 benign/5
unknown labels; new but not external, blind or representative.
Prior discovery+A2: 3/11 violation coverage, 5/32 workload; B1 union:
7/11, 19/32. B1-only adds 4 violation, 6 benign, 4 unknown. Labelled
yield 60% -> 46.67%; review workload 15.63% -> 59.38%. Category oracle
18/21 exact, 19 emitted; one misleading non-date lexical match.
B1 accounting 30 assessed, 19 matched, 9 no-match, 2 ambiguous,
1 unassessed, 1 unsupported, 0 omitted. No finding or authority claim.
Five new benchmark tests; combined 18 passed. Full regression 3044
passed, 0 failed/skipped (37.42 s); Ruff, format, compileall, pip check
and diff check passed. Existing production algorithms unchanged. No
Codex, external scan, target requests, real HAR or publication.
Next Contextual Correlation B2 design; default B1 queue integration
deferred due to workload. Separate inventory from review priority,
bounded semantics and exact evidence deduplication. See
 docs/specs/BUSINESS_DATA_BENCHMARK_V3_PROTOCOL.md and
 docs/reports/BUSINESS_DATA_BENCHMARK_V3_EVALUATION.md.


## 2026-12-10 - Contextual Review B2a accepted locally

ChatGPT added public opt-in occurrence projection with exact native
 task/A2/B1 references, accepted scope and message membership checks.
All prior review retained; B1-only inventory remains visible; optional
budget 0..512 per HAR selects by occurrence ID, not security risk.
Seen V3 diagnostic at budgets 0/1/2/512: workload 5/9/12/19 of 32,
modeled violations 3/4/4/7 of 11; all 19 observations retained.
No claim of better ranking or independent accuracy. GitHub SHA checked
via plugin; Context7 Pydantic documentation checked; Commander local.
15 focused passed (95% line coverage); full 3057 passed, 2 GUI skips
(Tk initialization), 0 failed in 37.19 s; Ruff, scoped format,
compileall, pip check and diff check passed. Existing default queue
and GUI unchanged. No Codex, active traffic, real HAR or publication.
Next B2b evidence features and bounded prioritization contract, then
independent evaluation. See docs/specs/CONTEXTUAL_REVIEW_B2A.md and
 docs/reports/CONTEXTUAL_REVIEW_B2A_ACCEPTANCE.md.


## 2026-12-10 - Review Priority B2b prepared (Codex pending)

ChatGPT added bounded priority context/models, five preparation tests,
independent pending acceptance module and exact technical contract.
Fresh B2a zero-budget report supplies retained B1 rows, exact captured
GET URL cohorts represented by minimum member occurrence ID, category,
existing-review membership and exact message refs. Proposed greedy
lexicographic diversity selection, not risk, policy or proof ranking.
Firecrawl checked public OWASP API3 guidance; Commander local.
5 focused passed, 116/118 lines (98%); full 3064 passed, 0 failed/skipped
in 42.92 s. Ruff, scoped format, compileall, pip check and diff check
passed. Algorithm file absent, pending suite not executed. No claim
of improved selection or detection. Previous corpora unchanged.
Next Codex Astra 6.2 Very High only review_priority.py, then ChatGPT
independent acceptance/integration and equal-budget new benchmark.
No dependencies, active requests, real HAR, external scan, commit/push.
See docs/specs/REVIEW_PRIORITY_B2B.md and
 docs/reports/REVIEW_PRIORITY_B2B_PREPARATION.md.


## 2026-12-10 - Review Priority B2b accepted locally

Actual Codex algorithm inspected; independent acceptance 34 passed
(97% line coverage). ChatGPT fixed one E501/format issue, moved suite
into normal collection and added opt-in PrioritizedReview API with
five integration tests. Single fresh B2a zero-budget inventory,
separate selected/deferred plan, exact membership and binding; prior
review preserved, no default GUI or proof change. Focused 44 passed,
matcher and integration 97%; full 3103 passed, 0 failed/skipped in
48.24 s. Ruff, scoped format, compileall, pip check, diff check passed.
GitHub plugin verified remote main SHA; Commander local. V1/V2/V3
unchanged. User requested persistent plugin use policy; AGENTS.md now
requires relevant plugin consideration, actual usage reporting and
privacy/scope constraints. No external audit, active traffic, real HAR,
new dependency or publication. Next separate frozen equal-budget B2a
vs B2b benchmark; efficacy not yet measured. See
 docs/reports/REVIEW_PRIORITY_B2B_ACCEPTANCE.md.


## 2026-12-10 - Review Priority Benchmark V4 accepted locally

ChatGPT added frozen new six-HAR 72-exchange diagnostic, 24 modeled
violations, 36 benign, 12 unknown. Equal per-HAR budgets 0/1/2/4/8/512.
Existing 9, optional 53. Workload 9/15/21/33/56/62, B2a marked violation
counts 2/3/7/9/21/23, B2b 2/5/6/11/21/23. At budget 4 B2b covers
26 vs 21 target/category pairs, 24 vs 19 targets, 21 vs 15 summed
per-HAR categories. At budget 2 recall regresses, manufacturing at
budget 4 regresses despite higher diversity. No universal superiority,
risk ranking or verified vulnerability claim; retain opt-in design.
All upstream reports incomplete; one modeled violation remains unmarked
at full budget. New diagnostic not external, blind or representative.
Five new tests, combined 23 passed; full 3108 passed, 0 failed/skipped
in 54.02 s; Ruff, scoped format, compileall, pip check, diff check passed.
Commander and GitHub plugin used. No production changes, active traffic,
real HAR, external audit, new dependency or publication. Next Business
Effect Discovery design; independent benchmark and GUI gates remain.
See docs/specs/REVIEW_PRIORITY_BENCHMARK_V4_PROTOCOL.md and
 docs/reports/REVIEW_PRIORITY_BENCHMARK_V4_EVALUATION.md.


## 2026-12-10 - Business Effect Context C1 accepted locally

ChatGPT added bounded standalone exact-target context of GET/200
state snapshots, mutation-method transport responses and barriers.
Exact URL/state equality cohorts use minimum occurrence IDs, not raw
values; padded exporter intervals reused from workflow correlation.
Scope, message membership and unknown/omission counters retained;
no resource identity, causality, backend effect, authority or finding.
30 focused passed (142/154 lines, 92%); full regression 3138 passed,
0 failed/skipped in 50.71 s. Ruff, scoped format, compileall, pip check,
diff check passed. Some preflight/projection/missing-status branches
uncovered. GitHub plugin verified SHA, Firecrawl public OWASP WSTG
research, Commander local. V1-V4 hashes unchanged. No Codex, active
traffic, real HAR, external audit, dependencies or publication.
Next C2 models, precise temporal correlation contract and independent
acceptance suite before Codex algorithm assignment. C1 is context
only; no effect detection gain or default GUI integration claimed.
See docs/specs/BUSINESS_EFFECT_CONTEXT_C1.md and
 docs/reports/BUSINESS_EFFECT_CONTEXT_C1_ACCEPTANCE.md.


## 2026-12-10 - Business Effect Correlation C2 prepared (Codex pending)

ChatGPT added bounded output models, eight model tests, pending
independent algorithm acceptance suite and exact temporal correlation
contract. C1 production unchanged; five added C1 cases cover preflight
diagnostics and real imported missing/invalid response status. Initial
fixture failure corrected without weakening validation. Final focused
43 passed (96% combined); full 3149 passed, 2 GUI skips (init.tcl),
0 failed in 50.94 s. Ruff, scoped format, compileall, pip check and
diff check passed. GitHub plugin SHA verified; Commander local;
V1-V4 hashes unchanged. C2 requires strict group ordering, immediate
neighbors and explicit abstentions; equality/difference is not backend
effect. All evaluations bounded by 2048 rows; authority flags false.
Algorithm absent; pending tests not run. Next GPT-6.2 Astra Very High
(if available), only business_effect_correlation.py, then independent
acceptance/integration and separate benchmark. No live traffic, real
HAR, dependency, external audit or publication. See
 docs/specs/BUSINESS_EFFECT_CORRELATION_C2.md and
 docs/reports/BUSINESS_EFFECT_CORRELATION_C2_PREPARATION.md.


## 2026-12-10 - Business Effect Correlation C2 accepted locally

Actual Codex source reviewed, independent acceptance 44 passed (96%
line coverage). ChatGPT fixed two E501/format issues without semantic
changes, added eight adversarial tests, moved acceptance into normal
collection and added fresh-source analyze_business_effects API plus
five integration tests. Strict same-target ordered adjacent snapshot
comparison, exact abstention precedence and complete mutation accounting.
Captured equal/different values are not backend effects or proof.
Focused 100 passed, matcher 99%, adapter 100%. Full 3207 passed,
1 GUI skip (tcl_findLibrary), 0 failed in 50.19 s. Ruff, scoped format,
compileall, pip check and diff check passed. Commander and GitHub
used; SHA and V1-V4 hashes verified. Existing default queue/GUI and
proof gates unchanged. No external scan, active traffic, real HAR,
dependency or publication. Next frozen temporal-correlation benchmark
V5 with separate observation-level oracle and matched policy controls;
financial effect and invariant discovery require separate contracts.
See docs/reports/BUSINESS_EFFECT_CORRELATION_C2_ACCEPTANCE.md.


## 2026-12-10 - G1 Evidence Dependency Graph preparation (parallel Codex task)

User requested a focused complex algorithm assignment before continuing
routine work. C2 Benchmark V5 remains pending; not skipped or accepted.
ChatGPT prepared evidence_dependency_models.py, two passing model tests,
pending independent acceptance_evidence_dependency.py and normative
spec docs/specs/EVIDENCE_DEPENDENCY_GRAPH_G1.md. Exact occurrence/observation
bipartite incidence, iterative connected components and articulation
vertices, no transitive semantic evidence or independence claim.
2 focused tests passed, Ruff on three new Python files and git diff
check passed. Algorithm absent; pending suite and full regression not
run this preparation turn. Commander used for local source inspection
and edits; no external audit or data transfer. HEAD c448ecc unchanged.
Next Codex GPT-6.2 Astra Very High only evidence_dependency.py, then
ChatGPT acceptance, fresh-source adapter and integration. V5 remains
open in parallel. No active requests, dependencies, commit or push.


## 2026-12-10 - G1 Evidence Dependency Graph accepted locally (no Codex)

User requested reassessment of Codex need. Standard iterative graph
traversal implemented by ChatGPT directly; prior G1 Codex task
superseded, not executed. Complex security algorithm policy unchanged.
Fresh-source graph API integrates exact native task/A2/B1/C2 membership,
including isolated scoped occurrences and abstained operation records.
Connected components and articulation vertices, no semantic, causal,
authorization or corroboration inference. 34 focused passed (3.38 s),
core 100%, adapter 97%; full 3242 passed, 0 failed/skipped (52.15 s).
Ruff, scoped format, compileall, pip check, diff check passed. Commander
and GitHub plugin used; HEAD/main and V1-V4 hashes verified. No active
traffic, real HAR, external audit, new dependency or publication.
Next C2 Benchmark V5, then G2 typed application/evidence reconstruction;
no detection superiority or release claim. See
 docs/reports/EVIDENCE_DEPENDENCY_GRAPH_G1_ACCEPTANCE.md.


## 2026-12-10 - Business Effect Benchmark V5 accepted locally

Frozen 20 synthetic HARs, 67 exchanges, 20 operation evaluations.
Exact observation oracle agreement 20/20 traces; 6 different,
3 equal, 11 abstained (45% resolution); 11 incomplete traces.
Abstentions: 3 barrier, 2 scope gap, 2 missing neighbor, 2 unavailable
snapshot, 1 overlap, 1 unknown order. Different observed values in
1/3 modeled violation, 2/3 benign, 3/14 unknown traces; not a detection
metric. Matched policy controls differ in synthetic host only.
No backend/authorization proof; exact-target and async limits remain.
5 new tests, 28 benchmark tests passed. Full 3246 passed, 1 GUI skip
(Tk defaults.tcl), 0 failed in 50.50 s. Ruff, scoped format, compileall,
pip check, diff check passed. Commander/GitHub used; HEAD/main and
V1-V5 hashes verified. No production changes, active traffic, real HAR,
Codex, external audit, dependencies or publication. Corpus seen, not
blind/external/representative. Next G2 typed application reconstruction
and evidence integration; no inference of identity from target equality.
See docs/reports/BUSINESS_EFFECT_BENCHMARK_V5_EVALUATION.md.


## 2026-12-10 - Application Reconstruction G2a accepted locally

ChatGPT added public reconstruct_application API combining G1 incidence,
A1 reference hints and scoped exact URL/(URL, method) memberships.
Minimum occurrence anchors, exact request refs, no raw URL/value output
or semantic identity/policy inference. A1 output filter, not input
isolation; duplicated native pipeline work remains. 8 focused passed
(2.69 s), 81/83 lines (98%); full 3254 passed, 1 GUI skip (init.tcl),
0 failed in 50.78 s. Ruff, scoped format, compileall, pip check,
diff check passed. Commander/GitHub used, no Codex, active traffic,
real HAR, external audit, dependencies or publication. Next G2b shared
native pipeline computation and typed evidence relations. No claim
of superior detection or release readiness. See
 docs/reports/APPLICATION_RECONSTRUCTION_G2A_ACCEPTANCE.md.


## 2026-12-10 - Shared Application Analysis G2b accepted locally

ChatGPT extracted private projection helpers and one fresh native
pipeline per reconstruct_application call (previously two), no cache
or caller-supplied native result. Original G2a and standalone APIs
unchanged. Added public build_application_relations, eight typed
exact incidence predicates, cap 40912, no semantic or authority
inference. Nine new tests, 22 focused passed (4.12 s), new modules
100% line coverage. Full 3264 passed, 0 failed/skipped (51.55 s).
Ruff, scoped format, compileall, pip check, diff check passed.
Four-exchange local timing, 10 paired samples per path, exact same
outputs: median 55.646 -> 29.414 ms (-47.14%); not representative.
Commander/GitHub used, HEAD/main and V1-V5 hashes verified. No Codex,
active traffic, real HAR, external audit, dependencies or publication.
Next G3 typed subject/resource candidate relationships, preserve
trust/alternatives/unknowns; reassess Codex for complex policy logic.
See docs/reports/SHARED_APPLICATION_ANALYSIS_G2B_ACCEPTANCE.md.


## 2026-12-10 - A1-G2b publication checkpoint

User explicitly authorized commit and publication of all unpublished
accepted development changes to GitHub main. Previous published base:
c448ecc68f274434bbb872f5300d9083cd5c05d7. Bundle includes conditional
review benchmark, resource discovery A1/A2, B1/B2a/B2b, C1/C2,
G1/G2a/G2b, frozen synthetic benchmarks V1-V5, tests and documentation.
Final pre-publication regression: 3262 passed, 2 skipped (Tk desktop
session unavailable, tcl_findLibrary), 0 failed in 51.59 s. Previous
G2b acceptance: 3264 passed, 0 skipped. Ruff, format of 59 changed/new
Python files, compileall, pip check, diff check passed. All five corpus
hashes verified; synthetic hosts end in .invalid. Local changed-file
allowlist and common secret-marker checks completed; existing private
key test markers unchanged. This is not a comprehensive security audit.
Authorized publication target is origin/main via normal fast-forward;
actual publication identity is the Git commit and remote main SHA.
No active testing, real HAR, credentials or private research included.
No release-readiness or comparative superiority claim. Next G3 typed
subject/resource candidate relationships. Local working branch retained.


## 2026-12-10 - Subject & Resource Review G3a accepted locally

Published base 11f8301bbb1484870c0412d6cf1020aaf60b2095. Public
build_subject_resource_review projects four native equality candidate
kinds, full signal membership and source/trust, with one shared pipeline.
Exact scope and message binding; whole relation excluded if any member
outside scope. Real synthetic cross-origin group demonstrated; initial
duplicate-member test fixture corrected. No new identity or policy
inference; no raw values, no authority promotion or source isolation.
16 new tests; focused 30 passed, 97% combined line coverage; full
3280 passed, 0 failed/skipped (51.81 s). Ruff, scoped format, compileall,
pip check, diff check passed. Commander/GitHub used, SHA/V1-V5 verified.
No Codex, active traffic, real HAR, external audit, dependencies or
publication. Future colleague-provided site pilot requires explicit
owner authorization and scope before active testing. Next G3b explicit
identity/policy premises and unknowns; assess Codex for complex logic.
See docs/reports/SUBJECT_RESOURCE_REVIEW_G3A_ACCEPTANCE.md.


## 2026-12-10 - Identity Premise Review G3b accepted locally

Public build_identity_premise_review preserves G3a and all retained A1
references, exact relevant-role membership, same-occurrence versus
distributed-only evidence, and unknown identity/policy premises.
No inferred mismatch, ownership, authorization or findings. One native
pass, existing proof gates unchanged. Six new tests; 36 focused passed
(4.26 s), 76/76 executable lines; full 3285 passed, 1 GUI skip
(Tk listbox.tcl), 0 failed (51.41 s). Ruff, scoped format, compileall,
pip check and diff check passed. Commander/GitHub used, remote main
unchanged. No Codex, active traffic, audit, dependencies or publication.
Next: conditional policy applicability contract, independent paired
controls and Codex for genuinely complex inference. See
 docs/reports/IDENTITY_PREMISE_REVIEW_G3B_ACCEPTANCE.md.


## 2026-12-10 - G3c Conditional Policy Premise Comparison prepared

Recovery verified branch phase-16-9c-review-discovery, local HEAD and
origin/main both 11f8301bbb1484870c0412d6cf1020aaf60b2095. GitHub connector
independently confirmed main SHA. Read uploaded master prompt, AGENTS and
all required checkpoint/roadmap/status/log/handoff files. Existing
16.8B/8C/8F, 16.10A/B/C, 16.11B and G3a/G3b reviewed. No parallel policy
proof engine will be created. G3c is a bounded semantic premise comparison
for read rules I01/I02/I03/D01 over accepted fixture contexts, reusing
16.10C outcomes. It groups byte-distinct semantically equal contexts,
compares exact typed premise fields and reports associations only; no
policy truth, causality, authorization or finding promotion.

Created docs/specs/POLICY_PREMISE_REASONING_G3C.md,
src/srf/engines/policy_premise_models.py, tests/test_policy_premise_models.py
(16 passed), tests/test_policy_premise_reasoning.py (oracle pending), and
preparation report docs/reports/POLICY_PREMISE_REASONING_G3C_PREPARATION.md.
Codex algorithm target only:
src/srf/engines/policy_premise_reasoning.py. Recommended Astra 6.2
Very High. Codex must not edit/run tests, models, adapter, docs, commit or
push. Sensitive premise values are excluded from model serialization;
algorithm must revalidate exact __dict__ values, not model_dump.

Pre-Codex regression excluding only the pending algorithm oracle:
3302 passed, 0 failed, 0 skipped in 51.61 s. Ruff, 11-file format check,
compileall, pip check and diff check passed. Commander and GitHub plugin
used; Context7/Firecrawl not needed, Daybreak security audit not authorized.
No Codex execution, adapter integration, active traffic, real HAR,
credentials, new dependencies, commit or push. Existing G3a/G3b plus G3c
work remains uncommitted locally. Next: Codex algorithm, independent source
review, oracle/adversarial tests, then ChatGPT adapter/export and full
regression. See G3c spec and preparation report.


## 2026-12-10 - G3c Conditional Policy Premise Reasoning accepted locally

Actual Codex algorithm reviewed; core unchanged except Ruff formatting.
Corrected independently authored two-field fixture (allowed_role previously
unchanged). Recovered interrupted adapter and exports; removed only a
redundant file created during recovery. Public reason_over_policy_premises
reuses one native context reasoning call, validates selection, digest set,
exact request URL binding and evidence/outcome identity. No independent
policy truth, causal proof or finding promotion. Four read rules only.
61 focused passed, algorithm 95%, adapter 88% line coverage. Full 3347
passed, 0 failed/skipped (51.08 s). Ruff, 15-file format, compileall,
pip check and diff check passed. Commander/GitHub used; HEAD/main match
11f8301bbb1484870c0412d6cf1020aaf60b2095, V1-V5 unchanged. No active
traffic, real HAR, new dependencies, external audit, commit or push.
Next: independent synthetic applicability/discovery benchmark and bounded
automatic hypothesis discovery contract. No measured discovery gain yet.
See docs/reports/POLICY_PREMISE_REASONING_G3C_ACCEPTANCE.md.


## 2026-12-10 - G3a-G3c publication checkpoint

User explicitly authorized publishing accepted G3a-G3c work to main.
27 changed/new files verified against exact allowlist; common secret
marker checks passed (not comprehensive audit). Pre-publication full
regression 3346 passed, 1 Tk skip (tcl_findLibrary), zero failures in
49.37 s; preceding acceptance 3347 passed without skips. Ruff, 15-file
format, compileall, pip check, diff check passed. Base 11f8301bbb1484870c0412d6cf1020aaf60b2095.
Publication via ordinary fast-forward; commit and remote SHA are the
publication identity. No real HAR, credentials or active testing.
Next: frozen automatic hypothesis discovery baseline and contract.


## 2026-12-10 - V6 discovery coverage baseline and H1 design

G3a-G3c published to main at 57358d5909d066672601b3fa90ffe0d8c19294d9,
verified by git ls-remote and GitHub connector. Started new local V6
work after clean publication. Frozen 4 synthetic HARs, 24 occurrences,
6 modeled violations/14 benign/4 unknown; prior inventory 3/6 and 7/24
workload, union with A1/G3b 5/6 and 17/24, benign 4/14 -> 9/14,
unknown 0/4 -> 3/4. All four reports incomplete; function policy case
unmarked. Inventory coverage only, not vulnerability recall. V6 seen,
not blind/external/representative. Four new tests passed; full 3350
passed, 1 Tk init.tcl skip, 0 failed (52.38 s). Ruff, format, compileall,
pip check, diff check passed. No production analyzer changes, active
traffic, real HAR, external audit, dependencies or Codex. New V6 work
not published. H1 design drafted; next H1a bounded source-bound feature
projection, then H1b precise applicability contract/oracle and Codex
only if complexity warrants. See docs/reports/HYPOTHESIS_DISCOVERY_BENCHMARK_V6_EVALUATION.md
and docs/specs/AUTOMATIC_HYPOTHESIS_DISCOVERY_H1_DESIGN.md.


## 2026-12-11 - V6/H1 design publication checkpoint

User authorized publishing the 11 accepted V6/H1 design files. Exact
allowlist, common secret markers, synthetic .invalid hosts and V6 hash
checked. Pre-publication regression 3349 passed, 2 skipped (Tk init.tcl
and tcl_findLibrary), zero failures, 58.94 s. Ruff, two-file format,
compileall, pip check and diff check passed. Base 57358d5909d066672601b3fa90ffe0d8c19294d9.
Publish by normal fast-forward only. No actual HAR or active tests.
Next H1a bounded source-bound feature projection.
