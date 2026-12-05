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
