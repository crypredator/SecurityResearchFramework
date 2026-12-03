# PHASE 14.2 — Workflow Correlation
## Implementation & Architecture Review

**Дата:** 2026-12-04
**Contract:** v1.0 — Approved MVP
**Implementation:** локально завершена; final regression sign-off — PASS
**Branch:** phase-14-2-workflow-correlation
**Repository:** crypredator/SecurityResearchFramework
**PHASE 14/14.1 published integration commit:** e09a67aa87ede2ca572ab578eff0485e4e513bfc
**PHASE 14.2 publication:** published in commit a55189ab6150bf9b57549246ac05eb673e7c4f0f

## 1. Итог

PHASE 14.2 реализована как отдельный offline analyzer srf.analyzers.workflow_correlation, публичный API экспортирован через srf.analyzers.

Решение сохраняет разделение между PHASE 14.1 stateful observations, explicit correlation observations, candidate equality groups, directed parent/async links, connected workflow candidates и отдельной W3C Trace Context plane.

Совпадение correlation key не трактуется как причинность, успешная бизнес-операция, ownership или уязвимость. Analyzer не выполняет network I/O, replay, DNS, redirect following или active verification.

Codex не потребовался: локальную реализацию, тестирование и документацию выполнено непосредственно в подключённом проекте.

## 2. Реализованный API

Публичная функция: analyze_workflows(import_result, options=None, profile=None) -> WorkflowAnalysis.

Основные модели: WorkflowCorrelationOptions, CorrelationFieldMapping, TenantScopeMapping, WorkflowCorrelationProfile, WorkflowEvent, CorrelationKeyObservation, TenantScopeObservation, CorrelationGroupCandidate, CorrelationLinkCandidate, WorkflowCandidate, AsyncOperationCandidate, TraceContextGroupCandidate, WorkflowDiagnostic, WorkflowSummary и WorkflowAnalysis.

Profile mappings — explicit configuration. Analyzer не выводит workflow keys автоматически из resource identity, URL path или произвольных полей.

## 3. Analysis pipeline

1. Проверка ArtifactReceipt, Blob, case membership и import status.
2. Запуск PHASE 14.1 analyze_business_logic и PHASE 13 analyze_sensitive_data с bounded options.
3. Проверка exchange occurrence, canonical ResearchCase.messages, message direction/slot и occurrence-specific HAR selector.
4. Создание immutable WorkflowEvent из принятых StatefulEvent references.
5. Извлечение correlation/tenant observations только по explicit mappings.
6. Source-level privacy cross-check по PHASE 13 evidence index.
7. Построение normalized origin и tenant scope.
8. Indexed equality buckets по origin, tenant scope, role, namespace, value type и transient value.
9. Создание bounded CorrelationGroupCandidate и explicit directed links.
10. Построение connected WorkflowCandidate components без clique expansion.
11. Отдельное создание AsyncOperationCandidate и TraceContextGroupCandidate.
12. Summary, bounded diagnostics и partial/failed status.

Graph membership индексируется. Для построения workflow components не выполняется all-pairs comparison. Полный member count сохраняется даже при усечении опубликованного списка event IDs.

## 4. Correlation sources and validation

| Source | Contract |
| --- | --- |
| HTTP headers | Case-insensitive name, OWS trim, duplicate match → ambiguous |
| URL query | Bounded parse_qsl, duplicate match → ambiguous |
| HAR form | Только structured postData.params; raw form body не парсится |
| JSON | Только top-level object scalar fields; duplicate keys/nested traversal запрещены |
| Tenant path | Только fixed /tenants/{id}/... locator |

query/form mappings и parent_operation_id доступны только в request direction. JSON/header mappings могут быть request или response. Generic id, uuid, resource_id, object_id, entity_id и их prefixed/suffixed variants не принимаются как operation correlation keys; tenant/trace/sensitive names требуют dedicated handling или отклоняются. Один source locator нельзя одновременно назначить tenant и correlation mapping. Доменные identifiers разрешены только при явном mapping.

Пустые/whitespace-only значения, unsupported scalar types, oversized values, duplicate source fields и unavailable source locators не создают equality observations.

## 5. Tenant and origin isolation

Default policy — require_known_match.

- known + same tenant + same origin: допускается correlation.
- known + different tenant: запрещено.
- known + unknown: запрещено.
- unknown + unknown: запрещено по умолчанию.
- single_tenant_capture: только explicit profile policy, ограниченная одним ArtifactReceipt и одним origin; output маркируется profile_assumption.
- tenant_not_applicable: только explicit profile policy; origin boundary сохраняется.

WorkflowEvent публикует tenant_scope_status и tenant_scope_basis отдельно. Неизвестный или недоступный tenant не превращается в observed fact.

## 6. Privacy and Provenance

PHASE 13 SensitiveDataAnalysis используется как source-level privacy gate. Evidence сопоставляется по occurrence ID, canonical message ID, source field, field name и ordinal.

Исключаются sensitive source names и sensitive mapping metadata, credential-like assignments и PHASE 13 credential/PII/financial/cryptographic evidence, values из truncated/unavailable/limited sources, sensitive Location values и sensitive Location query keys.

Raw correlation values, tenant IDs, trace IDs, URLs, query strings, Location values, cookies и credentials не входят в output, diagnostics, repr или deterministic IDs. Значения существуют только transient in-memory для exact typed comparison.

Canonical ProtocolMessage сверяется с ResearchCase.messages; shared canonical message допускается для нескольких occurrences только при наличии соответствующих occurrence IDs и occurrence-specific selectors.

## 7. Async and trace context

### 7.1 202 / Location

Handoff создаётся только для HTTP 202 и единственного безопасного Location header. Target должен быть same-origin; path/query сравниваются точно, fragment игнорируется. Sensitive query names и credential-like values исключаются.

Follow-up matching ограничен GET/HEAD для polling classification. polling_observation=observed выставляется только при строгом exporter-interval ordering; GET/HEAD match без temporal proof получает ambiguous, а non-GET follow-up не называется polling. Несколько допустимых polling events могут быть связаны; ambiguous candidate не выбирает произвольный target. Temporal relation строится только по PHASE 14.1 exporter intervals. Handoff публикует occurrence/message/selector provenance без raw Location. HTTP 200 не трактуется как operation success.

### 7.2 W3C Trace Context

Поддерживается строгий traceparent version 00 parser. Raw trace-id/span-id не выводятся. TraceContextGroupCandidate — отдельная trace plane; trace equality не создаёт business workflow edge.

## 8. Resource limits

Defaults и hard caps задаются через WorkflowCorrelationOptions.

| Dimension | Default | Hard cap |
| --- | ---: | ---: |
| Exchanges | 1,000 | 10,000 |
| Correlation mappings | 24 | 48 |
| Tenant mappings | 8 | 16 |
| Headers/message | 128 | 512 |
| Query/form params/message | 256 | 4,096 |
| URL bytes | 4,096 | 32,768 |
| JSON bytes/message | 65,536 | 1,048,576 |
| JSON depth | 16 | 32 |
| JSON nodes/message | 2,048 | 16,384 |
| Total JSON bytes | 4 MiB | 16 MiB |
| Observations | 4,096 | 32,768 |
| Value bytes/observation | 1,024 | 4,096 |
| Total comparison bytes | 4 MiB | 16 MiB |
| Members/group | 128 | 512 |
| Groups | 1,000 | 10,000 |
| Links | 4,096 | 32,768 |
| Events/workflow | 256 | 1,024 |
| Workflows | 1,000 | 10,000 |
| Location bytes | 4,096 | 32,768 |
| Diagnostics | 100 | 1,024 |

Limit exceedance produces safe partial diagnostics/counters. skipped_mappings, skipped_observations, skipped_groups, skipped_links, skipped_workflows and sensitive_values_excluded are available in WorkflowSummary.

## 9. Verification

### Targeted tests

tests/test_workflow_correlation.py: **156 passed**.

Coverage includes explicit mappings, role/namespace/type separation and mapping validation; prefixed/suffixed sensitive, tenant, trace and resource-ID names; request-only query/form direction and tenant/correlation source overlap; known/unknown/conflicting tenant policies and origin isolation; PHASE 13 evidence and raw-value non-disclosure; duplicate/malformed/truncated query, form, header and JSON sources; canonical message, receipt, selector, intent and shared-occurrence provenance; conflicting normalized content for shared canonical messages (headers and JSON bodies) fails closed; equality groups, parent-operation edges, self-cycles and bounded connected components; 202/Location matching, strict polling classification, handoff selector provenance, temporal uncertainty and sensitive targets; header caps before Content-Type/form/Location inspection; malformed URL origin isolation; strict traceparent v00 parser with privacy coverage gating and trace/business plane separation; control-character/value-size bounds; deterministic IDs, stable reimport evidence, partial imports and no-network behavior; mapping, parsing, observation, group, link, workflow and diagnostic limits.

### Synthetic benchmark

Reproducible runner: scripts/benchmark_workflow_correlation.py.

| Exchanges | Import | Analysis | Total | Python peak (tracemalloc) |
| ---: | ---: | ---: | ---: | ---: |
| 1,000 | 0.19 s | 0.67 s | 0.86 s | — |
| 5,000 | 1.05 s | 3.76 s | 4.81 s | — |
| 10,000 | 2.15 s | 7.55 s | 9.69 s | — |

Separate 5,000-exchange memory run with tracemalloc: 34.56 s total and 115.03 MiB Python peak (instrumentation overhead). Wall-time measurements above were taken without tracemalloc.

For 10,000 exchanges the analyzer imported 10,000 exchanges, emitted 10,000 events and 10,000 correlation observations, and produced one group plus one workflow candidate. Both candidates retained member_count=10000 while output lists remained bounded. skipped_observations=0, network_access=none.

analysis_status=partial in this benchmark is expected: output member caps are deliberately lower than the synthetic group size; no observations were skipped.

### Final repository verification

- Full pytest: **714 passed**.
- Full Ruff check: **PASS**.
- Ruff format check для всех 4 изменённых Python paths: **PASS**.
- `compileall -q src tests scripts`: **PASS**.
- `pip check`: **PASS**.
- `git diff --check`: **PASS**.
- Полный Ruff format check всего репозитория выявил две ранее существовавшие форматирующие разницы в `src/srf/integrations/http/har.py` и `tests/test_har_import.py`. Эти файлы не изменялись в PHASE 14.2 и намеренно не форматировались, чтобы не затронуть HAR Adapter вне scope.
- Изменённые и новые файлы проверены на high-confidence PEM/AWS/GitHub/Google/Slack/Stripe/JWT patterns; совпадений не найдено. В changeset нет HAR/PCAP/JWT/key/database capture files; fixtures остаются synthetic.
- Static review analyzer source: no network client, socket, subprocess or shell-execution API references. Benchmark reports `network_access=none`.
- Working tree после публикации чистый; PHASE 14.2 source, tests, benchmark и docs опубликованы в main commit `a55189ab6150bf9b57549246ac05eb673e7c4f0f`.

### Independent review and hardening — 2026-12-04

The review found and fixed three classes of issues without changing Core, HAR Import, PHASE 13 or PHASE 14.1:

- A shared canonical ProtocolMessage ID could previously be referenced by occurrences whose normalized headers/body differed. The analyzer now compares normalized message content while excluding the occurrence-specific selector; conflicts fail closed for every affected occurrence with `message_provenance_mismatch`. Regression tests cover both header values and JSON bodies, preventing cross-occurrence cache reuse from creating false observations.
- Header/form ordinal validation no longer materializes and sorts collections above configured limits. Header limits are enforced before Content-Type parsing, form media-type inspection and 202/Location matching. Over-limit source material is not scanned by the workflow analyzer.
- Origin/URI normalization rejects whitespace and control characters before `urlsplit`, preventing parser normalization from silently assigning a malformed URL to an origin scope. The exchange lookup and canonical-message index are also bounded to exchanges processed by `max_exchanges`.

The PHASE 14.2 privacy dependency on PHASE 13 remains intentionally unchanged: the workflow analyzer reuses its evidence as a source-level privacy gate. This is a maintainability coupling to private PHASE 13 internals, documented for a future shared privacy-policy interface rather than refactored across phase boundaries.

## 10. Known limitations

- Реальные browser HAR exports не проверялись; тесты и benchmark используют synthetic fixtures.
- GitHub Actions workflow/CI run для этого этапа отсутствует; acceptance основана на локальных pytest/Ruff/compileall/pip/diff checks.
- Поддерживается один локальный HAR ImportResult на analysis call.
- Nested JSON/JSONPath, raw form body parsing, cross-origin business correlation и arbitrary service aliases не поддерживаются.
- Cookie/session/JWT credential values не используются для workflow correlation.
- Workflow completeness, business outcome, ownership, authorization success и vulnerability verdict остаются unknown/not_assessed.
- Нет active replay, proxy/live capture, DNS/network requests, persistent storage, SQLite, CLI workflow или Findings integration.
- Benchmark охватывает 1,000, 5,000 и 10,000 synthetic exchanges; это не нагрузочная гарантия для любых HAR exports.
- `workflow_correlation.py` остаётся крупным внутренним модулем; его дальнейшее разбиение — отдельный refactoring, не требующий изменения публичного API.
- Source-level privacy gate зависит от внутренних классификационных symbols PHASE 13; до отдельного общего privacy contract эта зависимость сохраняется намеренно.

## 11. Git and publication

- PHASE 14/14.1 опубликованы в integration commit e09a67aa87ede2ca572ab578eff0485e4e513bfc.
- PHASE 14.2 source/docs/tests/benchmark опубликованы в GitHub main commit a55189ab6150bf9b57549246ac05eb673e7c4f0f.
- GitHub API подтвердил main HEAD a55189ab6150bf9b57549246ac05eb673e7c4f0f; локальный HEAD и origin/main совпадают.
- Использован обычный fast-forward push; force push не выполнялся.
