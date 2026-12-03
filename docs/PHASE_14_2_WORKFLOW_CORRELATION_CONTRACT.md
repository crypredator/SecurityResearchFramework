# PHASE 14.2 — Workflow Correlation Contract

**Версия:** 1.0
**Дата:** 2026-12-03
**Статус:** Approved MVP contract — implementation completed locally; final verification recorded below
**Baseline:** ac06e6d3722fae7463686984a75b29ef0bde10d9 (main)
**Предыдущая фаза:** PHASE 14.1 — Stateful Observation
**Режим:** LEVEL 1 Passive Analysis / LEVEL 2 Offline Correlation
**Вход:** один локальный HAR ImportResult
**Network I/O:** запрещён

## 1. Цель

PHASE 14.2 связывает проверенные HTTP exchanges в наблюдаемые многошаговые Workflow Candidates.

PHASE 14.1 анализирует отдельные exchanges: operation intent, resource identity, request hints, response-only partial snapshots и exporter-interval transition candidates. PHASE 14.2 добавляет слой корреляции между этими событиями:

- explicit workflow/correlation identifiers;
- async operation handles;
- parent/child operation references;
- HTTP 202 + Location handoff и последующие polling/follow-up requests;
- W3C Trace Context как отдельную trace correlation;
- tenant/origin scoping;
- partial workflow reconstruction с Provenance и diagnostics.

Цель — показать исследователю, какие события могут относиться к одному процессу и почему. Workflow Candidate не подтверждает выполнение бизнес-операции, успешный outcome, ownership, authorization или причинность.

## 2. Подтверждённая основа текущей реализации

Контракт спроектирован по фактическим моделям baseline ac06e6d:

- ImportResult содержит ResearchCase, ArtifactReceipt, status, exchanges и import diagnostics.
- NormalizedExchange содержит occurrence_id, source position, HAR started/duration/timings и messages.
- NormalizedMessage содержит Core ProtocolMessage, selector, method, URL, status, ordered headers, post_data_params, cookies и Body.
- Header сохраняет ordinal/name/value; повторяющиеся заголовки не схлопываются.
- FormParam сохраняет ordinal/name/value и metadata; отсутствующее значение остаётся None.
- Body различает present/empty/omitted/unavailable/truncated/parse_error.
- ProtocolMessage ID привязан к source occurrence и абсолютной позиции сообщения.
- ResearchCase хранит canonical messages, occurrences, receipts и ReceiptOccurrenceLinks.
- PHASE 14.1 предоставляет analyze_business_logic(), ObservedExchangeEvent, OperationIntentCandidate, ResourceIdentityCandidate и response-only StateSnapshot.

Важные ограничения основы:

- Core не хранит HTTP headers/body; их значения доступны только через локальный ImportResult.
- PHASE 14.1 LifecycleProfile поддерживает top-level JSON vocabulary; nested traversal и query/form mappings в ней отсутствуют.
- PHASE 14.1 ObservedExchangeEvent содержит provenance и temporal metadata, но не публикует raw origin/tenant/correlation values.
- HAR query values находятся в URL и должны разбираться с отдельными bounds; structured form values доступны через post_data_params.
- HAR started/duration являются exporter metadata, а не server commit timestamps.

PHASE 14.2 не должна менять перечисленные Core/Import contracts.

## 3. Семантические инварианты

1. **Correlation match ≠ causality.** Совпадение correlation ID создаёт Derived Relation Candidate, а не доказательство причинной связи.
2. **Resource ID ≠ workflow ID.** Совпадение resource identifier не является workflow correlation.
3. **Request ≠ applied operation.** Отправленный запрос фиксирует только наблюдаемое намерение клиента.
4. **HTTP status ≠ business outcome.** HTTP 200/202/204 и другие статусы не становятся verdict об успешности бизнес-процесса.
5. **202 + Location ≠ completed operation.** Это handoff observation; результат операции остаётся unknown.
6. **HAR position ≠ execution order.** Позиция массива не используется как временная или причинная связь.
7. **Exporter interval ≠ backend commit order.** Неперекрывающиеся интервалы дают только capture-time ordering candidate.
8. **Missing ≠ False.** Отсутствие correlation field, exchange или polling request не доказывает отсутствие операции.
9. **Unknown tenant ≠ same tenant.** Неизвестный tenant не объединяется с известным и не объединяется с другим unknown по умолчанию.
10. **Different origin ≠ same application scope.** Cross-origin business correlation запрещена в MVP.
11. **Trace ID ≠ business workflow ID.** Trace context группируется отдельно и не объединяет Workflow Candidates.
12. **No sensitive values in output.** Raw correlation/tenant/trace values не возвращаются, не логируются и не участвуют в deterministic IDs.
13. **Provenance is mandatory.** Каждый event, observation, group и link должен вести к canonical source occurrence/message и проверенному selector.
14. **No network.** Анализ работает только на уже импортированном локальном артефакте.

## 4. Архитектурная модель

### 4.1 WorkflowEvent

WorkflowEvent ссылается на принятый PHASE 14.1 ObservedExchangeEvent и содержит только safe metadata:

- deterministic event ID;
- stateful event ID;
- occurrence ID;
- request/response message IDs;
- operation intent reference, если он имеется;
- opaque origin-scope reference;
- tenant-scope classification;
- temporal relation availability.

Не копирует URL, headers, body или correlation values.

### 4.2 CorrelationKeyObservation

Фиксирует одно значение из явно разрешённого mapping:

- observation ID;
- workflow event ID;
- occurrence/message IDs;
- validated source selector;
- mapping ID;
- semantic role;
- namespace;
- source kind и direction;
- scalar value type;
- ordinal для повторяющихся элементов.

Поле для raw value отсутствует.

Raw value используется только как временный ключ in-memory index во время одного вызова analyzer. Он не включается в model, diagnostic, repr, JSON, hash, deterministic ID или persistent storage.

### 4.3 CorrelationGroupCandidate

Группа событий, в которых совпал exact typed value с одинаковыми role и namespace и совместимым scope.

Содержит group ID, semantic role/namespace, event IDs, observation IDs, tenant-scope basis и alternative explanations.

Группа не утверждает, что backend действительно использовал значение для orchestration.

### 4.4 CorrelationLinkCandidate

Связывает два события при наличии направленного explicit relation:

- parent operation reference → async operation;
- 202 Location response → request к тому же Location target;
- другие только явно согласованные mapping relations.

Содержит source/target event IDs, relation type, basis, evidence references, temporal relation и alternatives.

### 4.5 WorkflowCandidate

Представляет bounded connected component из WorkflowEvents, CorrelationGroupCandidates и CorrelationLinkCandidates.

Содержит workflow ID, event IDs, group IDs, link IDs, tenant-scope status, temporal-order status, capture coverage и completeness assessment.

В MVP capture coverage всегда unknown, а workflow completeness — not_assessed. Без endpoint-specific expected-step contract analyzer не может объявить workflow complete или incomplete.

### 4.6 AsyncOperationCandidate

Представляет наблюдаемый async handoff и возможные polling/follow-up events.

Содержит initiating event ID, handoff evidence ID, handoff occurrence ID, canonical handoff message ID и validated handoff selector, operation correlation observation IDs (если доступны), linked follow-up event IDs, polling observation, temporal basis и operation outcome.

Handoff selector должен разрешаться в единственный response header Location текущего occurrence. Raw Location value и target URI не выводятся.

Polling observation:
- **observed** — найден GET/HEAD target match со строгим exporter-interval ordering;
- **ambiguous** — GET/HEAD target match существует, но временной порядок не подтверждён, либо остаются неоднозначные кандидаты;
- **not_observed_in_capture** — qualifying GET/HEAD polling request не обнаружен. Наличие non-GET follow-up candidate само по себе не означает polling.

not_observed_in_capture не означает, что polling не происходил вне захвата. Operation outcome всегда unknown.

### 4.7 TraceContextGroupCandidate

Отдельная группа request events с одинаковым валидным W3C trace-id.

Она не входит в workflow graph автоматически, не подтверждает бизнес-связь и не создаёт parent/child edge только по совпадению trace-id.

## 5. Correlation Profile

Автоматическое угадывание полей id, request_id, transaction_id, uuid, correlation запрещено.

Все business correlation fields задаются explicit versioned WorkflowCorrelationProfile.

### 5.1 CorrelationFieldMapping

Предлагаемые поля:

- mapping_id;
- role: workflow_id, async_operation_id или parent_operation_id;
- namespace;
- source: header, json, query или form;
- direction: request или response;
- name.

Mapping ограничивается 48 элементами; имя и namespace — безопасными bounded identifiers. Header names сравниваются без учёта регистра. JSON/query/form names сравниваются точно. Query и form mappings доступны только в request direction; response URL не является самостоятельным query source. Tenant, trace, resource-identity и sensitive field names запрещены для business correlation также в prefixed/suffixed variants.

Разные namespaces никогда не объединяются автоматически. parent_operation_id может связываться только с async_operation_id в том же явно заданном namespace.

### 5.2 Поддерживаемые sources в MVP

- **Header:** ordered headers; duplicate matching header values в одном message считаются ambiguous и не выбираются произвольно.
- **JSON:** только top-level object и scalar string/integer fields; duplicate JSON keys, malformed JSON, unsupported charset/media type и body limits дают skip/diagnostic.
- **Query:** ограниченный parse URL query с сохранением ordinal и повторов; repeated matching names с конфликтующими values дают ambiguity.
- **Form:** только HAR structured post_data_params; raw body не перепарсивается как второй независимый источник в MVP.

Boolean, float, null, object, array, пустые и превышающие value limit значения не участвуют в equality correlation.

Сравнение сохраняет тип. String "7" не равен integer 7. Значения сравниваются exact и case-sensitive; автоматический trim/case-fold бизнес-значений не выполняется, кроме обязательной обработки HTTP header field-name и outer optional whitespace по HTTP field parsing rules.

### 5.3 Mapping validation и Privacy Guard

Переиспользуются PHASE 13 classifications:

- _SECRET_FIELDS;
- _PII_FIELDS;
- _FINANCIAL_FIELDS.

Mapping name нормализуется по регистру, underscore, hyphen и camelCase. Sensitive names запрещаются для correlation и tenant mappings.

Отдельно запрещаются credential-bearing sources/fields: Authorization, Proxy-Authorization, Cookie, Set-Cookie, API keys, password/token/secret fields, session credentials и JWT claims.

Session IDs/cookies не используются для workflow correlation. Совпадение credential или cookie не является допустимым обходным correlation key.

PHASE 13 продолжает работать независимо и не теряет обнаруженные secret candidates.

Дополнительно analyzer должен запускать или принимать результат PHASE 13 Sensitive Data Analysis и сопоставлять его evidence с каждым mapped source locator. Если для того же occurrence/message/source_field/field_name/ordinal/JSON pointer существует SensitiveDataEvidence, значение исключается из correlation index даже при безопасном имени mapping. Если PHASE 13 сообщает, что соответствующий source был unavailable, truncated, skipped или ограничен лимитом, mapping из этого source не считается безопасным для correlation и остаётся unknown/partial. Это не гарантирует обнаружение неизвестных proprietary secrets: поэтому сохраняются explicit mappings, credential-source denylist и in-memory-only comparison.

### 5.4 Tenant scope policy

TenantScopeMapping может использовать explicit header/JSON/query/form source или встроенный tenant_path source. tenant_path распознаёт только фиксированную форму /tenants/{tenant_id}/... из route convention PHASE 14.1; segment остаётся string и не coercion в integer. Любое request-side tenant value — client assertion, не доказательство server authorization. Query/form tenant mappings доступны только в request direction. Trace context fields (traceparent, tracestate, trace_id, span_id, parent_span_id) не могут задавать tenant scope. Один физический source locator нельзя одновременно назначить tenant mapping и business correlation mapping.

Предлагаемые значения profile policy:

- **require_known_match** — default; каждый event должен иметь ровно один unambiguous tenant observation, а typed values должны совпадать.
- **single_tenant_capture** — явное profile assumption; допускает корреляцию events с unknown tenant только если все участники unknown и относятся к одному origin/receipt. Результат маркируется как profile assumption, не observed fact.
- **tenant_not_applicable** — явное profile assertion, что tenant dimension неприменима к данному API.

Если известные tenant values конфликтуют, event не входит в общую группу. Смешение known и unknown tenant блокируется. Ни один policy не превращает request-side tenant assertion в доказательство фактической tenant authorization.

### 5.5 Origin scope

Origin — scheme + normalized hostname + effective port.

Business correlation в MVP разрешена только внутри одного origin. Cross-origin allowlist, gateway/service aliases и distributed business correlation откладываются до отдельного решения.

Origin raw value не выводится; наружу передаётся только opaque scope reference, построенный на source membership.

## 6. W3C Trace Context

MVP может распознавать request header traceparent версии 00 по строгому формату:

- version;
- 32-hex trace-id, не состоящий из нулей;
- 16-hex parent-id, не состоящий из нулей;
- 2-hex flags.

В output сохраняются только source references и opaque TraceContextGroupCandidate ID. Raw trace-id/span-id не возвращаются.

Trace groups являются отдельной плоскостью анализа:

- trace-id match не объединяет business workflows;
- parent-id не интерпретируется как доказанный child span;
- tracestate и vendor-specific opaque values не разбираются;
- отсутствие traceparent не считается ошибкой workflow;
- cross-origin trace grouping допустим только как trace-context equality observation, не как business correlation.

## 7. Async 202 / Location / Polling

### 7.1 Handoff observation

Создаётся только при одновременном выполнении условий:

- response status точно 202;
- присутствует ровно один Location header;
- URL синтаксически валиден и укладывается в configured byte limit;
- relative Location разрешён относительно request URL;
- target не содержит userinfo;
- target origin совпадает с request origin;
- query keys не содержат запрещённых credential/sensitive names, а PHASE 13 не пометила этот Location header как sensitive evidence.

HTTP 202 без Location остаётся только transport observation. Duplicate/conflicting Location headers дают diagnostic.

### 7.2 Follow-up match

Location target сравнивается с request URL из того же ImportResult по exact normalized URI components. Query values остаются только in-memory. Raw URL не включается в output.

- exact match + GET/HEAD + достаточный exporter interval ordering → async_poll_candidate;
- exact match без достаточного temporal ordering → async_followup_target_match_candidate;
- несовпадающий origin → link запрещён;
- несколько потенциальных matches → ambiguous candidate, без произвольного выбора.

HAR source position не используется для направления link. Направление handoff задаётся response Location → matching request target; временная последовательность оценивается отдельно.

Location match не доказывает, что server выполнил job или что polling получил актуальное состояние.

### 7.3 Explicit async operation ID

Response mapping async_operation_id может совпасть с request mapping того же role/namespace. Такое совпадение даёт correlation group candidate. Если request использует parent_operation_id, разрешён directed parent-child candidate в том же namespace.

Без explicit mapping analyzer не извлекает произвольные operation handles из URL path.

## 8. Workflow graph construction

1. Валидировать ImportResult receipt, occurrence links, canonical messages и selectors.
2. Получить accepted exchange events через PHASE 14.1 analyzer.
3. Извлечь только explicit correlation/tenant mappings с bounded parsers.
4. Построить indexed buckets по origin scope, tenant scope, role, namespace, value type и exact in-memory value.
5. Отбросить ambiguous/conflicting observations и несовместимые scopes.
6. Создать CorrelationGroupCandidates для bucket с двумя или более distinct events.
7. Создать directed async/parent links только по explicit relation.
8. Построить bounded connected components union-find/graph traversal.
9. Отдельно построить TraceContextGroupCandidates; они не участвуют в workflow connected components.
10. Рассчитать summary, diagnostics и partial status.

Нельзя генерировать полный all-pairs edge set для большого correlation group. Group membership хранится списком observation/event references. При превышении max members group становится partial/ambiguous.

Cycles сохраняются как наблюдаемая graph property и получают diagnostic, включая self-referential parent-operation edge. Analyzer не удаляет ребра и не угадывает правильную последовательность.

## 9. Время и порядок

Для каждой пары событий допускаются состояния:

- ordered_by_exporter_intervals;
- overlapping_intervals;
- unknown;
- conflicting_exporter_intervals.

Строгий interval ordering наследует требования PHASE 14.1: explicit timezone offset, доступные timestamp precision и duration, conservative rounding margin.

Только explicit parent/child mapping или Location handoff задают semantic direction. Timestamp может поддержать temporal candidate, но не доказывает causality, backend execution order или commit order.

Если interval неизвестен, correlation link может существовать с temporal_order=unknown.

## 10. Provenance и deterministic identity

Каждый output object обязан ссылаться на:

- текущий ArtifactReceipt и Blob;
- source occurrence текущего exchange;
- canonical ProtocolMessage;
- validated selector;
- mapping ID/version.

Для shared ProtocolMessage использовать occurrence конкретного exchange.

WorkflowEvent дополнительно проверяет receipt/blob/position/event selector и точное множество canonical message IDs. OperationIntentCandidate должен ссылаться на request message и его method selector. AsyncOperationCandidate публикует occurrence/message/selector для Location handoff evidence, не раскрывая URL или значение заголовка.

Deterministic IDs строятся только из versioned namespace, profile identity/version и source evidence IDs. Запрещено включать raw correlation values, tenant values, URLs, query strings, cookies, credentials или body content в IDs.

При повторном импорте того же артефакта source-linked event/group/link IDs должны оставаться стабильными, если сохраняется тот же набор evidence members и profile version.

## 11. Предлагаемый публичный API

Модуль: src/srf/analyzers/workflow_correlation.py

Функция:

**analyze_workflows(import_result, options=None, profile=None) -> WorkflowAnalysis**

Analyzer internally вызывает analyze_business_logic() с LifecycleProfile, включённым в WorkflowCorrelationProfile, и analyze_sensitive_data() с bounded SensitiveOptions. Принятые PHASE 14.1 events используются как базовые event references; SensitiveDataAnalysis применяется как privacy gate для mapped source locators. Это сохраняет единый provenance gate и не требует от пользователя вручную связывать результаты трёх analyzer.

Предлагаемые immutable models:

- WorkflowCorrelationOptions;
- CorrelationFieldMapping;
- TenantScopeMapping;
- WorkflowCorrelationProfile;
- WorkflowEvent;
- CorrelationKeyObservation;
- TenantScopeObservation;
- CorrelationGroupCandidate;
- CorrelationLinkCandidate;
- WorkflowCandidate;
- AsyncOperationCandidate;
- TraceContextGroupCandidate;
- WorkflowDiagnostic;
- WorkflowSummary;
- WorkflowAnalysis.

WorkflowAnalysis должен содержать case/source receipt/blob references, import/analysis status, profile identity/version, выбранный tenant policy, accepted events, observations, groups, links, workflow candidates, async candidates, trace groups, diagnostics и summary. WorkflowEvent публикует tenant_scope_basis отдельно от tenant_scope_status. WorkflowSummary включает skipped_mappings и skipped_observations. Raw values отсутствуют.

Основные analyzer models экспортируются через srf.analyzers. Core ResearchCase и ImportResult остаются immutable и не изменяются.

## 12. Resource limits

Стартовые defaults и hard maximums, подтверждённые synthetic benchmark:

| Измерение | Default | Hard maximum |
| --- | ---: | ---: |
| Exchanges | 1,000 | 10,000 |
| Messages per exchange | 2 | 2 |
| Headers per message | 128 | 512 |
| Query/form params per message | 256 | 4,096 |
| URL bytes | 4,096 | 32,768 |
| JSON bytes per message | 65,536 | 1,048,576 |
| JSON nesting depth | 16 | 32 |
| JSON nodes per message | 2,048 | 16,384 |
| Total JSON bytes per analysis | 4 MiB | 16 MiB |
| Location bytes | 4,096 | 32,768 |
| Correlation mappings | 24 | 48 |
| Tenant mappings | 8 | 16 |
| Correlation observations | 4,096 | 32,768 |
| Value bytes per observation | 1,024 | 4,096 |
| Total in-memory comparison bytes | 4 MiB | 16 MiB |
| Members per correlation group | 128 | 512 |
| Correlation groups | 1,000 | 10,000 |
| Directed links | 4,096 | 32,768 |
| Workflow events per component | 256 | 1,024 |
| Workflow candidates | 1,000 | 10,000 |
| Diagnostics | 100 | 1,024 |

Алгоритмы используют indexed grouping и bounded graph traversal. Не допускается неограниченный pairwise comparison или materialization полной clique.

При превышении лимита результат partial с точным safe diagnostic и счётчиками skipped work. Нельзя молча пропускать события и возвращать complete.

## 13. Diagnostics и status

Diagnostics содержат только allowlisted code/stage, source position и canonical message ID. Допустимые stages включают provenance, dependency, privacy, extract, scope, graph, async, trace и limits. Запрещены raw field values, header values, URLs, query strings, exception text и untrusted field names.

Предлагаемые diagnostic codes:

- receipt_provenance_mismatch;
- exchange_provenance_mismatch;
- correlation_mapping_ambiguous;
- correlation_value_limit;
- correlation_value_invalid;
- correlation_observation_limit;
- intent_provenance_mismatch;
- intent_provenance_ambiguous;
- stateful_analysis_partial;
- sensitive_analysis_partial;
- import_partial;
- correlation_group_limit;
- correlation_group_member_limit;
- tenant_scope_unknown;
- tenant_scope_conflict;
- origin_scope_mismatch;
- location_header_ambiguous;
- invalid_location_target;
- location_origin_mismatch;
- async_followup_ambiguous;
- traceparent_invalid;
- graph_edge_limit;
- workflow_component_limit;
- workflow_cycle_observed;
- json_unavailable;
- json_duplicate_key;
- query_parameter_limit;
- form_parameter_limit;
- diagnostic_limit.

complete означает, что все configured mappings и supported inputs обработаны в пределах лимитов; это не означает, что workflow найден или capture полон.

partial выставляется при partial import, unavailable/truncated mapped sources, неоднозначностях, пропущенных данных или превышении лимитов.

failed выставляется при invalid receipt/provenance или failed import, когда анализировать нечего.

Отсутствие optional correlation field в конкретном message само по себе не является ошибкой.

## 14. Synthetic acceptance matrix

1. Два события с одинаковым explicit workflow_id, same origin и same known tenant → один CorrelationGroupCandidate.
2. Разные correlation values → разные groups.
3. Одинаковое значение в разных namespaces → не объединяется.
4. workflow_id и async_operation_id с одинаковым raw value → разные semantic groups.
5. string "7" и integer 7 → разные keys.
6. Header names с разным регистром → один configured header mapping; value comparison остаётся exact.
7. Duplicate matching headers с разными values → ambiguous, link не создаётся.
8. Повторяющийся query parameter с конфликтующими values → ambiguous.
9. HAR form param извлекается только из post_data_params; raw body не разбирается повторно.
10. JSON nested field не извлекается в MVP; top-level scalar извлекается.
11. Duplicate JSON keys, malformed JSON, unsupported charset, truncated/unavailable body → safe diagnostic/partial, no guess.
12. Boolean/float/null/object/array/empty/oversized values не коррелируются.
13. Sensitive field mapping (token, api_key, password, cookie, session_id, email, card_number, IBAN, CVV и т.п.) отклоняется.
14. Benign mapping name с value, которое PHASE 13 распознала как credential/PII/financial/cryptographic evidence по тому же source locator, не участвует в correlation.
15. Если PHASE 13 не смогла проверить mapped source из-за unavailable/truncated/body/parameter/header limit, analyzer не использует непроверенное значение и помечает результат partial/unknown.
16. Raw correlation value отсутствует в serialized WorkflowAnalysis, diagnostics, repr и deterministic IDs.
17. Known tenant A + known tenant A → допускается при совпадающем typed value и совместимом origin.
18. Known tenant A + known tenant B → не объединяется.
19. Known tenant + unknown tenant → не объединяется.
20. Unknown tenant + unknown tenant при default require_known_match → не объединяется.
21. single_tenant_capture допускает unknown/unknown только с явной отметкой profile assumption.
22. tenant_not_applicable работает только при явной profile declaration.
23. Same correlation value across different origins → business workflow link запрещён.
24. 202 Accepted + one same-origin Location → async handoff observation.
25. 202 без Location или duplicate Location → no polling link / ambiguity diagnostic.
26. Exact Location target + GET request с disjoint interval after response → async_poll_candidate.
27. Exact Location target без temporal evidence → follow-up target candidate, temporal order unknown.
28. Location target на другом origin → rejected.
29. Repeated polling requests к одному operation handle → несколько linked follow-up events без искусственного terminal success.
30. 202/Location без matching request → polling not_observed_in_capture, не polling_failed.
31. HTTP 200 polling response не создаёт operation completed/business success.
32. Same valid W3C trace-id → TraceContextGroupCandidate, но не WorkflowCandidate merge.
33. Invalid/all-zero/malformed traceparent → diagnostic; raw value не выводится.
34. Parent operation mapping matches async_operation_id in same namespace → directed link candidate; совпадение HAR position не требуется.
35. Cycle in explicit parent relations → preserved cycle + diagnostic, no silent edge removal.
36. Conflicting tenant observations within one event → event excluded from cross-event group.
37. Shared ProtocolMessage across occurrences → provenance binds current exchange occurrence.
38. Invalid receipt/link/selector/canonical message → event skipped.
39. Partial import → partial WorkflowAnalysis; accepted events сохраняются.
40. Correlation group over member cap → bounded partial/ambiguous output, no clique expansion.
41. Same input/options/profile → byte-equivalent canonical JSON.
42. Reimport same bytes/new receipt → stable source-linked IDs for unchanged evidence membership.
43. Network/socket/DNS APIs blocked in tests; no outbound request.
44. Importer diagnostics and malformed fields never echo raw values.
45. Tenant path source распознаёт только фиксированный /tenants/{id}/... shape; разные tenant path IDs не объединяются.
46. Location header, который PHASE 13 пометила как sensitive, не создаёт async handoff/follow-up link.
47. Benign-named query/form/header/body correlation field с PHASE 13 sensitive evidence исключается из equality buckets.
48. Prefixed/suffixed tenant, trace, resource-identity и sensitive field names отклоняются для business correlation; tenant mapping не принимает trace context fields.
49. Query/form response mappings и двойное назначение одного source locator для tenant/correlation отклоняются.
50. Tampered stateful event receipt/blob/message/selector provenance или operation intent message/selector provenance не создаёт invalid WorkflowEvent reference и даёт partial diagnostic.
51. Self-referential parent-operation edge сохраняется и диагностируется как cycle.
52. GET/HEAD Location target без строгого temporal ordering даёт ambiguous polling observation; non-GET follow-up не называется polling.
53. Async handoff evidence содержит validated occurrence/message/selector, но не raw Location value или target URL.
54. Control characters, oversized values и trace headers из privacy-blocked sources не используются для correlation.

## 15. Non-Goals

Не входят в PHASE 14.2:

- active request replay, proxy/live capture, DNS/network scanning;
- automatic business-success or operation-failure verdicts;
- confirmed BOLA/IDOR/BFLA/BOPLA;
- session/cookie/JWT credential correlation;
- fuzzy matching, probabilistic entity resolution и inferred ID matching;
- cross-origin business workflow merging;
- nested JSON traversal и arbitrary JSONPath;
- automatic workflow templates/expected-step validation;
- business invariant evaluation;
- idempotency violation verdicts;
- Race Condition/TOCTOU detection;
- SQLite/persistent storage/UI/CLI;
- новые import adapters.

## 16. Предлагаемая последовательность реализации

### 14.2.1 — Correlation primitives
- immutable options/profile/mapping models;
- mapping validation и Sensitive Field Guard;
- bounded extractors для header/query/form/top-level JSON;
- strict tenant/origin scopes;
- safe CorrelationKeyObservation и deterministic IDs.

### 14.2.2 — Explicit workflow graph
- indexed equality buckets;
- CorrelationGroupCandidate;
- parent-operation links;
- bounded connected components;
- cycle/limit diagnostics.

### 14.2.3 — Async and trace context
- 202/Location handoff;
- exact same-origin target matching;
- polling/follow-up candidates;
- strict W3C traceparent parser и отдельные trace groups.

Все три части остаются offline. Отдельный benchmark на synthetic workloads обязателен до финального acceptance.

## 17. Approved MVP decisions

Реализация выполняется по следующим зафиксированным решениям:

1. **Query/form mappings:** query разбирается bounded parse_qsl; form использует только структурированные HAR postData.params. Raw form body не разбирается. Отсутствие structured params при доступном form body маркируется как unavailable.
2. **Nested JSON:** отложен; поддерживаются только top-level scalar fields. Duplicate keys, malformed JSON, body truncation и лимиты fail-closed.
3. **W3C Trace Context:** строгий traceparent v00 parser образует отдельную trace plane. Trace groups не создают business workflow edges.
4. **Cross-origin:** запрещён для business workflow в MVP; trace-id grouping остаётся отдельной классификацией.
5. **Tenant policy:** default require_known_match; single_tenant_capture и tenant_not_applicable — только explicit profile policies. Single-tenant assumption ограничен одним receipt и origin.
6. **Workflow expected steps:** отложены; без endpoint-specific workflow contract нельзя диагностировать missing steps.
7. **202/Location:** exact same-origin target matching; path/query exact, fragment ignored; не выполняются redirect, replay или network request. HTTP 200 не трактуется как operation success.
8. **Session continuity:** cookie/session/token values запрещены как correlation sources.
9. **Operation keys:** generic id, uuid, resource_id, object_id, entity_id запрещены. Доменные поля вроде order_id разрешены только при явном mapping; автоматического вывода workflow из Resource Identity нет.
10. **Mapping metadata:** sensitive source names, mapping IDs и namespaces отклоняются. tenant_id и W3C trace fields доступны только через dedicated scope/trace logic.
11. **Direction constraints:** form и parent_operation_id доступны только в request direction; tenant_path использует только /tenants/{id}/....
12. **Resource limits:** correlation/tenant mapping caps — 24/8 по умолчанию, 48/16 hard. Превышение fail-closed и отражается в skipped_mappings.
13. **Provenance:** WorkflowEvent включает tenant_scope_basis (observed, profile_assumption, not_applicable) отдельно от tenant_scope_status; canonical messages сверяются с ResearchCase.messages.
14. **Delivery:** PHASE 14.2 реализована одним offline analyzer; внутренние slices не являются отдельными публичными фазами.

Решения приняты в рамках поручения продолжить PHASE 14.2 и завершить MVP самостоятельно. Изменение контракта требует отдельной ревизии версии.

## 18. Definition of Done

PHASE 14.2 принимается, если:

- утверждён этот contract или согласованная его редакция;
- implementation изолирована в workflow_correlation analyzer;
- Core, HAR Adapter и PHASE 13 не меняются без отдельного согласования;
- explicit mapping и tenant/origin rules реализованы точно;
- async handoff/polling сохраняет temporal uncertainty;
- trace groups не смешиваются с business workflows;
- все output relationships имеют valid Provenance;
- raw sensitive/correlation values не попадают в output/IDs/diagnostics;
- resource limits и deterministic IDs покрыты tests;
- полный regression suite, Ruff check/format, compileall и diff checks проходят;
- benchmark и known limitations зафиксированы в отчёте;
- после приёмки документация и Git publication выполняются отдельным согласованным шагом.

**Статус:** Approved MVP contract v1.0. PHASE 14.2 implementation is complete locally; regression and benchmark evidence are recorded in docs/reports/PHASE_14_2_WORKFLOW_CORRELATION_ARCHITECTURE.md. Git publication of PHASE 14.2 remains separate and is not performed by this task.
