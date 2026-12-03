# PHASE 14 — Business Logic & Stateful Analysis Contract

**Статус:** Approved v1.0 — архитектурный контракт принят; PHASE 14.1 реализована и прошла локальную приёмку
**Baseline:** `272835e702367f15e5c0f905e3a50938c054bc02` (`main`)
**Уровень:** LEVEL 1 — Passive Analysis; LEVEL 2 — Offline Correlation
**Вход MVP:** immutable HAR `ImportResult`
**Хранилище:** in-memory; SQLite не вводится
**Network:** запрещён

## 1. Цель и границы

PHASE 14 должна восстанавливать из уже собранного HTTP-трафика наблюдаемые последовательности операций и частичные изменения состояния ресурсов. Результат помогает исследователю находить подозрительные бизнес-сценарии, но не объявляет бизнес-правило или уязвимость только по эвристике.

Примеры направлений:
- создание, чтение, изменение и удаление ресурсов;
- наблюдаемые состояния и версии объектов;
- повторные операции и признаки idempotency;
- последовательности многошаговых workflow;
- асинхронные операции и polling;
- возможные нарушения явно заданных бизнес-инвариантов;
- возможные окна конкурентного выполнения и TOCTOU.

### Не является целью

- заменять Burp Suite, ZAP, Caido или HTTP proxy;
- выполнять запросы к target;
- подтверждать ownership по совпадению идентификаторов;
- подтверждать фактическое состояние backend по одному HTTP response;
- угадывать отсутствующие события;
- создавать Confirmed Vulnerability автоматически;
- вводить SQLite, persistent storage, UI или новый Import Adapter;
- реализовывать SQLi/XSS/SSRF и другие отдельные vulnerability engines.

## 2. Подтверждённая основа проекта

На baseline существуют:
- immutable Pydantic Core models и in-memory `ResearchCase`;
- `ImportResult`, `NormalizedExchange`, `NormalizedMessage`, HAR 1.2 adapter;
- `ProtocolMessage`, `SourceRecordOccurrence`, `ArtifactReceipt` и `ReceiptOccurrenceLink`;
- `Knowledge`, `Availability`, `Consistency`, `Observation`, `Claim`, `Evidence`, `IdentityContext`;
- HTTP Inventory, Semantic Response, Identity & Authorization Correlation и Sensitive Data analyzers.

Входной HAR exchange содержит source position, occurrence ID, `started`, `duration_ms`, timings и нормализованные request/response messages. Message selector имеет HAR locator вида `/log/entries/{position}/request` или `/log/entries/{position}/response`.

Существующие analyzer results сохраняют отдельные provenance ссылки. PHASE 14 не должна менять их семантику или повторно интерпретировать их сигналы как подтверждённые факты.

## 3. Базовые семантические правила

Разделять пять уровней:

1. **Observed Fact** — непосредственно присутствующее в исходном представлении значение или событие.
2. **Derived Relation** — воспроизводимая связь, построенная по явно указанному правилу и ссылкам на исходные факты.
3. **Hypothesis** — одно из возможных объяснений наблюдаемой последовательности.
4. **Vulnerability Candidate** — гипотеза о нарушении конкретного security property с перечисленными недостающими доказательствами.
5. **Confirmed Vulnerability** — не создаётся PHASE 14 analyzer. Подтверждение требует отдельной проверки политики, влияния, evidence и AnalystAssessment.

Запрещено автоматически делать выводы:
- HTTP 200 означает успешную бизнес-операцию;
- request означает, что операция выполнена;
- response body обязательно отражает состояние origin/backend;
- одинаковый ID означает одинаковый объект или ownership;
- одинаковая сессия означает один и тот же authenticated subject;
- source position доказывает причинный или реальный временной порядок;
- отсутствие события в HAR означает, что событие не происходило;
- повтор запроса доказывает нарушение idempotency;
- пересечение временных интервалов доказывает Race Condition;
- последовательность read/write доказывает TOCTOU.

Unknown, unavailable, truncated, parse error, not present in captured data и conflicting evidence остаются разными состояниями.

## 4. Архитектурная граница и API

Рекомендуемый самостоятельный модуль:

`src/srf/analyzers/business_logic.py`

Предварительный API:

```python
analyze_business_logic(
    import_result: ImportResult,
    options: BusinessLogicOptions | None = None,
    profile: LifecycleProfile | None = None,
) -> BusinessLogicAnalysis
```

Контракт v1 принимает один immutable `ImportResult` и не мутирует `ResearchCase`. Дополнительные результаты других analyzers не являются обязательным входом MVP. Интеграция с HTTP Inventory, Semantic Response и Identity & Authorization должна быть отдельной, версионируемой границей, а не неявным повторным запуском analyzers.

Результат — immutable analyzer-specific models. В MVP analyzer не добавляет Core `Observation`, `Claim`, `Finding` или `AnalystAssessment` и не меняет существующие Core entities.

## 5. Модель данных

### 5.1 ObservedExchangeEvent

Описывает один нормализованный HAR exchange:
- deterministic event ID;
- case, receipt/blob и occurrence references;
- source position и HAR selector;
- request message ID(s) и response message ID(s);
- наблюдаемый HTTP method и endpoint reference, если безопасно доступен;
- source timestamp/duration и качество временной информации;
- import completeness и diagnostics.

Это факт о записи в export, а не утверждение о завершённой бизнес-операции.

### 5.2 OperationIntentCandidate

Представляет осторожную классификацию намерения запроса:
- `read_candidate`: GET/HEAD;
- `create_or_action_candidate`: POST без дополнительного контракта;
- `update_candidate`: PUT/PATCH;
- `delete_candidate`: DELETE;
- `unknown`: недостаточно оснований.

HTTP method сам по себе не устанавливает бизнес-семантику. `LifecycleProfile` может задавать endpoint-specific mapping. В output сохраняется basis классификации и уровень неопределённости.

### 5.3 ResourceIdentityCandidate

Кандидат на идентичность ресурса строится из ограниченных источников:
- path segment после распознанного collection context;
- явно allowlisted JSON field;
- явно настроенное query/form field;
- явная ссылка из endpoint-specific profile.

Обязательные правила:
- generic `id` не считается resource ID без контекста;
- namespace включает resource/collection type и доступные tenant/context hints;
- разные collection namespaces не объединяются только из-за совпадения значения;
- equality — exact, typed и без fuzzy/case/numeric normalization;
- неизвестный tenant/context не считается совпадающим с известным;
- ambiguous references остаются раздельными или unattributed;
- equality не доказывает ownership, authorization или реальную идентичность объекта.

Raw resource identifiers не попадают в output. Сопоставление выполняется только transiently в памяти. Group ID строится из версии правила и sorted evidence/member references, а не из raw value, value hash или credential fingerprint. Value-derived hashes запрещены.

### 5.4 RequestedStateHint и ObservedStateField

Это два разных типа данных, которые нельзя смешивать.

**RequestedStateHint** извлекается из request body и описывает желаемое значение, command parameter или input, отправленный клиентом. Он не подтверждает, что сервер принял или применил изменение.

**ObservedStateField** извлекается из response body и описывает значение, сообщённое HTTP response. Это наблюдение о содержимом ответа, а не доказательство фактического состояния origin/backend.

Обе модели содержат:
- message/occurrence ID и validated selector;
- source field и JSON Pointer;
- safe field name и value type;
- safe value label только при совпадении с default/profile allowlist, иначе value shape и redaction state;
- availability/completeness и parser/ruleset version;
- sensitivity guard и safe field-name projection; direct SensitiveDataEvidence linking не входит в API MVP.

Секретные, token-like, PII и иные sensitive values исключаются из resource identity и state projection. Их наличие не должно препятствовать отдельному Sensitive Data Detection. Raw values могут использоваться только transiently для bounded matching, после чего не должны оставаться в result, diagnostics, IDs или logs.

### 5.5 StateSnapshot

Snapshot — частичное представление набора ObservedStateField для одного ResourceIdentityCandidate и одного response message.

Обязательные свойства:
- snapshot не объявляется полным состоянием объекта;
- отсутствие поля означает только отсутствие в данном доступном представлении;
- недоступное или усечённое тело не даёт complete snapshot;
- конфликтующие ответы не схлопываются в одно значение;
- каждый field сохраняет собственный evidence locator;
- response status и application signal не подменяют бизнес-состояние.

### 5.6 StateTransitionCandidate

Формируется только при наличии двух совместимых ObservedStateField:
- одна resource namespace и совместимый identity context;
- одинаковый semantic field mapping;
- exact typed values отличаются;
- оба значения доступны и прошли допустимый parsing;
- порядок источников описан явно.

Transition содержит before/after evidence references, order basis, uncertainty, альтернативные объяснения и safe state labels, если они разрешены profile. Он не означает, что переход допустим/недопустим, вызван конкретным запросом или принят origin.

Если известен только HAR entry position, результат обозначается как `capture_sequence_difference`, а не как доказанный temporal transition. При overlapping/unknown intervals нельзя назначать строгий before/after.

### 5.7 WorkflowRelation (future 14.2)

Связь событий с явным basis:
- exact resource reference;
- explicit correlation/operation identifier;
- compatible session/identity hint;
- profile-defined dependency;
- observed temporal relation.

Temporal proximity сама по себе не является причинной связью. В MVP полноценный workflow graph не строится.

## 6. LifecycleProfile

Профиль задаёт контекст, который нельзя безопасно угадать универсальной эвристикой:
- profile ID и version;
- collection/resource namespaces;
- allowlisted resource identifier fields;
- allowlisted state/version fields;
- safe state values или правила безопасного представления;
- optional endpoint-to-operation mappings;
- optional tenant/context field mappings;
- позже — explicit allowed transitions и business invariants.

Встроенный Generic Resource Lifecycle profile использует узкий conservative allowlist для resource identifier fields: `resource_id`, `object_id`, `entity_id`, `uuid`; generic `id` допускается только при подтверждённом collection/object context. Default collection segments: `accounts`, `orders`, `documents`, `projects`, `invoices`, `files`, `records`, `items`, `resources`, `users`, `customers`, `members`, `tenants`, `organizations`, `workspaces`. Path ID должен соответствовать строгому UUID/decimal shape и идти после распознанного collection segment. Для state fields default allowlist ограничен `status`, `state`, `phase`, `lifecycle_status`, `lifecycle_state`, `version` и `revision`. Default safe state labels: `pending`, `active`, `inactive`, `approved`, `rejected`, `paid`, `unpaid`, `processing`, `completed`, `failed`, `cancelled`, `canceled`, `draft`, `submitted`, `open`, `closed`, `archived`, `expired`, `suspended`, `locked`, `deleted`, `enabled`, `disabled`, `created`. Эти labels только безопасно отображаемые токены, а не утверждение об их бизнес-смысле. Custom profile может расширять safe names/labels/namespaces, но не отменяет provenance/privacy checks. Имена полей профиля нормализуются без учёта регистра и разделителей; поля из PHASE 13 `_SECRET_FIELDS`, `_PII_FIELDS`, `_FINANCIAL_FIELDS` и явные credential/financial/IP aliases запрещены во всех mapping roles (`resource_fields`, `state_fields`, `tenant_fields`). Это guard по имени поля, а не замена отдельного сканирования значений PHASE 13. Неизвестные схемы не интерпретируются произвольно. Пользовательский profile является входным исследовательским правилом; выводы должны ссылаться на его ID/version. Profile не доказывает, что приложение действительно реализует описанную бизнес-модель.

## 7. Время, порядок и неполнота

Разделять:
- `source_position` — порядок записей в HAR;
- `startedDateTime` — timestamp, сообщённый exporter;
- `duration_ms` — заявленная длительность;
- `clock_domain` — область сравнимости временных значений;
- `temporal_relation` — before/after/overlap/unknown только при достаточных данных.

HAR timestamp не равен времени commit на сервере и не доказывает причинность. Сравнение возможно только после strict parsing и в одной clock domain. Если точность/uncertainty неизвестна, это отражается в result. Позиция entry используется для source ordering, но не как замена времени.

Partial import, missing request/response, malformed JSON, unsupported media type, unavailable/truncated body, duplicate JSON keys, conflicting data и resource limits должны менять status/coverage и создавать safe diagnostics. Нельзя достраивать отсутствующие события.

## 8. Provenance и deterministic identity

Перед анализом каждого exchange проверять:
- receipt существует и совпадает с canonical receipt в `ResearchCase`;
- blob/receipt принадлежит тому же case;
- occurrence существует и соответствует receipt blob и source position;
- существует ReceiptOccurrenceLink для текущего receipt и occurrence;
- каждый ProtocolMessage совпадает с canonical Core message;
- message occurrence references включают текущий exchange occurrence;
- protocol/direction/slot/selector соответствуют HAR profile.

Evidence каждого derived object ссылается на точные source messages, occurrences, selectors и transformation/ruleset versions. Provenance нельзя восстанавливать по URL, времени или сходству содержимого.

IDs:
- детерминированы и версионированы;
- зависят от case, receipt/occurrence/message references, profile/ruleset version и semantic locator;
- не зависят от raw resource values, secrets, tokens или value-derived hashes;
- одинаковый input/options/profile дают одинаковый JSON output;
- повторный импорт с теми же source identities сохраняет source-linked IDs.

## 9. Privacy и Secret Detection

PHASE 14 не должна ослаблять PHASE 13.

- API keys, tokens, credentials, cookies, private keys и PII продолжают обнаруживаться отдельным Sensitive Data Analyzer.
- Redaction — защита output/logs, а не фильтр, запрещающий локальный поиск секретов.
- Raw values не должны попадать в BusinessLogicAnalysis, diagnostics, repr, exception messages или IDs.
- Sensitive fields никогда не используются как resource IDs, tenant mappings или state values; `LifecycleProfile` запрещает PHASE 13 `_SECRET_FIELDS`, `_PII_FIELDS`, `_FINANCIAL_FIELDS` и explicit aliases после case/separator normalization. Их detection остаётся независимой ответственностью PHASE 13 с safe source locator.
- PHASE 14.1 не запускает PHASE 13 неявно и не зависит от её результата; optional cross-analyzer evidence linking согласуется отдельно. Если результат PHASE 13 передан в будущем integration contract, допускаются только safe evidence IDs при совпадении case/blob/receipt и analyzer/ruleset version.
- Никакой внешний secret verification, replay или network lookup не выполняется.
- Future local Reveal workflow требует отдельного UX/access-control contract и не входит в PHASE 14.

## 10. Detection Quality & False Positive Control — cross-project requirement

Этот раздел обязателен для PHASE 14 и будущих Security Engines. Он не означает, что PHASE 14 реализует SQLi/XSS engines.

Каждый detector обязан:
- указывать exact evidence и source locator;
- разделять observed facts, derived relations и hypotheses;
- описывать rule/ruleset version и basis;
- перечислять альтернативные объяснения;
- сохранять ambiguous/unknown вместо принудительного boolean verdict;
- использовать positive, negative, ambiguous и adversarial synthetic fixtures;
- проверять privacy, provenance, resource limits и deterministic output;
- не повышать severity/confidence только по HTTP status, response length или одному pattern match.

Для будущих SQLi/XSS и иных engines:
- SQL error text, reflected input, HTTP 200 или response difference сами по себе не доказывают vulnerability;
- учитываются WAF/Anti-Bot/CDN/cache, soft-200, login/error templates, unstable backend, encoding/context и неполный capture;
- для XSS необходимо различать reflection, encoding/context, executable sink и actual execution evidence;
- для SQLi необходимо различать error indicators, behavioral differential и доказательство влияния на query execution;
- passive analysis не отправляет контрольные payloads;
- активная проверка относится только к отдельному LEVEL 3 и требует отдельного разрешения/scope.

Качество измеряется на versioned labelled datasets. Отчёт должен отдельно показывать TP/FP/FN/TN, Precision, Recall и False Positive Rate по vulnerability class, profile и ruleset. Нельзя заявлять, что SRF точнее ZAP/другого scanner без сопоставимого набора входов, конфигураций, версий и ground truth. Одна aggregate accuracy metric недостаточна при несбалансированных классах.

Для PHASE 14 основной контроль качества — отсутствие ложных state transitions/resource merges/concurrency claims на negative и ambiguous fixtures.

## 11. Resource limits и производительность

Все limits должны быть явными в immutable `BusinessLogicOptions`, валидироваться Pydantic и иметь hard maximum. Предлагаемые измерения:
- exchanges/messages processed;
- URL/body bytes per message и total body bytes;
- JSON depth/nodes;
- fields/resource candidates per message и total;
- snapshots/transitions/workflow edges;
- diagnostics;
- total comparison operations.

Точные default values фиксируются после реализации и benchmark на synthetic fixtures. Алгоритмы должны использовать indexed grouping/sorting; не допускать неограниченного all-pairs comparison. Для concurrency windows в будущем использовать bounded interval sweep/indexing с explicit candidate cap.

Превышение limit даёт safe diagnostic, partial status и точный счётчик skipped/truncated work. Нельзя молча пропускать данные и выдавать complete.

## 12. Разбиение реализации

### PHASE 14.1 — Stateful Observation (MVP)

Входит:
- BusinessLogicOptions и LifecycleProfile v1;
- строгая Provenance validation;
- ObservedExchangeEvent;
- conservative OperationIntentCandidate;
- ResourceIdentityCandidate и exact typed grouping;
- RequestedStateHint из поддерживаемых JSON request bodies (только input/intent);
- ObservedStateField из поддерживаемых JSON response bodies;
- response-only partial StateSnapshot;
- StateTransitionCandidate только при достаточном temporal ordering;
- safe diagnostics, limits, summary и deterministic IDs;
- synthetic tests на positive/negative/ambiguous/incomplete inputs.

Не входит:
- полноценный workflow graph;
- автоматическое построение business invariants;
- idempotency violation verdict;
- Race Condition/TOCTOU detection;
- SQLi/XSS engines;
- UI/CLI/persistence.

### PHASE 14.2 — Workflow Correlation (отдельное согласование)

- explicit operation/correlation identifiers;
- multi-step workflow candidates;
- async 202/Location/polling relationships;
- session/tenant continuity hints;
- dependency graph с альтернативными объяснениями;
- bounded graph complexity и cycle handling.

### PHASE 14.3 — Advanced Stateful Security Candidates (отдельное согласование)

- repeated-operation/idempotency candidates;
- overlapping request windows;
- potential Race Condition/TOCTOU candidates;
- explicit profile-defined business invariants;
- missing/contradictory transition evidence;
- guided verification questions без network activity.

Ни 14.2, ни 14.3 не начинаются автоматически после 14.1.

## 13. Synthetic acceptance matrix для MVP

1. POST create -> GET response: request intent не считается подтверждением создания; response fields являются только server-reported state.
2. GET -> PATCH -> GET: candidate resource correlation и state field difference при exact namespace/value mapping.
3. Один numeric ID в разных collections: не объединяется.
4. Generic `id` в несвязанных JSON objects: не считается resource identity без context/profile.
5. Одинаковое значение в разных tenant contexts: не объединяется при несовместимых tenant hints.
6. Unknown tenant/session: не считается совпадением с известным контекстом.
7. Arbitrary secret/token в state field: значение не попадает в output/IDs/diagnostics.
8. Secret-like value в HTTP traffic: PHASE 13 evidence не подавляется PHASE 14.
9. Body unavailable/truncated/malformed/duplicate-key: snapshot неполный или skipped, не complete.
10. Response 200 с WAF/login/soft-error template: не превращается в business success.
11. Конфликтующие state responses: обе версии сохраняются, consistency — conflicting/unknown.
12. Missing response/entry: не создаётся выдуманное событие.
13. HAR source order без timestamps: только capture sequence, не temporal transition.
14. Overlapping intervals: не создаётся строгий before/after.
15. Timestamp parse error или incompatible clock domain: temporal relation unknown.
16. Повторный импорт: source-linked IDs стабильны.
17. Shared ProtocolMessage с разными occurrences: текущий exchange occurrence используется для provenance.
18. Invalid receipt/link/selector/message provenance: exchange skipped с safe diagnostic.
19. Large JSON/deep nesting/huge candidate count: bounded partial result.
20. Output/diagnostics/exception path не содержат raw URL, token, cookie, secret или arbitrary body text.
21. Same input/options/profile: byte-equivalent canonical JSON output.
22. Network/DNS/socket APIs запрещены в тесте.
23. Каждый field name из PHASE 13 secret/PII/financial classifications отклоняется в `resource_fields`, `state_fields` и `tenant_fields`; snake_case, kebab-case, camelCase и case variants не обходят guard. Обычные business fields остаются разрешёнными.

## 14. Acceptance criteria

MVP принимается, если:
1. Весь scope PHASE 14.1 реализован в отдельном analyzer без Core/HAR adapter mutation.
2. Каждый output object имеет traceable provenance chain.
3. Request intent, response observation, state snapshot и transition candidate имеют разную семантику.
4. Resource equality не означает ownership.
5. Snapshot явно partial; отсутствие поля не превращается в false.
6. Temporal ordering не выводится из source position.
7. Secrets не теряются из PHASE 13 detection и не утекут в PHASE 14 output.
8. Alternatives/uncertainty/coverage отражены в result.
9. Limits, deterministic IDs, diagnostics и no-network requirements покрыты tests.
10. Positive, negative, ambiguous, adversarial и incomplete synthetic fixtures проходят.
11. Полный pytest, Ruff check/format, compileall и diff checks проходят.
12. Отчёт фиксирует known limitations и отсутствие проверки на реальных browser exports.

## 15. Рекомендуемые архитектурные решения для утверждения

1. **StateSnapshot строится только по response.** Request body получает отдельные `RequestedStateHint`; он описывает клиентское намерение и никогда не считается применённым состоянием.
2. **Generic resource identity остаётся узким.** Поля: `resource_id`, `object_id`, `entity_id`, `uuid`; generic `id` — только с collection/object context. Path IDs — только строгий UUID/decimal после ограниченного collection allowlist. Расширение — явным LifecycleProfile.
3. **State labels раскрываются по allowlist.** Default/profile safe labels могут быть видны; произвольные значения остаются redacted/shape-only. Исследовательский source locator сохраняется.
4. **Business invariant rules откладываются до 14.3.** В 14.1 фиксируем наблюдаемые различия и кандидаты переходов, но не объявляем переход допустимым или нарушающим правило.
5. **HAR time — только temporal hint.** Сравниваем только строго разобранные timestamps в одном artifact clock domain. Для non-overlap нужны обе длительности; при отсутствии duration, overlap или неизвестной точности строгий before/after не выводится. HAR timing не является server commit time и не доказывает causality.
6. **CLI остаётся вне 14.1.** Сначала стабилизируем Python API и тесты; CLI/UI обсуждаются отдельно.

Отдельное ограничение по Secret Detection: PHASE 13 остаётся специализированным источником SensitiveDataEvidence. Её текущая pattern-based coverage не означает обнаружение всех возможных proprietary/custom API keys; entropy-only detection и пользовательские custom patterns пока вне PHASE 13 v1. Расширение покрытия секретов — отдельная задача, но PHASE 14 не должна фильтровать или подавлять уже найденные secret candidates.

**Решение:** defaults утверждены для PHASE 14.1. Реализация завершена; отклонения и ограничения реализации описаны в `docs/reports/PHASE_14_1_STATEFUL_OBSERVATION.md`. PHASE 14.2 и PHASE 14.3 требуют отдельного согласования.
