# Архитектура

CLI использует argparse; `srf http inventory` связывает локальный HAR 1.2 import с offline HTTP inventory. Пакеты сохраняют отдельные границы parser, analyzer и Core.

| Модуль | Планируемая ответственность |
| --- | --- |
| integrations | Принимать разрешённые локальные артефакты через независимые format/source adapters. Ни один внешний инструмент не является обязательной runtime-зависимостью. |
| core | Определять модель наблюдения, контекст исследования, scope и тип результата |
| analyzers | Принимать нормализованные артефакты и возвращать производные инвентаризации/наблюдения со ссылками на источник; PHASE 10 — HTTP inventory, PHASE 11 — semantic response signals, PHASE 12 — identity hints, PHASE 13 — sensitive-data candidates, PHASE 14.1 — stateful observations, PHASE 14.2 — workflow correlation |
| engines | Сопоставлять наблюдения по операции, пользователю, роли и сессии, готовить выводы и отчёты |
| storage | В будущем хранить метаданные локально и управлять ссылками на файлы evidence; постоянное хранилище пока не реализовано |

Планируемый поток данных проходит от локального артефакта через source adapter и нормализацию к анализаторам. Корреляция получает наблюдения вместе с контекстом и ограничениями. Отчёт связывает каждый вывод с наблюдениями и очищенной выдержкой доказательства. Исходный артефакт идентифицируется отдельно от нормализованных представлений; до появления ArtifactStore долговременное хранение оригиналов не гарантируется. Секреты в выдержках подлежат редактированию перед экспортом.

При расширении системы сначала согласовать тип входного артефакта, общего результата и provenance, затем добавлять анализатор и синтетический пример. Scope проверяется до любой будущей сетевой операции, включая перенаправления. Пустой scope запрещает все цели.

### PHASE 10 — HTTP Inventory

`srf.analyzers.http_inventory` принимает `ImportResult`, а не HAR JSON. Endpoint key — canonical origin + exact path; operation key — endpoint + observed HTTP method. Query/form parameter values не копируются в inventory. Response status codes остаются наблюдаемыми metadata без бизнес-интерпретации. Группировка разных path values и route-template inference намеренно отсутствуют. CLI работает только с локальным файлом, выводит JSON в stdout и не сохраняет постоянное состояние. Подробный [HTTP Inventory Contract](HTTP_INVENTORY_CONTRACT.md) фиксирует identity, grouping, provenance, limits и CLI semantics.

### PHASE 11 — Semantic Response Analysis

`srf.analyzers.semantic_response` принимает immutable `ImportResult` и анализирует только response messages с проверенной Provenance. JSON parsing разрешён только при заявленном `application/json` или `application/*+json` media type и доступном полном body. В v1 распознаются только top-level `error`, `errors`, `success`, `ok`; raw values не копируются в результат. HTTP status, application signals и business operation status разделены. Business status остаётся `unknown` без endpoint-specific business contract. Redirects не выполняются, WAF/CDN/cache не fingerprintятся. Полный контракт — [Semantic Response Analysis Contract](SEMANTIC_RESPONSE_ANALYSIS_CONTRACT.md).

### PHASE 12 — Identity & Authorization Correlation

`srf.analyzers.identity_authorization` принимает immutable `ImportResult` и анализирует только request messages с проверенной Provenance. Извлекаются allowlisted hints из Authorization scheme/JWT payload, request headers, query/form parameters, session/token cookies и строго ограниченных path collection candidates. JWT claims всегда `unverified`; credentials, cookie values, claim values, query values и resource identifiers не попадают в output. Exact equality groups связывают source signal IDs, а candidate relations явно не доказывают ownership или BOLA. Authentication и Authorization status остаются `unknown`. Analyzer не мутирует Core `IdentityContext`, не создаёт Findings и не выполняет network I/O. Полный контракт — [Identity & Authorization Correlation Contract](IDENTITY_AUTHORIZATION_CORRELATION_CONTRACT.md).

### PHASE 13 — Sensitive Data & Secret Analysis

`srf.analyzers.sensitive_data` принимает immutable HAR `ImportResult` и выполняет локальное pattern-based сканирование request/response headers, cookies, URL, form parameters и доступных textual bodies. Обнаруживаются потенциальные credentials, PII, financial data и PEM/JWT/token candidates. Raw values, URL, body excerpts, небезопасные selectors и importer exception text не попадают в output; evidence содержит только deterministic IDs, validated source selectors, safe field names/JSON Pointers, offsets и постоянный redaction marker. Analyzer использует строгую charset policy, bounded URL/cookie/parameter/body/candidate limits и fail-closed provenance checks. Он не подтверждает валидность credentials, ownership, authentication/authorization или vulnerability, не создаёт Findings, не изменяет исходный артефакт и не добавляет CLI workflow. Полный контракт — [Sensitive Data Analysis Contract](SENSITIVE_DATA_ANALYSIS_CONTRACT.md).

### PHASE 14.1 — Stateful Observation

`srf.analyzers.business_logic.analyze_business_logic` принимает один immutable HAR `ImportResult` и возвращает observed exchange events, operation-intent candidates, resource identity candidates, request-side state hints, response-only observed fields/partial snapshots и exporter-interval transition candidates. Resource identity не зависит от наличия state fields; unknown tenant не объединяется автоматически. Request intent, response representation и authoritative backend state не смешиваются. PHASE 14.1 не подтверждает бизнес-успех, ownership, authorization или vulnerability и не выполняет network I/O. Полный контракт — [Business Logic & Stateful Analysis Contract](BUSINESS_LOGIC_STATEFUL_ANALYSIS_CONTRACT.md).

### PHASE 14.2 — Workflow Correlation

`srf.analyzers.workflow_correlation.analyze_workflows` связывает уже наблюдаемые exchanges только через explicit typed mappings из headers, URL query, structured HAR form parameters и top-level JSON scalar fields. Correlation groups, parent-operation links, async 202/Location candidates и W3C trace groups остаются разными типами relations. Tenant/origin scopes, PHASE 13 privacy cross-check, canonical-message/occurrence/selector/receipt provenance и resource caps обязательны. Совпадение ключа или trace ID не доказывает causality, workflow completeness, business success, ownership, authorization или vulnerability. Analyzer остаётся offline и не выполняет replay/network I/O. Nested JSON/JSONPath, cross-origin business correlation и active verification не входят в MVP. Полный контракт — [Workflow Correlation Contract](PHASE_14_2_WORKFLOW_CORRELATION_CONTRACT.md).

## Контракты post-capture обработки

Импорт является format-agnostic. HAR, Raw HTTP и экспорты Burp Suite, ZAP, Caido или других инструментов могут подключаться как необязательные adapters. Первый реализованный adapter — HAR 1.2; его совместимость с конкретными browser exporters ещё не подтверждена реальными exports. Для каждого export dialect фиксируются версия формата/профиля, checksum артефакта, locator записи, fidelity, ошибки декодирования и пропуски. Ни один инструмент не требуется устанавливать или запускать для работы SRF. Общий [HTTP Import Contract](HTTP_IMPORT_ADAPTER_CONTRACT.md) определяет границы. Выбор первого adapter фиксируется отдельно по спецификации, синтетическим образцам, полноте данных, fidelity, устойчивости locator и стоимости безопасной реализации.

Core Observation Model связывает исследование, артефакт, запись, направление сообщения, время и источник временной метки. Для HTTP сохраняются наблюдаемый origin, метод, путь, версия протокола при наличии, повторяющиеся заголовки, доступность тела и признаки усечения. Шаблон endpoint является производным полем с основанием группировки. Для каждого статуса из [требований](REQUIREMENTS.md) различаются неизвестное значение и неприменимость, например HTTP-статуса для статического файла.

Контекст включает псевдонимы субъекта, tenant, роли, сессии, объекта и операции с указанием основания связи. Сырой токен не служит идентификатором в отчёте. Анализатор возвращает интерпретацию, версию правила, ссылки на наблюдения и ограничения. Корреляция работает внутри исследования и сохраняет неоднозначные связи. Совпадение пути или времени само по себе не устанавливает общую идентичность.

Решение исследователя связывает нарушенное свойство, доказательства, альтернативные объяснения, установленное влияние и дату. Сырой артефакт, нормализованная запись и очищенная выдержка хранятся раздельно. Логические ссылки на evidence нужны уже с первой модели.

LEVEL 1 и LEVEL 2 работают только с локальными материалами. Возможный LEVEL 3 имеет отдельную границу авторизации. До каждого действия и нового назначения требуется проверить включённый режим, ручной scope и согласие на данное действие. Ошибка конфигурации запрещает отправку. Сетевой исполнитель в v0.1 отсутствует.
