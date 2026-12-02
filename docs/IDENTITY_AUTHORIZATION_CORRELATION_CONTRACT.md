# PHASE 12 — Identity & Authorization Correlation Contract

**Статус:** проектный контракт v1 для offline analyzer
**Вход:** immutable `ImportResult` из HAR 1.2 adapter
**Уровень:** LEVEL 1 — Passive Analysis
**Граница:** извлечение и сопоставление наблюдаемых identity/access-control hints; не vulnerability verdict

## 1. Цель и границы

Analyzer строит evidence-backed карту кандидатов идентичности и authorization context по уже импортированным HTTP requests. Он должен помочь исследователю понять:
- какие identity/session/tenant/role hints реально присутствуют в запросах;
- какие hints повторяются между сообщениями;
- где exact value equality связывает заявленный subject с user/resource reference;
- какие сведения отсутствуют, неоднозначны или не могут быть доверены.

PHASE 12 v1 не подтверждает:
- фактическую аутентификацию пользователя;
- криптографическую валидность JWT или корректность OAuth/OIDC/SAML flow;
- выданную сервером роль либо effective permissions;
- владельца ресурса;
- решение authorization engine;
- BOLA/IDOR/BFLA/BOPLA или любое другое нарушение.

Analyzer не создаёт Core `IdentityContext`, `Observation`, `Claim`, `Finding` и не меняет `ResearchCase`. Он возвращает отдельный immutable analysis result с provenance references. Материализация в Core — отдельное архитектурное решение после проверки схемы Evidence и жизненного цикла источников.

## 2. Существующая Core-модель

Используется существующая модель `IdentityContext` из `srf.core.models` как целевая концептуальная схема: user, service_account, initiating_subject, effective_subject, delegated_subject, tenant, role, session, resource_owner и jwt_claims.

Новая параллельная доменная сущность Identity не вводится. Analyzer v1 не заполняет Core IdentityContext, поскольку:
- IdentityAttribute с известным значением требует Core Evidence IDs;
- ImportResult предоставляет ProtocolMessage/Occurrence provenance, но не регистрирует Core Evidence для каждого извлечённого поля;
- извлечение claim из JWT без проверки подписи не может стать доверенным observed identity fact;
- автоматическое добавление контекстов в ResearchCase смешало бы наблюдение и интерпретацию.

## 3. Обрабатываемые источники

Анализируются только request messages из валидных HAR exchanges.

### 3.1 Authorization header

- Повторяющиеся Authorization headers сохраняют отдельные ordinal/source references.
- В output разрешены только нормализованные scheme labels из allowlist: `basic`, `bearer`, `digest`, `negotiate`, `ntlm`, `other`.
- Credential/token value никогда не копируется в output, diagnostics или repr.
- Для Bearer token выполняется ограниченное распознавание compact JWT/JWS с тремя сегментами.
- Непрозрачный token может участвовать только в exact equality correlation как credential reuse; он не идентифицирует пользователя.

### 3.2 JWT payload claims

Compact token распознаётся по трём сегментам; header должен декодироваться в JSON object с string `alg`, payload — в JSON object. JWT header/payload проверяются на duplicate keys, strict UTF-8 и resource limits. Signature encoding может проверяться структурно, но подпись не проверяется.
JWT payload декодируется локально без сетевых обращений. Подпись, issuer trust, audience, expiration, not-before, key selection и алгоритм не проверяются. Даже `alg: none` остаётся unverified. Все извлечённые claims имеют trust label `unverified_jwt_claim`.

Только top-level allowlisted claims:
- subject: `sub`, `user_id`;
- session: `sid`, `session_id`;
- tenant: `tenant_id`, `tenant`, `org_id`, `organization_id`, `workspace_id`;
- role: `role`, `roles`;
- client: `client_id`, `azp`;
- scope hint: `scope`.

Допустимые scalar values — string и integer (boolean исключён). Для `roles` допускается массив строк; каждый элемент получает собственный locator. Nested objects, неизвестные claims и произвольная рекурсия не анализируются. Raw claim values не сохраняются.

### 3.3 Identity-related request headers

Только точные allowlisted header names, сравниваемые case-insensitively:
- subject hints: `x-user-id`, `x-user`, `x-actor-id`, `x-authenticated-user`, `x-impersonated-user`;
- tenant hints: `x-tenant-id`, `x-org-id`, `x-organization-id`;
- role hints: `x-role`, `x-roles`;
- session hint: `x-session-id`;
- resource owner hint: `x-resource-owner-id`.

Значение такого header является только заявлением, наблюдавшимся в request. Само по себе оно не доказывает, что сервер доверяет этому header или использует его для authorization.

### 3.4 Query и form parameters

Из URL query и HAR `postData.params` извлекаются только параметры с точными allowlisted именами:
- subject hints: `subject`, `sub`, `actor_id`;
- user references: `user_id`, `userid`, `user`, `account_id`, `customer_id`, `member_id`;
- resource owner hint: `owner_id`;
- tenant hints: `tenant_id`, `tenant`, `org_id`, `organization_id`, `workspace_id`;
- role hints: `role`, `roles`;
- session hints: `session_id`, `sid`;
- resource reference hints: `resource_id`, `object_id`, `document_id`, `order_id`, `project_id`, `invoice_id`, `file_id`, `record_id`, `item_id`.

Generic `id` не классифицируется. Параметры, похожие на секреты (`token`, `access_token`, `refresh_token`, `api_key`, `password`, `client_secret`, `code`, `authorization` и варианты), исключаются независимо от остальных правил. Пустые values не создают identity signal. Повторяющиеся параметры не объединяются до формирования evidence.

### 3.5 Path resource candidates

Path сегмент рассматривается только как heuristic candidate, если:
- его непосредственный предыдущий сегмент — allowlisted collection name;
- значение соответствует строгому UUID или decimal integer pattern;
- URL/path parsing завершился без ошибки.

Collection groups:
- user references: `users`, `customers`, `members`;
- tenant references: `tenants`, `organizations`, `workspaces`;
- resource references: `accounts`, `orders`, `documents`, `projects`, `invoices`, `files`, `records`, `items`, `resources`.

Path candidate не означает, что сегмент действительно является primary key, объектом или защищённым ресурсом. Generic path segments, slug, UUID вне allowlisted collection и числовые версии не интерпретируются.

### 3.6 Cookies

Используются структурированные HAR request cookies. Значения не копируются. Имена `sid`, `session`, `sessionid`, `session_id`, `jsessionid`, `phpsessid`, `asp.net_sessionid`, `connect.sid`, `laravel_session` классифицируются как session credentials. `auth_token`, `access_token`, `id_token`, `jwt` — как opaque token credentials; для JWT-shaped values дополнительно извлекаются только unverified claims.

Cookie value участвует только в exact equality correlation с тем же cookie name. Имена сравниваются без учёта регистра для определения категории, но исходный name сохраняется как field metadata. Наличие cookie не доказывает действительность сессии, её владельца или принятие сервером. Response Set-Cookie не рассматривается как доказательство созданной или действующей сессии.

## 4. Exact equality и корреляция

Все сравнения выполняются в памяти по точному значению после минимальной source-specific decoding:
- JWT claim — JSON scalar;
- header — значение после удаления HTTP optional surrounding whitespace;
- query — стандартное percent/plus decoding;
- form — нормализованное HAR parameter value;
- cookie — структурированное HAR cookie value;
- path — один percent-decoded path segment.

Нельзя применять case folding, Unicode normalization, numeric/string coercion, trimming произвольных значений или fuzzy matching. Для HTTP headers удаляется только surrounding SP/HTAB (OWS); query decoding выполняется по UTF-8 strict с обычным form-style plus decoding. Тип значения входит в ключ сравнения.
- URL должен быть абсолютным HTTP/HTTPS URL и не превышать 1 MiB. Неподдерживаемый/повреждённый/oversized URL не используется для query/path extraction и исчерпывает parameter budget данного request, чтобы не обходить combined limit через form parameters. Ошибка query decoding не блокирует независимое извлечение path candidates из валидного URL.

В output raw value не сохраняется и не хэшируется. Вместо этого:
- каждый signal получает deterministic ID из case, текущего occurrence ID, message ID, source field, ordinal, semantic role и analyzer/ruleset version;
- группа exact equality содержит ссылки на два или более signal IDs;
- ID группы вычисляется от отсортированных signal IDs, а не от значения;
- группа показывает только relation `exact_value_equality`, тип значения и количество участников.

Для cookie и opaque credential comparison дополнительно ограничивается credential namespace (cookie name или authorization scheme). Эти значения не сравниваются с user/resource identifiers.

### Допустимые derived relations

Если одна exact-equality group содержит соответствующие типы сигналов, можно сформировать только следующие candidate relations:
- `subject_equals_user_reference`;
- `subject_equals_resource_reference`;
- `tenant_equals_tenant_reference`;
- `resource_owner_hint_equals_resource_reference`.

Каждая relation явно помечается `value_equality_only_not_ownership`. Это не означает, что субъект владеет ресурсом, что API использует это значение для authorization или что доступ разрешён/запрещён. Различающиеся значения также не доказывают нарушение: ID могут иметь разные пространства имён, типы, преобразования или источники.

## 5. Authentication и Authorization status

В v1:
- `authentication_status = unknown`;
- `authorization_status = unknown`;
- `effective_subject` остаётся `unknown`, если он не может быть установлен отдельным доверенным source contract;
- `resource_owner` остаётся `unknown`, если отсутствует авторитетное owner evidence.

HTTP 2xx/3xx/4xx/5xx, Authorization header, cookie, JWT payload, role claim и custom header не меняют эти статусы.

HTTP response status не включается в relation и не используется как признак authorization decision. Response-to-request pairing не требуется для extraction и выполняется только отдельным слоем, если появится надёжный protocol-specific correlation key.

## 6. Provenance и целостность входа

До анализа проверяются:
- receipt существует и совпадает с canonical receipt в ResearchCase;
- occurrence существует, соответствует exchange position и receipt blob;
- receipt имеет ReceiptOccurrenceLink на occurrence;
- каждый request ProtocolMessage совпадает с canonical Core message и связан с occurrence данного exchange;
- protocol/direction и source selector должны соответствовать HAR locator profile; selector не копируется без проверки;
- duplicate occurrence/message references не анализируются повторно.

Каждый IdentitySignal содержит:
- message ID;
- occurrence ID;
- source selector;
- source field kind;
- field/header/cookie/parameter/claim name;
- ordinal или JSON array index, если применимо;
- semantic role;
- trust label;
- value type, но не value.

Provenance mismatch выдаёт safe diagnostic и исключает соответствующее сообщение из анализа. Не допускается поиск или привязка сообщений по совпадающему URL, времени или значению поля вместо source identity.

## 7. Privacy и безопасный output

Запрещено сохранять в result/diagnostics:
- Authorization credentials и JWT compact strings;
- JWT claim values;
- cookie values;
- значения identity headers;
- query/form parameter values;
- path identifier values;
- исходные URL, query strings и body fragments.

Разрешены только allowlisted field names, source locators, message/occurrence IDs, value types, scheme labels, collection names, counters и stable diagnostic codes.

Equality group IDs не вычисляются из raw values. Это уменьшает риск dictionary recovery из result. Сам result остаётся чувствительным, поскольку раскрывает факт повторного использования и связи между запросами; его нельзя публиковать вместе с публичным репозиторием.

## 8. Bounded processing

Default limits:
- 100,000 exchanges per run;
- не более 4 normalized messages per exchange;
- URL до 1 MiB per request;
- 64 MiB total candidate value bytes per run;
- 10,000 diagnostics per run;
- 256 signals per request message;
- 100,000 signals per run;
- 16 KiB Authorization/cookie credential bytes per value;
- 4 KiB identity header/query/form value bytes per candidate;
- 2 KiB decoded JWT header bytes and 8 KiB decoded JWT payload bytes;
- 128 top-level JWT claims;
- JWT nesting depth 16 and 2,048 JSON nodes;
- 16 JWT-shaped credentials per request and 10,000 per run;
- 4,096 query/form parameters combined per request;
- 256 structured cookies per request;
- 128 path segments per request.

Exceeding a limit creates safe diagnostic, skips the affected value/message where appropriate, and changes analysis status to `partial`. Partial data is never silently treated as complete.

## 9. Result status и determinism

Result:
- `complete` — import complete, all eligible requests processed, no diagnostics/limits;
- `partial` — partial import, skipped messages, malformed/ambiguous values, provenance issues or resource limits;
- `failed` — failed import, missing receipt or receipt mismatch.

Analyzer and ruleset versions are explicit. Signal IDs and group IDs are deterministic. Ordering follows source exchange order, message position, source field order and ordinal. No timestamps, random IDs or environment-dependent values are included.

## 10. Вне объёма

Не реализуются:
- JWT signature/issuer/audience/expiry validation;
- OAuth/OIDC/SAML flow validation;
- session validity or server-side session lookup;
- identity provider trust mapping;
- role hierarchy, permission matrix or policy engine;
- resource ownership resolution;
- endpoint-specific authorization contracts;
- response body identity extraction;
- GraphQL, WebSocket, gRPC and non-HAR adapters;
- BOLA/IDOR/BFLA/BOPLA findings or vulnerability verdicts;
- active verification, network I/O, persistence/SQLite;
- Core ResearchCase mutation/materialization.

## 11. Acceptance criteria

1. Analyzer consumes immutable ImportResult and never performs network I/O.
2. Receipt, occurrence, link, canonical ProtocolMessage and source selector provenance are validated.
3. Current exchange occurrence ID is used for signals/profiles even when a canonical message is shared by multiple occurrences.
4. Only bounded request messages and explicitly allowlisted source fields are analyzed.
5. Authorization scheme may be reported; credential values never appear in output.
6. JWT claims are explicitly unverified; no authentication success is inferred.
7. Only bounded top-level allowlisted JWT claims are extracted.
8. Identity-related headers and parameters are labeled as assertions, not trusted identity.
9. Session cookie values are compared only in memory and only within same cookie-name namespace.
10. Path resource candidates require allowlisted collection plus strict UUID/integer shape.
11. Exact equality preserves type and does not apply fuzzy/case/numeric normalization.
12. Equality groups contain only signal references; raw values and value-derived hashes are absent.
13. Subject/resource equality is labeled as a candidate relation, never as ownership or BOLA.
14. Authentication and authorization status remain unknown.
15. Malformed JWT, duplicate JSON keys, invalid base64url, oversized URLs/values and resource limits fail closed.
16. Diagnostics contain no raw values, URL, body, token, cookie, unsafe selector or exception text.
17. Deterministic output is reproducible for identical input/options.
18. Synthetic positive and negative fixtures cover repeated credentials, shared-message occurrences, cross-field equality, ambiguous inputs, privacy and Provenance.
19. Existing Core, HAR adapter, HTTP Inventory and Semantic Response Analysis behavior remains unchanged.
20. Full pytest, Ruff, compileall and diff checks pass.
