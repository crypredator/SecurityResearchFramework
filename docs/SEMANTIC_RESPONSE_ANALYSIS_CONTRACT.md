# PHASE 11 — Semantic Response Analysis Contract

**Статус:** проектный контракт для offline analyzer v1
**Вход:** immutable `ImportResult` из HAR 1.2 adapter
**Граница:** LEVEL 1 — Passive Analysis; никаких сетевых действий

## 1. Цель и архитектурное разделение

Analyzer извлекает ограниченный набор явно наблюдаемых application-level response signals из уже импортированных HTTP responses. Он не подтверждает выполнение бизнес-операции и не устанавливает уязвимость.

Три слоя независимы:

1. **HTTP Transport Observation** — фактически сохранённый HTTP status, status class, redirect metadata и доступность response body. Это сведения о наблюдаемом HTTP exchange, а не оценка бизнес-результата.
2. **Application Signal Assessment** — ограниченная интерпретация явно распознанных JSON fields. Она сообщает, какие сигналы присутствуют в response representation, не утверждая, что поле имеет универсальную семантику.
3. **Business Operation Status** — в v1 всегда `unknown`, если отсутствует отдельный проверенный business contract. Даже `success: true`, `ok: true` или HTTP 2xx не доказывают, что требуемое изменение состояния произошло.

Analyzer является отдельным модулем `srf.analyzers.semantic_response`. Он принимает `ImportResult`, не зависит от CLI, не меняет Core, HAR adapter, HTTP Inventory и не создаёт Observation, Claim, Finding или vulnerability verdict.

## 2. Входные данные и Provenance

Используются только существующие поля:
- `ImportResult.status`, `case`, `receipt`, `exchanges`, `diagnostics`;
- `NormalizedExchange.position`, `occurrence_id`, `messages`;
- `NormalizedMessage.core`, `selector`, `status`, `redirect_url`, `headers`, `body`;
- `Body.state`, `text`, `decoded`, `mime_type`, `declared_size`, `limit_reason`.

Перед анализом проверяется:
- receipt присутствует и совпадает с canonical receipt в ResearchCase;
- occurrence exchange существует, имеет ожидаемую position/blob и связан с текущим receipt;
- каждый response ProtocolMessage совпадает с canonical Core message и ссылается на occurrence данного exchange;
- protocol/direction и source selector должны соответствовать HTTP HAR locator profile; selector не копируется без проверки.

Нарушение Provenance не превращается в анализируемый response. Оно выдаёт safe diagnostic. Response request linkage добавляется только при ровно одном валидном request и не более чем одном response в том же exchange. Ноль или несколько requests/responses не позволяют угадывать пару.

## 3. HTTP Transport Observation

Для каждого валидного response сохраняются:
- точный observed status code либо `unknown`;
- status class `1xx`, `2xx`, `3xx`, `4xx`, `5xx` либо `unknown`;
- HTTP version только из короткого allowlist (`HTTP/0.9`, `HTTP/1.0`, `HTTP/1.1`, `HTTP/2`, `HTTP/2.0`, `HTTP/3`); неизвестные строки не копируются;
- response message ID, occurrence ID и source selector;
- redirect metadata presence boolean;
- количество Location headers и redirect conflict boolean; значения redirectURL/Location никогда не копируются в output/diagnostics, поскольку URL могут содержать credentials/PII.

Никакой status class не называется business success/failure. HTTP 200 и любой другой 2xx означают только наблюдавшийся код ответа. Analyzer не следует redirects и не соединяет соседние HAR entries в redirect chain. Наличие 3xx, `redirectURL` или `Location` не доказывает, что клиент перешёл по адресу. Несовпадающие redirect metadata сохраняются как conflict diagnostic, без выбора одного значения.

## 4. JSON body eligibility и parsing

JSON parsing разрешён только при наличии JSON media type в response `Content-Type` header или `Body.mime_type`:
- `application/json`;
- media type с суффиксом `+json`.

Media types сравниваются без учёта регистра и без параметров после semicolon. Повторяющиеся Content-Type сохраняются. Если источники явно противоречат друг другу (JSON и non-JSON) или дают несколько различных media types, parsing пропускается с diagnostic. Charset declarations также сравниваются: разрешены только UTF-8/UTF-8-SIG; conflicting или unknown charset дают partial/unassessed outcome. Content sniffing без заявленного JSON media type в v1 не выполняется.

Body может анализироваться только если state равен `present` или `empty`:
- при наличии `decoded` используются эти байты;
- иначе `text` кодируется в UTF-8;
- отсутствие обоих представлений означает unavailable;
- `omitted`, `unavailable`, `truncated` и `parse_error` не разбираются как JSON.

Частично усечённый JSON никогда не используется для классификации. Декодирование строгое UTF-8; неизвестная кодировка не угадывается. Duplicate object keys и не-JSON constants (NaN/Infinity) отклоняются. Ошибки parser не раскрывают body, значения полей или exception text.

Bounded defaults:
- не более 100,000 exchanges;
- не более 4 normalized messages на exchange;
- не более 10,000 diagnostics;
- не более 1 MiB JSON bytes на response;
- не более 16 MiB JSON bytes суммарно на run;
- не более 64 уровней вложенности;
- не более 20,000 JSON nodes на response;
- не более 128 signal evidence records на response;
- не более 100,000 signal evidence records на весь run.

При достижении лимита анализируется только разрешённый объём либо response остаётся unassessed; итоговый статус становится `partial`. Никакие лимиты не позволяют классифицировать неполный JSON.

## 5. Application signal extraction v1

В v1 рассматриваются только точные top-level JSON object keys. Рекурсивный поиск по вложенным объектам/массивам запрещён: одинаковое имя в metadata, nested resource или error detail может иметь другую семантику.

Распознаваемые поля:
- `error` и `errors`: непустая string, непустой object/array или boolean `true` дают explicit error indicator. Null, пустая строка, пустой object/array и boolean `false` не дают error indicator. Числовые значения считаются ambiguous и не интерпретируются.
- `success` и `ok`: только JSON boolean распознаётся как explicit application flag. `false` — negative flag; `true` — positive flag. Любой другой type даёт ambiguous-type diagnostic.

Имена полей регистрозависимы. Поля `status`, `code`, `message`, `detail`, `result`, `data` и любые vendor-specific поля не классифицируются в v1: они слишком контекстны без API contract. Их значения не копируются в output.

Application assessment:
- `explicit_failure_signal` — присутствует только распознанный negative signal (error/errors или success/ok=false);
- `explicit_success_flag` — присутствует success/ok=true и нет распознанного negative signal;
- `conflicting_signals` — одновременно присутствуют positive и negative signals;
- `no_recognized_signal` — JSON object разобран, но распознанных signals нет;
- `unknown` — body отсутствует/недоступно, media type не подтверждён, parsing невозможен или response не удалось безопасно атрибутировать.

`explicit_success_flag` означает только наличие явного boolean flag в JSON. Это не доказательство завершения бизнес-операции, сохранения данных, выполнения side effect или отсутствия ошибки в последующих асинхронных шагах.

## 6. Business Operation Status

В v1 значение всегда `unknown`. Причина: analyzer не знает endpoint-specific contract, expected state transition, idempotency semantics, asynchronous workflow, transaction boundary или authoritative read-back.

Даже явные `success: true` и `error: ...` остаются application-level signals. Будущий отдельный contract может описать конкретные поля/значения для конкретной операции, но такой contract должен иметь версию, scope, positive/negative evidence, альтернативные объяснения и тестовые fixtures. Универсальная эвристика по имени поля запрещена.

## 7. Evidence, confidence и alternatives

Каждый распознанный signal evidence содержит:
- response message ID и occurrence ID;
- source selector;
- JSON Pointer до поля;
- точное имя распознанного field;
- signal kind;
- observed JSON value type и безопасную форму значения (boolean либо empty/non-empty; raw value не сохраняется).

Raw body, raw field values, cookies, headers values и query/form values не попадают в semantic output и diagnostics. Redirect target может содержать секреты; он не копируется в diagnostic text.

Confidence — качественная оценка точности совпадения с правилом, а не вероятность бизнес-успеха:
- `high` — поле и тип точно соответствуют allowlisted rule;
- `medium` — распознанный generic error indicator без endpoint-specific semantics;
- `not_assessed` — недостаточно доступных данных или parsing не выполнялся.

Для сигналов фиксируются alternative explanation codes, например:
- `application_flag_not_business_outcome`;
- `error_field_may_describe_nested_or_prior_event`;
- `response_may_be_generated_by_intermediary`;
- `response_may_be_cached`;
- `redirect_target_not_followed`;
- `body_visibility_limited`.

Alternatives — возможные ограничения интерпретации, а не утверждения, что intermediary/cache действительно присутствовал.

## 8. Result status и diagnostics

Result status:
- `complete` — import complete, все допустимые responses обработаны без пропусков и diagnostics;
- `partial` — import partial, применён limit, response пропущен, parsing/metadata неоднозначны, charset unsupported/conflicting или обнаружена ошибка Provenance;
- `failed` — import failed либо отсутствует/не совпадает receipt, поэтому анализ безопасно не выполняется.

Diagnostics содержат только stable/allowlisted code, stage, exchange position, message ID, severity и безопасные counters. Importer diagnostic code/stage пропускаются через allowlist. Запрещены raw JSON, untrusted selectors, URLs, exception messages и body excerpts.

## 9. Determinism и reproducibility

- Analyzer version фиксируется в output.
- Response assessment ID детерминирован от analyzer namespace/version, текущего occurrence ID, response message ID и rule-set version.
- Evidence ordering follows a fixed rule order: error, errors, success, ok. It is independent of JSON object key order.
- Повторный запуск с тем же ImportResult/options даёт идентичный JSON output.
- Timestamp, random IDs и environment-dependent metadata в результате отсутствуют.

## 10. Вне объёма

Не реализуются:
- endpoint-specific business contracts;
- подтверждение DB/state change или side effects;
- async job/polling correlation;
- WAF/CDN/cache fingerprinting или origin attribution;
- redirect following/chain reconstruction;
- XML, GraphQL error envelope, gRPC status, multipart semantic parsing;
- nested/vendor-specific JSON heuristics;
- vulnerability findings, active verification, network I/O, persistence/SQLite.

## 11. Acceptance criteria

1. HTTP 200/2xx не превращается в business success.
2. `success: true` даёт только explicit application flag; business status остаётся unknown.
3. `success: false`, `error` и `errors` дают только ограниченные application-level signals.
4. Conflicting positive/negative signals сохраняются как conflict.
5. Unknown keys и ambiguous types не интерпретируются.
6. Duplicate JSON keys, malformed JSON, invalid UTF-8, NaN/Infinity отклоняются безопасно.
7. Missing/omitted/unavailable/truncated body не классифицируется.
8. Redirect metadata фиксируется без follow-up и без вывода об origin.
9. Provenance проверяется по receipt, occurrence, canonical ProtocolMessage и validated source selector.
10. Raw body/field values/secrets не попадают в output или diagnostics.
11. Resource limits дают partial/unassessed outcome, а не ложный вывод.
12. Import partial/failed корректно переносится в analyzer result.
13. Повторный анализ детерминирован.
14. Synthetic tests подтверждают offline execution, charset handling, selector/diagnostic sanitization и occurrence attribution; Core и HAR adapter не меняются.
15. Полный pytest, Ruff, compileall и diff checks проходят.
