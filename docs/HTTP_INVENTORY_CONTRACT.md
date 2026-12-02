# PHASE 10 — HTTP Inventory & Endpoint Analysis Contract

**Статус:** implementation contract for PHASE 10
**Дата:** 2026-12-02
**Основание:** PHASE 08 HTTP Import Contract, PHASE 09 HAR 1.2 Adapter, Core Identity v2
**Режим:** LEVEL 1 — passive offline analysis only

## 1. Цель и границы

PHASE 10 превращает уже импортированные HTTP exchanges в воспроизводимый инвентарь наблюдавшихся endpoints и HTTP operations. Анализатор не читает HAR напрямую: его вход — immutable ImportResult и normalized HTTP models.

Фаза включает:
- группировку запросов по observed origin и exact path;
- раздельный учёт HTTP method как operation;
- инвентарь имён query и HAR form parameters;
- наблюдаемые response status codes без оценки бизнес-успеха;
- ссылки на исходные ProtocolMessage, SourceRecordOccurrence и source selectors;
- локальный CLI workflow для HAR import + inventory;
- bounded processing и safe diagnostics.

Не входят: route-template inference, JSON/XML body parameter extraction, header/cookie analysis, response semantic classification, authentication/authorization correlation, vulnerability engines, persistent storage, proxy/capture, network activity и дополнительные import adapters.

## 2. Вход и выход

Python API: srf.analyzers.http_inventory.analyze_http_inventory(import_result, options=...).

Входом является результат srf.integrations.http.har.import_artifact. Анализатор не меняет ResearchCase, исходный артефакт или ImportResult.

Выход — immutable HttpInventory:
- case, source blob/receipt references и import status;
- endpoint groups и operations;
- parameter inventory;
- message-level provenance;
- response evidence;
- unattributed messages;
- diagnostics и summary.

Полные URL, headers, cookies, body и parameter values не копируются в inventory. Query/form values не сохраняются в parameter inventory. Endpoint.path сохраняет observed path точно, включая percent-encoding, регистр и trailing slash; поэтому path может содержать чувствительные сегменты и весь inventory остаётся локальным исследовательским материалом.

## 3. Endpoint и operation identity

### 3.1 Endpoint key

Endpoint определяется парой:
- canonical observed origin;
- exact observed path.

Query string и fragment не входят в endpoint key. Разные query strings одного origin/path относятся к одному endpoint. Path остаётся case-sensitive и не подвергается декодированию или route-template inference.

Origin canonicalization:
- scheme переводится в lowercase; поддерживаются только http и https;
- hostname приводится к lowercase IDNA ASCII; IPv6 приводится к compressed form;
- завершающая DNS-точка удаляется;
- default ports 80 для HTTP и 443 для HTTPS опускаются;
- non-default port сохраняется;
- userinfo не включается в origin; его наличие вызывает safe diagnostic;
- пустой path представляется как /;
- fragment исключается;
- path не сортируется, не декодируется, не схлопывает . / .. и не удаляет trailing slash.

URL без абсолютного HTTP(S) origin, с некорректным host/port или control characters не группируется и становится unattributed message с diagnostic. URL с userinfo может быть сгруппирован по host, но inventory не содержит username/password.

### 3.2 Operation key

Operation определяется парой:
- endpoint ID;
- observed HTTP method.

HTTP method сохраняется в исходном регистре и не нормализуется. Допускаются только HTTP token characters. Отсутствующий или некорректный method создаёт operation с method = null и diagnostic; он не подменяется предположением GET.

Endpoint ID и operation ID — deterministic case-scoped hashes на основе srf.core.models.identity. Они не зависят от порядка обработки и response status. Изменение алгоритма canonicalization требует новой версии identity namespace.

### 3.3 Conservative grouping

Автоматическое объединение динамических сегментов запрещено в PHASE 10. Например, /users/123 и /users/456 остаются разными observed paths. Анализатор не пытается угадать, является ли сегмент ID, slug, version, tenant или частью статического маршрута. Route templates и confidence-based path clustering могут рассматриваться в отдельной фазе с отдельными evidence и тестами.

## 4. Parameter inventory

Поддерживаются только два источника:
- query parameter names из query части observed request URL;
- имена из HAR request.postData.params.

Для каждого имени сохраняются location (query / form), число вхождений, число request messages и evidence каждого вхождения (message ID, occurrence ID, selector, field и ordinal). Повторяющиеся имена и порядок их наблюдения не теряются. Перед включением имени в output применяется safe-name policy: небезопасные, token-like, IP-like и длинные numeric names заменяются на нейтральное имя `field`; исходное имя не копируется.

Parameter values, file contents и комментарии не включаются в inventory. Query names декодируются стандартным URL form parser; query values разбираются только для разделения пар и немедленно отбрасываются. Form names берутся из уже нормализованного post_data_params.

Не входят:
- JSON/XML body keys и nested paths;
- path-segment inference;
- headers и cookie names;
- значения параметров, файлы и содержимое тела.

Query string не является частью endpoint identity. Параметры, обнаруженные в URL, атрибутируются selector исходного request message и ordinal в query string. Form параметры атрибутируются postData.params и исходному HAR ordinal.

## 5. Response evidence и пределы интерпретации

Request и response связываются только внутри одного NormalizedExchange, который явно образован source adapter. Между разными exchanges никакой корреляции по URL, времени, IP, статусу или сходству body нет.

Если в exchange ровно один request, его response messages могут быть связаны с этим request. Если requests несколько и response pairing неоднозначен, response messages остаются unattributed, а analyzer выдаёт diagnostic. Response без request также остаётся unattributed.

Inventory может показывать response count и распределение наблюдавшихся HTTP status codes. Он не выводит:
- успешность бизнес-операции;
- успешность аутентификации или авторизации;
- факт изменения серверного состояния;
- отсутствие уязвимости;
- подтверждённую redirect chain.

HTTP 2xx/3xx/4xx/5xx — только observed transport/application response metadata. Например, HTTP 200 не означает бизнес-успех.

## 6. Provenance

Каждая операция сохраняет evidence по каждому request:
- source position;
- occurrence должна быть связана с текущим ArtifactReceipt через ReceiptOccurrenceLink;
- Core ProtocolMessage.id;
- SourceRecordOccurrence.id;
- source selector, проверенный по HAR locator profile `/log/entries/{position}/{direction}`;
- response message IDs и observed statuses, если pairing однозначен.

Каждый parameter evidence ссылается на тот же request message и указывает field/ordinal. Analyzer не создаёт Core Observation, Claim, Evidence или Finding: он формирует технический inventory, а Core entities для аналитических утверждений остаются отдельным шагом.

## 7. Partial results и diagnostics

Inventory status:
- complete — input import complete и inventory обработан без analyzer diagnostics;
- partial — input import partial либо analyzer обнаружил невалидные/неатрибутируемые данные или применил limit;
- failed — input import failed; endpoint groups не строятся.

Diagnostics содержат только stable/allowlisted code, stage, non-negative position/slot, message ID и severity. Importer diagnostic code/stage проходят fixed allowlist; сырые URL, query values, form values, headers, cookies, body, selectors и exception text в diagnostics не включаются. Diagnostics deduplicated и ограничены общим cap.

Bounded defaults:
- не более 100,000 exchanges;
- не более 4 normalized messages на exchange;
- не более 1 MiB URL на request;
- не более 10,000 diagnostics;
- не более 256 combined query/form parameter names на request;
- не более 100,000 parameter evidence occurrences на весь inventory.

При достижении лимита анализатор явно выдаёт diagnostic и отмечает результат partial. Он не делает вид, что inventory полный.

## 8. CLI workflow

Команда:

    python -m srf http inventory <local-har-path> [--case-id CASE_ID]

Эквивалентная установленная команда:

    srf http inventory <local-har-path> [--case-id CASE_ID]

CLI:
1. открывает только локальный файл в binary mode; UNC paths и Windows remote-mapped drives отклоняются;
2. вызывает существующий HAR 1.2 importer;
3. вызывает HTTP inventory analyzer;
4. печатает только JSON inventory в stdout;
5. не сохраняет копию HAR или отдельную базу;
6. не выполняет network/DNS/proxy действия.

Exit codes:
- 0 — complete;
- 1 — partial, usable inventory returned;
- 2 — failed/input error.

По умолчанию CLI не печатает URL, body, cookie values, query values, form values или абсолютный source path. Endpoint.path остаётся точным observed path и может содержать чувствительные сегменты; stdout следует считать чувствительным локальным результатом.

## 9. Acceptance criteria

1. Один origin/path с разными query strings образует один endpoint.
2. Разные methods одного endpoint образуют отдельные operations.
3. HTTP method сохраняет регистр; unknown method не превращается в GET.
4. Default ports и hostname case canonicalize предсказуемо; non-default ports различаются.
5. Empty path становится /; trailing slash и path case сохраняются.
6. Разные path values не объединяются автоматически.
7. Query и form parameter names учитываются с повторениями и provenance; values отсутствуют в inventory JSON.
8. Response statuses учитываются только при однозначном pairing внутри exchange.
9. Response-only и ambiguous messages не теряются и не приписываются произвольной операции.
10. HTTP status не получает success/failure business label.
11. Повторный запуск на том же ImportResult даёт одинаковые IDs и упорядоченный output.
12. Import failed propagates as failed inventory; partial import остаётся partial.
13. Resource limits дают явные diagnostics.
14. CLI принимает только локальный path, выводит JSON и возвращает определённый exit code.
15. Synthetic tests подтверждают отсутствие сетевых операций и утечек parameter values в inventory/diagnostics.
16. Полный pytest и Ruff проходят; Core identity models не меняются.

## 10. Вне объёма и следующие решения

В этой фазе не меняются Core models/validation и HAR adapter contract. Query names извлекаются из observed URL; отдельное сохранение HAR request.queryString как независимого structured view остаётся открытым улучшением, если появятся реальные exporter fixtures с расхождением между URL и structured array.

Path template inference, JSON body keys, response semantics, endpoint clustering across cases, persistence, дополнительных adapters и vulnerability detection требуют отдельных контрактов и тестов.
