# PHASE 10 — HTTP Inventory & Endpoint Analysis

**Дата:** 2026-12-02
**Статус:** реализовано, проверено и опубликовано в GitHub; integration commit `39ff8170a8369f0fe633adf18ef529dd51a9b563`, remote `main` SHA `6531f26e284502a260fdf2bc17019b19f50c0a32`.
**Baseline:** 97ffd48ab931a863397534d6a92fb8100e333f69.
**Runtime:** Python 3.12.6 x64.

## 1. Цель и архитектурная граница

PHASE 10 добавляет passive offline inventory поверх normalized HTTP models PHASE 09. Анализатор принимает ImportResult и не читает HAR JSON напрямую. Core models, Core Identity v2 и HAR adapter contract не менялись.

Реализация:
- src/srf/analyzers/http_inventory.py
- src/srf/analyzers/__init__.py
- CLI в src/srf/cli.py
- contract: docs/HTTP_INVENTORY_CONTRACT.md

## 2. Endpoint и operation grouping

Endpoint key — canonical origin + exact observed path. Query string и fragment не входят в endpoint identity. Canonicalization:
- scheme и hostname lowercase;
- hostname IDNA ASCII; IPv6 compressed;
- завершающая DNS-точка удаляется;
- default ports 80/443 опускаются, non-default port сохраняется;
- userinfo не попадает в inventory origin;
- empty path становится /;
- path сохраняется exact: case, percent-encoding и trailing slash не меняются.

Operation key — endpoint ID + observed HTTP method. Метод сохраняется в исходном регистре и проверяется как HTTP token. Отсутствующий/невалидный method остаётся null с diagnostic, а не превращается в GET.

Endpoint/operation/parameter IDs — deterministic case-scoped hashes на основе Core identity helper. Порядок вывода следует первому появлению в исходных exchanges.

## 3. Conservative path policy

Route-template inference намеренно отсутствует. Например, /users/123 и /users/456 — разные observed endpoints. Анализатор не предполагает, что path segment является ID, slug, tenant, version или static route.

Endpoint.path сохраняется exact и может содержать чувствительные сегменты. Inventory — локальный исследовательский материал; не публиковать его без отдельной redaction policy.

## 4. Parameter inventory

Поддерживаются:
- query parameter names из URL query;
- form parameter names из NormalizedMessage.post_data_params (HAR request.postData.params).

Повторяющиеся имена и ordinal сохраняются. Для каждого occurrence есть message ID, occurrence ID, selector, source field и ordinal. Parameter values, file contents и комментарии не включаются в inventory.

Не реализовано:
- независимое structured view HAR request.queryString;
- JSON/XML body key extraction;
- path parameter inference;
- headers/cookie parameter inventory.

## 5. Response evidence и интерпретация

Response status counts и message-level response evidence сохраняются только как наблюдаемые значения. HTTP status не превращается в business-success/failure, auth success, authorization decision или security verdict.

Response связывается с request только внутри того же NormalizedExchange. Если requests несколько и response pairing неоднозначен, response остаётся unattributed. Response-only messages также сохраняются как unattributed. Между exchanges нет корреляции по URL, времени, IP или body similarity.

## 6. Provenance и integrity

Для каждого exchange проверяется, что:
- текущий ArtifactReceipt существует в ResearchCase;
- SourceRecordOccurrence связан с текущим receipt через ReceiptOccurrenceLink, принадлежит тому же ArtifactBlob и его position совпадает с exchange.position;
- NormalizedMessage.core совпадает с canonical ProtocolMessage в ResearchCase;
- message occurrence references содержат exchange occurrence.

Несоответствующие сообщения не превращаются в endpoint evidence; выдаётся safe diagnostic. Анализатор не создаёт Core Observation, Claim, Evidence или Finding.

## 7. CLI

Команда:

    python -m srf http inventory <local-har-path> [--case-id CASE_ID]

Печатает JSON inventory в stdout. Абсолютный source path, URL query values, form values, headers, cookies и body в inventory не копируются. Endpoint path сохраняется exact и может содержать sensitive segments.

Exit codes:
- 0 — complete;
- 1 — partial;
- 2 — failed/input error.

CLI открывает локальный binary file и вызывает существующий HAR importer; UNC paths и Windows remote-mapped drives отклоняются. URL input, DNS, proxy, target application, network requests и redirect following отсутствуют. Persistent output/database не создаются.

## 8. Resource limits

- max_exchanges: 100,000;
- max_parameters_per_message: 256;
- max_parameter_occurrences: 100,000.

Достижение limits отражается в diagnostics и переводит результат в partial. Import failed propagates to failed inventory; import partial остаётся partial.

## 9. Проверки

- Полный pytest: **73 passed**.
- Ruff: **All checks passed**.
- compileall: passed.
- CLI help проверен.
- CLI smoke test на synthetic HAR: 4 exchanges, 4 requests, 4 responses, 3 endpoints, 3 operations, 0 unattributed; status complete.
- Synthetic tests покрывают canonical origin, default/non-default ports, IDNA, exact path behavior, methods, repeated query/form names, value secrecy, response status evidence, userinfo omission, invalid URLs, missing method, response-only exchange, ambiguous pairing, Core message/receipt provenance mismatch, resource limits, deterministic output и CLI exit codes.
- Network operations в CLI test блокируются monkeypatch для socket/socket.getaddrinfo.

## 10. Ограничения и следующий этап

Реальные HAR exports из Chrome/Firefox/Edge не проверялись. Query names извлекаются из URL; HAR queryString пока не сохраняется отдельно. Exact path grouping намеренно не пытается объединять динамические segments. Inventory не интерпретирует response bodies и не анализирует JSON keys.

Следующий этап — PHASE 11 Semantic Response Analysis: раздельная модель HTTP transport status, application status и business operation status с evidence, alternative explanations и uncertainty. Не трактовать HTTP 200 как бизнес-успех.

PHASE 10 включена в integration commit `39ff8170a8369f0fe633adf18ef529dd51a9b563` вместе с PHASE 11–13; публикация выполняется обычным push после финальной сверки.
