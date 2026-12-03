# PHASE 14.1 — Stateful Observation

**Дата:** 2026-12-03
**Статус:** реализована, независимо проверена и принята к публикации
**Baseline:** `272835e702367f15e5c0f905e3a50938c054bc02` (`main`)
**Runtime:** Python 3.12.6 x64
**Вход:** один immutable локальный HAR `ImportResult`
**Network I/O:** отсутствует

## 1. Публичный API

Модуль: `src/srf/analyzers/business_logic.py`

```python
analyze_business_logic(
    import_result,
    options=None,
    profile=None,
) -> BusinessLogicAnalysis
```

API и основные типы экспортированы через `srf.analyzers`. Analyzer не мутирует Core ResearchCase и не изменяет ImportResult.

## 2. Реализованные модели

- `BusinessLogicOptions` — bounded analysis limits.
- `LifecycleProfile` — versioned custom vocabulary.
- `ObservedExchangeEvent` — exchange provenance и временные hints.
- `OperationIntentCandidate` — intent по request method.
- `ResourceIdentityCandidate` — typed identity candidate с inputs/provenance.
- `RequestedStateHint` — request input/intent.
- `ObservedStateField` — response-reported field.
- `StateSnapshot` — response-only partial snapshot.
- `StateTransitionCandidate` — exporter-interval ordering hypothesis.
- `BusinessDiagnostic`, `Summary`, `BusinessLogicAnalysis` — safe diagnostics и агрегированные результаты.

## 3. Identity и Provenance

- Resource identity строится независимо от наличия state fields.
- Для grouping учитываются origin, collection, exact typed identifier и tenant context.
- Строковое значение и numeric значение не приводятся к общему типу.
- Разные origins/collections/known tenants не объединяются.
- Unknown tenant не считается совпадающим с известным и не объединяется автоматически.
- При конфликте path ID и JSON identifier ресурс не формируется.
- `ResourceIdentityCandidate.inputs` ссылается на request URL и каждый использованный response identifier/tenant field через occurrence ID, canonical message ID и source selector.
- Для shared ProtocolMessage используется occurrence текущего exchange.
- IDs строятся из versioned namespace и source references, а не из raw resource values.

## 4. State и temporal semantics

- Request fields создают только `RequestedStateHint`.
- Response fields создают `ObservedStateField`.
- `StateSnapshot` строится только по response, всегда имеет `completeness="partial"` и `consistency="unknown"`.
- HTTP status не превращается в business-success label.
- Transition candidate требует двух совместимых typed observations и неперекрывающихся exporter intervals.
- Timestamp должен иметь explicit offset и fractional precision; duration и conservative rounding margin участвуют в проверке.
- Basis: `exporter_interval_ordering_candidate`. Это не доказательство server order, backend commit или causality.

## 5. LifecycleProfile и Sensitive Field Guard

Custom profile ограничен 48 элементами на vocabulary и 40 символами на имя. Поддерживаются custom collections, resource fields, state fields, tenant fields и safe labels для top-level JSON. Endpoint mappings и query/form mappings пока не реализованы.

В ходе независимого Review выявлено, что исходный broad regex одновременно пропускал некоторые финансовые поля и блокировал обычные business names по совпадению подстрок. Guard заменён на exact normalized denylist, основанный на PHASE 13:
- `_SECRET_FIELDS`;
- `_PII_FIELDS`;
- `_FINANCIAL_FIELDS`.

Дополнительно запрещены explicit aliases: `account_number`, `account_no`, `card_no`, `cc_number`, `credit_card_number`, `payment_card_number`, `ip_address`, `jwt`, `signature`, `username`, `user_name`, `bearer`.

Нормализация учитывает case, underscore, hyphen и camelCase. Guard действует для `resource_fields`, `state_fields`, `tenant_fields`; тот же vocabulary validator применяется к остальным profile vocabularies. Обычные business fields (например, `shipment_id`, `warehouse_id`, `shipping_state`, `order_reference`) остаются допустимыми.

PHASE 13 не изменялась. Отдельный synthetic regression test подтверждает, что Sensitive Data Analyzer продолжает выдавать financial-data evidence, тогда как raw test value и sensitive field name не попадают в BusinessLogicAnalysis.

## 6. Resource limits

| Измерение | Default | Hard maximum |
|---|---:|---:|
| Exchanges | 1,000 | 10,000 |
| URL bytes | 4,096 | 32,768 |
| JSON bytes per message | 65,536 | 1,048,576 |
| Total JSON byte budget | 1,048,576 | 16,777,216 |
| JSON depth | 16 | 64 |
| JSON nodes | 2,048 | 16,384 |
| State fields | 4,096 | 65,536 |
| Comparisons | 4,096 | 65,536 |
| Diagnostics | 100 | 1,024 |

При превышении лимита analyzer возвращает partial result и safe diagnostic; неограниченный all-pairs comparison не используется.

## 7. Проверки

- `tests/test_business_logic.py`: **349 passed**.
- Полный `pytest -q`: **558 passed**.
- `ruff check` для изменённых Python paths: All checks passed.
- `ruff format --check` для трёх изменённых Python files: 3 files already formatted.
- `compileall -q src tests`: passed.
- Проверены все field names из PHASE 13 classification sets во всех mapping roles, explicit aliases, case/separator/camelCase variants и разрешённые business fields.
- Проверена независимость PHASE 13 Sensitive Data detection и отсутствие raw financial test value в BusinessLogicAnalysis.
- Synthetic offline tests включают blocked socket/DNS path; никаких target requests не выполняется.

## 8. Изменённые и добавленные файлы

- `src/srf/analyzers/business_logic.py` — новый analyzer и privacy guard.
- `src/srf/analyzers/__init__.py` — публичный API exports.
- `tests/test_business_logic.py` — synthetic regression/negative/positive/profile/privacy tests.
- `docs/BUSINESS_LOGIC_STATEFUL_ANALYSIS_CONTRACT.md` — утверждённый контракт.
- `docs/reports/PHASE_14_BUSINESS_LOGIC_ARCHITECTURE.md` — архитектурный отчёт.
- `docs/reports/PHASE_14_1_STATEFUL_OBSERVATION.md` — отчёт реализации.
- Обновлены `README.md`, `CHANGELOG.md`, `docs/DEVELOPMENT_LOG.md`, `docs/PROJECT_STATUS.md`, `docs/HANDOFF.md`, `docs/ROADMAP.md`.

## 9. Известные ограничения

- Обрабатывается один HAR ImportResult; другие adapters не добавлялись.
- JSON field mapping ограничен top-level object; nested JSON traversal для custom profiles не реализован.
- Custom endpoint mappings, query/form mappings и multi-step workflow graph отложены.
- Transition — только exporter-interval candidate; clock skew относительно backend неизвестен.
- Не реализованы business invariants, idempotency verdicts, Race Condition/TOCTOU detection и confirmed vulnerability findings.
- Не добавлялись CLI workflow, SQLite, persistent storage или active verification.
- Нагрузочный benchmark и реальные browser exports не проводились.

## 10. Независимый Review

Независимый review обнаружил и устранил Sensitive Field Guard gap: первоначальная substring regex не блокировала весь набор financial/PII names из PHASE 13 и создавала избыточные false positives для обычных business fields. После замены на normalized denylist и добавления параметризованных tests полный regression suite прошёл: **558 passed**. PHASE 13, Core и HAR adapter остались без изменений.
