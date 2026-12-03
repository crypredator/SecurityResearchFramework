# PHASE 14 — Business Logic & Stateful Analysis Architecture

**Дата:** 2026-12-03
**Статус:** архитектурный контракт утверждён; PHASE 14.1 реализована и прошла локальную независимую приёмку
**Baseline:** `272835e702367f15e5c0f905e3a50938c054bc02` (`main`)
**Уровни:** LEVEL 1 — Passive Analysis; LEVEL 2 — Offline Correlation
**Вход MVP:** immutable HAR `ImportResult`
**Network I/O:** запрещён

## 1. Назначение

PHASE 14 вводит отдельный слой offline Business Logic & Stateful Analysis поверх уже импортированных HTTP exchanges. Задача — выделять наблюдаемые операции, resource identity candidates, входные state hints, значения, сообщённые ответами, частичные snapshots и осторожные кандидаты изменения состояния.

Analyzer не подменяет proxy/scanner, не выполняет запросы к target, не устанавливает фактическое состояние backend и не создаёт подтверждённые vulnerability verdicts.

## 2. Архитектурные инварианты

- **Observed fact ≠ interpretation.** Исходное HTTP-событие, derived relation, hypothesis, vulnerability candidate и confirmed vulnerability — разные уровни.
- **Request ≠ applied state.** `RequestedStateHint` отражает input/intent клиента.
- **Response ≠ authoritative backend state.** `ObservedStateField` фиксирует только значение, сообщённое HTTP response.
- **HTTP 200 ≠ business success.** Business result остаётся `unknown` без endpoint-specific contract и независимого evidence.
- **Resource ID ≠ ownership.** Совпадение ID не подтверждает владельца или authorization decision.
- **HAR position ≠ causality.** Source order не заменяет temporal evidence.
- **Unknown ≠ False.** Missing, unavailable, truncated, malformed, ambiguous и conflicting inputs сохраняют собственную неопределённость.
- **No network.** PHASE 14.1 принимает локальный `ImportResult`; replay, DNS, sockets и active verification отсутствуют.

## 3. Модель анализа

PHASE 14.1 вводит:
- `ObservedExchangeEvent` — проверенная запись HAR exchange с receipt/blob/occurrence/message references;
- `OperationIntentCandidate` — осторожная классификация по request method;
- `ResourceIdentityCandidate` — resource reference с origin/collection/tenant context и provenance всех использованных inputs;
- `RequestedStateHint` — request body field, не являющийся подтверждением применения;
- `ObservedStateField` — response body field с безопасным отображением;
- `StateSnapshot` — всегда partial, строится только по response и при наличии resource context;
- `StateTransitionCandidate` — гипотеза о различии двух совместимых observed fields при достаточном temporal evidence.

Идентификация ресурса не зависит от наличия state fields. Resource namespaces не сливаются только по совпадению идентификатора. Unknown tenant не трактуется как совпадающий с известным tenant.

## 4. Время и причинность

Timestamp и duration HAR — exporter metadata, а не server commit timestamps. Строгий candidate допускается только при timestamp с offset и известной fractional precision, доступной duration и неперекрывающихся интервалах с conservative rounding margin. Basis называется `exporter_interval_ordering_candidate`.

Это не доказывает:
- реальный порядок выполнения на backend;
- момент commit;
- причинную связь request и response state;
- отсутствие cache, промежуточного события или другого writer.

При недостаточной точности/неполноте сохраняется отсутствие transition candidate.

## 5. Privacy и Detection Quality

PHASE 14 не ослабляет PHASE 13. Sensitive values не становятся resource identifiers, tenant mappings или state values. PHASE 13 остаётся независимым источником secret/PII/financial-data detection.

`LifecycleProfile` запрещает PHASE 13 `_SECRET_FIELDS`, `_PII_FIELDS`, `_FINANCIAL_FIELDS` и explicit sensitive aliases после нормализации регистра и разделителей. Guard действует в `resource_fields`, `state_fields` и `tenant_fields`. Raw values не сохраняются в analyzer output, diagnostics или deterministic IDs.

Detection accuracy оценивается на labelled datasets с отдельными TP/FP/FN/TN, Precision, Recall и False Positive Rate. До проведения сопоставимого benchmark нельзя заявлять превосходство над ZAP или другими scanners.

## 6. Разделение дальнейших работ

| Подфаза | Содержание | Состояние |
|---|---|---|
| PHASE 14.1 | Stateful Observation: events, resource identity, request/response fields, partial snapshots, temporal transition candidates | Реализована |
| PHASE 14.2 | Workflow Correlation: explicit operation/correlation IDs, async polling, dependency graph | Требует отдельного контракта |
| PHASE 14.3 | Advanced Stateful Security Candidates: idempotency, potential Race Condition/TOCTOU, profile-defined invariants | Требует отдельного контракта |

14.2 и 14.3 не начинаются автоматически после 14.1.

## 7. Ограничения утверждённого контракта

- MVP работает с одним локальным HAR `ImportResult`.
- JSON field extraction ограничен поддерживаемыми top-level objects.
- Custom endpoint mappings и query/form field mappings не входят в 14.1.
- Workflow graph, business invariant verdicts, idempotency verdicts, Race Condition/TOCTOU detection не реализованы.
- SQLite, persistent storage, CLI workflow и UI не вводятся.
- Реальные browser exports не проверялись.

## 8. Реализация и приёмка

Реализация PHASE 14.1 и результаты независимой проверки зафиксированы в `docs/reports/PHASE_14_1_STATEFUL_OBSERVATION.md`. Полный локальный regression suite после privacy hardening: **558 passed** на Python 3.12.6; Ruff check/format и compileall прошли.
