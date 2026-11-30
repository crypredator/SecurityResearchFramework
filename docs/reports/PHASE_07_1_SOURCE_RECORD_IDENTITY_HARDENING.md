# PHASE 07.1 — Source Record Identity Hardening

**Дата:** 2026-11-30

**Статус:** реализация принята после независимой проверки; подготовлена к публикации.

## Цель

Устранить зависимость идентичности SourceRecordOccurrence от отдельного ArtifactReceipt. Повторное поступление тех же байтов в то же дело должно сохранять идентичность исходной записи и связанных с ней ProtocolMessage и Evidence, одновременно сохраняя отдельный факт каждого поступления.

## Реализовано

- ArtifactBlob идентифицируется SHA-256 исходных байтов.
- ArtifactReceipt сохраняет отдельный факт регистрации в рамках ResearchCase и прежнюю registration-key idempotency.
- SourceRecordOccurrence больше не зависит от receipt_id. Его ID строится по версионированному ключу: case, blob_id, locator_profile и неотрицательная position.
- Добавлена immutable-модель ReceiptOccurrenceLink для связи отдельного поступления с исходным вхождением.
- Повторная регистрация одинаковых байтов с новым registration key создаёт новый Receipt, но повторно использует существующий Occurrence и создаёт отдельную связь.
- ProtocolMessage identity переведена на namespace v2 и продолжает определяться начальным occurrence и позицией сообщения.
- ResearchCase проверяет наличие Blob, Receipt и Occurrence, соответствие case/blob, наличие provenance-связи для каждого Occurrence и уникальность сущностей/связей.

## Контракт идентичности

Идентификаторы вычисляются как SHA-256 от компактного UTF-8 JSON-массива с фиксированным порядком элементов и ensure_ascii=false.

| Сущность | Ключ |
| --- | --- |
| ArtifactBlob | SHA-256 исходных байтов |
| ArtifactReceipt | `["srf-id-v1","receipt",case,registration_key]` |
| SourceRecordOccurrence | `["srf-id-v2","occurrence",case,blob_id,locator_profile,position]` |
| ReceiptOccurrenceLink | `["srf-id-v2","receipt-occurrence",receipt_id,occurrence_id]` |
| ProtocolMessage | `["srf-id-v2","message",anchor_occurrence_id,position]` |

Одинаковый артефакт в одном деле и одинаковый locator profile/position дают тот же Occurrence ID независимо от Receipt. Разные дела, Blob, профили или позиции формируют разные ключи.

## Проверки и независимая приёмка

Среда: Python 3.12.6 x64, существующий SRF virtual environment.

- До изменений: 30 pytest tests passed; Ruff passed.
- После изменений, независимый повторный запуск: **33 passed in 0.79s**.
- Ruff: **All checks passed**.
- `git diff --check`: замечаний нет.
- Сквозной сценарий повторного импорта проверяет два Receipt, две ReceiptOccurrenceLink и одно общее исходное Occurrence с сохранением ссылок Evidence и ProtocolMessage.
- Отрицательные тесты проверяют несовпадающий Blob, чужое дело, отсутствие обязательной provenance-связи и дублирующую связь.

## Изменённые файлы

- `src/srf/core/models.py`
- `src/srf/core/validation.py`
- `tests/test_core.py`
- `docs/CORE_HARDENING.md`
- `docs/CORE_OBSERVATION_MODEL.md`

## Ограничения и совместимость

- Автоматическая миграция внешних ссылок v1 не реализована. До появления постоянного хранилища и сохранённых внешних ссылок миграционный механизм не вводится. При появлении таких данных потребуется явная миграция.
- Текущий SourceRecordOccurrence locator представлен неотрицательной целочисленной position внутри именованного locator_profile. Этого достаточно для первого структурированного экспортного адаптера, если профиль фиксирует исходную нумерацию до фильтрации. Для byte-range и составных локаторов в будущем может понадобиться отдельная модель.
- Проверка Provenance остаётся структурной и не доказывает семантическую связь разных полей.
- HTTP Import Adapter, SQLite, Storage и Security Engines в этом этапе не реализовывались.
- Package version в pyproject.toml не менялась.

## Результат

PHASE 07.1 принята после независимой проверки. Изменения локальны; публикация выполняется отдельным Git commit без переписывания истории.
