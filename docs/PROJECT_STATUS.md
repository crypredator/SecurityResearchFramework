# SRF — Project Status

**Состояние на 1 декабря 2026 года.** Core PHASE 07.1 принят; архитектурный контракт PHASE 08 согласован. Базовый commit перед PHASE 08: `17f9b35764c013c403e4e7940e2122d55da074a8`.

## Реализовано

| Область | Фактическое состояние |
| --- | --- |
| Python package | Пакет с src-layout, версия в `pyproject.toml` — `0.1.0`. |
| CLI | Аргументы справки и версии; CLI пока не импортирует и не анализирует трафик. |
| Environment | Python 3.12.6 x64 и существующий venv в отдельном каталоге инструментов. |
| Product strategy | Стратегия продукта, требования, архитектура, дорожная карта и handoff. |
| HTTP import specification | Принят [format-agnostic contract](HTTP_IMPORT_ADAPTER_CONTRACT.md); синтетический HAR 1.2 reference fixture; импортёр ещё не реализован. |
| Vulnerability coverage | Документированная матрица из 37 записей в 10 тематических направлениях; это план покрытия, а не реализованные детекторы. |
| Core specification | `CORE_OBSERVATION_MODEL.md` описывает Observation, Evidence, Claim, Identity, Provenance и Event Identity. |
| Python Core | Immutable Pydantic domain models и in-memory `ResearchCase` с проверкой ссылок между сущностями. |
| Core identity hardening | ArtifactBlob определяется SHA-256; ArtifactReceipt фиксирует поступление; SourceRecordOccurrence сохраняет ID при повторном импорте того же Blob в том же деле; ReceiptOccurrenceLink связывает поступления с исходными вхождениями. |
| Core hardening | Versioned deterministic IDs v2 для Occurrence, ReceiptOccurrenceLink и ProtocolMessage; registration-key idempotency; структурная provenance validation; независимые Knowledge/Availability/Consistency; safe diagnostics. |

## Проверки после PHASE 07.1

- Python 3.12.6 x64, существующий SRF virtual environment.
- `pytest -q`: **33 passed**.
- `ruff check .`: **All checks passed**.
- `git diff --check`: замечаний нет.
- Независимая проверка повторного импорта и связей Receipt/Occurrence выполнена на локальной рабочей копии.

## Ещё не реализовано

- Format-agnostic HTTP Import Subsystem и любые конкретные adapters.
- Декодирование и нормализация HTTP-представлений.
- SQLite или другое постоянное хранилище.
- HTTP semantic analysis и response classification engine.
- Cross-request / cross-identity correlation engines.
- BOLA/IDOR, JWT, GraphQL, WebSocket и другие vulnerability detection engines.
- Findings workflow и полноценная отчётность.
- LEVEL 3 controlled active verification.

## Известные ограничения Core

- `Datum.value` пока поддерживает скалярные значения; атомарное представление JSON object/array ещё не реализовано.
- `Timing.uncertainty_seconds` хранит оценку неопределённости, но не синхронизирует часы и не доказывает race condition.
- Provenance validation проверяет структурные связи, но не устанавливает смысловую связь разных полей.
- Автоматическая миграция внешних ссылок v1 не реализована; до появления постоянного хранения она отложена.
- Locator для SourceRecordOccurrence представлен неотрицательной целочисленной position внутри именованного locator_profile. Профиль обязан сохранять исходную нумерацию до фильтрации.
- Core ProtocolMessage содержит identity/provenance metadata, но не HTTP headers/body.
- ArtifactBlob хранит digest/size, но не сами исходные байты. ArtifactStore не реализован.
- Автономный тест Core не заменяет проверку изоляции на уровне ОС.

## Следующий рубеж

PHASE 09 — HTTP Import Foundation & HAR 1.2 Adapter. HAR выбран предварительно на основании спецификации и ручного synthetic fixture: формат не требует Burp и содержит пары request/response. Совместимость с конкретным браузерным exporter ещё не проверена. Реализация должна быть ограничена общей HTTP-моделью, одним HAR-профилем, provenance, resource limits и тестами. Собственный proxy/capture engine, SQLite и Security Engines остаются вне объёма.
