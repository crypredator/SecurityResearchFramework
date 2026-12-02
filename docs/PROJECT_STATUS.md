# SRF — Project Status

**Состояние на 2 декабря 2026 года.** PHASE 07.1 Core, PHASE 08 HTTP Import Contract и PHASE 09 HAR 1.2 Adapter реализованы и прошли локальную приёмку. Базовый GitHub commit перед PHASE 09: `0b2962a584906fe58d4dba1d37e4ad1f0e26bf2d`.

## Реализовано

| Область | Фактическое состояние |
| --- | --- |
| Python package | Пакет с src-layout, версия в `pyproject.toml` — `0.1.0`. |
| CLI | Аргументы справки и версии; CLI пока не импортирует и не анализирует трафик. |
| Environment | Python 3.12.6 x64 и существующий venv в отдельном каталоге инструментов. |
| Product strategy | Стратегия продукта, требования, архитектура, дорожная карта и handoff. |
| HTTP import | Реализован offline HAR 1.2 Adapter (`srf.integrations.http.har.import_artifact`), immutable normalized models, Provenance/identity, structured form params, request/response cookies, body/compression metadata, bounded partial import и synthetic tests. Реальные browser exports ещё не проверялись. |
| Vulnerability coverage | Документированная матрица из 37 записей в 10 тематических направлениях; это план покрытия, а не реализованные детекторы. |
| Core specification | `CORE_OBSERVATION_MODEL.md` описывает Observation, Evidence, Claim, Identity, Provenance и Event Identity. |
| Python Core | Immutable Pydantic domain models и in-memory `ResearchCase` с проверкой ссылок между сущностями. |
| Core identity hardening | ArtifactBlob определяется SHA-256; ArtifactReceipt фиксирует поступление; SourceRecordOccurrence сохраняет ID при повторном импорте того же Blob в том же деле; ReceiptOccurrenceLink связывает поступления с исходными вхождениями. |
| Core hardening | Versioned deterministic IDs v2 для Occurrence, ReceiptOccurrenceLink и ProtocolMessage; registration-key idempotency; структурная provenance validation; независимые Knowledge/Availability/Consistency; safe diagnostics. |

## Проверки после PHASE 09

- Python 3.12.6 x64, существующий SRF virtual environment.
- Полный `pytest -q`: **53 passed**.
- `ruff check .`: **All checks passed**.
- `compileall`: passed.
- `git diff --check` и отдельная whitespace-проверка untracked files: замечаний нет.
- Проверены synthetic params/cookies/compression, повторный импорт, лимиты и Provenance.

## Ещё не реализовано

- CLI-команда для импорта HAR и пользовательский workflow.
- Дополнительные adapters (Raw HTTP и tool-specific exports).
- Persistent storage / ArtifactStore.
- SQLite или другое постоянное хранилище.
- HTTP semantic analysis и response classification engine.
- Cross-request / cross-identity correlation engines.
- BOLA/IDOR, JWT, GraphQL, WebSocket и другие vulnerability detection engines.
- Findings workflow и полноценная отчётность.
- LEVEL 3 controlled active verification.

## Известные ограничения Core и HTTP Import

- `Datum.value` пока поддерживает скалярные значения; атомарное представление JSON object/array ещё не реализовано.
- `Timing.uncertainty_seconds` хранит оценку неопределённости, но не синхронизирует часы и не доказывает race condition.
- Provenance validation проверяет структурные связи, но не устанавливает смысловую связь разных полей.
- Автоматическая миграция внешних ссылок v1 не реализована; до появления постоянного хранения она отложена.
- Locator для SourceRecordOccurrence представлен неотрицательной целочисленной position внутри именованного locator_profile. Профиль обязан сохранять исходную нумерацию до фильтрации.
- Core ProtocolMessage содержит identity/provenance metadata, но не HTTP headers/body.
- ArtifactBlob хранит digest/size, но не сами исходные байты. ArtifactStore не реализован.
- Автономный тест Core не заменяет проверку изоляции на уровне ОС.
- HAR adapter ограничивает нормализацию параметром `max_entries`; все обнаруженные entries получают provenance до hard ceiling 100,000. Выше него возвращается artifact-level failure без record-level Occurrence.
- Поддержка HAR пока не подтверждена реальными экспортами конкретных версий браузеров.

## Следующий рубеж

Следующий этап — проектирование PHASE 10: HTTP Inventory & Endpoint Analysis с решением о CLI workflow. Импортёр пока доступен как Python API, а не как отдельная CLI-команда. Следующий анализ должен группировать только наблюдавшиеся endpoints/operations, сохранять ссылки на source records и не делать выводов о бизнес-успехе только по HTTP status. Реальные browser exporter compatibility tests остаются отдельным критерием до заявления о поддержке конкретного браузера. SQLite, proxy/capture и Security Engines в PHASE 09 не входили.
