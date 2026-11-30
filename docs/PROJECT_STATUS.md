# SRF — Project Status

**Состояние на 30 ноября 2026 года.** Статус отражает принятый Core после PHASE 07.1.

## Реализовано

| Область | Фактическое состояние |
| --- | --- |
| Python package | Пакет с src-layout, версия в `pyproject.toml` — `0.1.0`. |
| CLI | Аргументы справки и версии; CLI пока не импортирует и не анализирует трафик. |
| Environment | Python 3.12.6 x64 и существующий venv в отдельном каталоге инструментов. |
| Product strategy | Стратегия продукта, требования, архитектура, дорожная карта и handoff. |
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

- HTTP Import Adapter для Burp XML, HAR и Raw HTTP.
- Декодирование и сохранение исходного HTTP-представления импортёрами.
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
- Автономный тест Core не заменяет проверку изоляции на уровне ОС.

## Следующий рубеж

PHASE 08 — спецификация общего HTTP Import Adapter Contract. Сначала согласовать Raw HTTP, HAR и Burp XML source locators, raw-byte/provenance semantics, HTTP message representation, partial/corrupt imports и deterministic re-import. Реализацию импортёра начинать только после утверждения контракта. SQLite и Security Engines не вводить в рамках этой фазы.
