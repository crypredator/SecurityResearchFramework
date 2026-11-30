# SRF — Project Status

**Состояние на 30 ноября 2026 года.** Статус отражает локальную реализацию перед первоначальной публикацией в GitHub.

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
| Core hardening | Детерминированный ProtocolMessage ID, provenance checks, регистрационная идемпотентность, независимые Knowledge/Availability/Consistency, безопасная диагностическая проекция. |

## Проверки перед первоначальной публикацией

- `pytest -q`: **30 passed in 1.16s**.
- `ruff check .`: **All checks passed**.
- Локальный аудит кандидатов на публикацию: секретные маркеры не обнаружены скриптом предварительной проверки.
- Реальные захваты и локальные исследовательские данные в проверенный список публикации не включены.

## Ещё не реализовано

- HAR, Burp XML и Raw HTTP import adapters.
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
- Автономный тест Core не заменяет проверку изоляции на уровне ОС.

## Следующий рубеж

Завершить независимый Code Review текущего Core v0.2.1, затем отдельно согласовать спецификацию первого независимого HTTP Import Adapter. Не начинать SQLite и security engines до фиксации контракта импорта и тестовых векторов.
