# 06 — Python Core v0.2.1: Domain Models & Hardening

**Дата:** 2026-11-30

**Статус:** реализация присутствует локально; независимый review завершён предварительно, перед публикацией выполнены тесты.

## Цель

Перенести утверждённые доменные контракты в независимый in-memory Python Core без зависимости от Burp Suite, сетевых сервисов или базы данных.

## Реализовано

- Immutable Pydantic domain models.
- ArtifactBlob SHA-256, ArtifactReceipt и SourceRecordOccurrence.
- Детерминированная ProtocolMessage identity на основе anchor occurrence и position.
- Observation, Evidence, Claim, IdentityContext, AnalystAssessment и Finding.
- ResearchCase с проверкой ссылок и provenance boundaries.
- Registration-key idempotency с конфликтом при повторном ключе и отличающихся source/content.
- Раздельные Knowledge, Availability и Consistency; default Availability — Not Assessed.
- Safe diagnostic / diagnostic_json с allowlist метаданных.
- Временные ограничения и проверки неопределённости времени.

## Основные файлы

`src/srf/core/models.py`, `src/srf/core/validation.py`, `tests/test_core.py`, `docs/CORE_HARDENING.md`.

## Проверки перед публикацией

- Python 3.12.6 x64, существующий SRF venv.
- pytest: **30 passed in 1.16s**.
- Ruff: **All checks passed**.
- Предварительный скан кандидатных файлов не выявил совпадений по проверенным сигнатурам приватных ключей, GitHub/AWS/Slack tokens и credential assignments.

## Известные ограничения

- Datum пока хранит скалярные значения; атомарные immutable JSON objects/arrays не реализованы.
- Provenance validation структурная и не устанавливает семантическую связь разных полей.
- Timing uncertainty не синхронизирует часы и не доказывает race condition.
- Core не импортирует HAR/Burp/Raw HTTP и не хранит данные постоянно.
- Package version в pyproject.toml остаётся 0.1.0; Core v0.2.1 — внутренний milestone, не отдельный package release.
