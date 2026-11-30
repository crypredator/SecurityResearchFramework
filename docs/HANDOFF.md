# SRF — Development Handoff

**Актуальность:** 30 ноября 2026 года.

## Рабочие пути

- Проект: `C:\PROGI\Bug Hunting\Analiz trafika`
- Инструменты и venv: `C:\PROGI\Bug Hunting\instrumenti`
- Python: `C:\Program Files\Python312\python.exe`
- Venv Python: `C:\PROGI\Bug Hunting\instrumenti\venvs\srf\Scripts\python.exe`
- GitHub: `crypredator/SecurityResearchFramework`

## Что готово

1. Python project foundation, CLI и базовая структура пакетов.
2. Правила Git hygiene и исключения локальных данных.
3. Product strategy, architecture, requirements и roadmap.
4. Vulnerability Coverage Matrix: 37 документированных записей в 10 направлениях.
5. Core Observation Model и отдельный Core Hardening Contract.
6. Python Core: immutable Pydantic models, in-memory ResearchCase validation, provenance, deterministic IDs, registration semantics и safe diagnostics.
7. PHASE 07.1 — Source Record Identity Hardening: ArtifactReceipt отделён от SourceRecordOccurrence; добавлен ReceiptOccurrenceLink; повторное поступление тех же байтов в том же деле повторно использует исходное вхождение и сохраняет ссылки Evidence/ProtocolMessage.

Проверки после PHASE 07.1: **33 pytest tests passed**, Ruff — **All checks passed**, `git diff --check` — без замечаний.

## Важные границы

- Package version в `pyproject.toml` остаётся `0.1.0`; Core milestones не являются отдельными package releases.
- Core остаётся in-memory; SQLite и иное постоянное хранилище не реализованы.
- Burp Suite не является обязательной runtime-зависимостью SRF.
- LEVEL 1/2 должны оставаться offline. LEVEL 3 требует отдельного подтверждения и scope validation.
- Репозиторий GitHub публичный: публиковать только проверенные исходники, документацию и синтетические fixtures.
- Не добавлять реальные HAR/PCAP, JWT, Cookies, API keys, private keys, PII, databases или client evidence.

## Контракт идентичности после PHASE 07.1

- ArtifactBlob: SHA-256 исходных байтов.
- ArtifactReceipt: отдельный факт поступления с registration-key idempotency.
- SourceRecordOccurrence: case + blob_id + locator_profile + position, namespace v2.
- ReceiptOccurrenceLink: отдельная связь Receipt и Occurrence, namespace v2.
- ProtocolMessage: anchor occurrence + position, namespace v2.
- Автоматическая миграция внешних ссылок v1 отложена до появления постоянного хранения.

## Перед следующими изменениями

1. Прочитать `AGENTS.md`, `PROJECT_STATUS.md`, `ARCHITECTURE.md`, `REQUIREMENTS.md`, `CORE_OBSERVATION_MODEL.md` и `CORE_HARDENING.md`.
2. Проверить `git status`, текущий HEAD и remote main.
3. Не перезаписывать удалённую историю и не использовать force push.
4. Не перезаписывать незакоммиченные пользовательские изменения.
5. После каждой завершённой части обновлять CHANGELOG, DEVELOPMENT_LOG и отдельный phase report.

## Следующий этап

PHASE 08 — HTTP Import Adapter Contract. Спроектировать единый контракт для локальных Raw HTTP, HAR и Burp XML материалов, включая raw bytes, source locators, repeated headers, body representations, decoding, redirects, partial/corrupt records, provenance и deterministic re-import. Сначала документ и согласование; код импортёра, SQLite и Security Engines не начинать до утверждения контракта.
