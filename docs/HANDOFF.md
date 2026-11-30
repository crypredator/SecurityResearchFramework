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

Локальные проверки перед публикацией: **30 pytest tests passed**, Ruff — **All checks passed**.

## Важные границы

- Package version в `pyproject.toml` остаётся `0.1.0`; это не означает, что импорт трафика реализован.
- Core v0.2.1 — внутренний milestone реализации доменной модели, не опубликованный пакетный release.
- SQLite, HAR/Burp import, HTTP engines и vulnerability detectors не реализованы.
- Burp Suite не является обязательной runtime-зависимостью SRF.
- LEVEL 1/2 должны оставаться offline. LEVEL 3 требует отдельного подтверждения и scope validation.
- Репозиторий GitHub на момент handoff публичный: публиковать только проверенные исходники, документацию и синтетические fixtures.

## Перед следующими изменениями

1. Прочитать `AGENTS.md`, `PROJECT_STATUS.md`, `ARCHITECTURE.md`, `CORE_OBSERVATION_MODEL.md` и `CORE_HARDENING.md`.
2. Проверить `git status` и текущий HEAD.
3. Не перезаписывать удалённую историю и не использовать force push.
4. Не добавлять реальные HAR/PCAP, JWT, Cookies, API keys, private keys, PII, databases или evidence.
5. После каждой завершённой части обновлять CHANGELOG, DEVELOPMENT_LOG и отдельный phase report.

## Следующий этап

Независимый Code Review текущей реализации Core v0.2.1 и согласование первого HTTP Import Adapter. Не создавать SQLite и не реализовывать активное тестирование без отдельного решения.
