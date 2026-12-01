# SRF — Development Handoff

**Актуальность:** 1 декабря 2026 года.

## Рабочие пути

- Проект: `C:\PROGI\Bug Hunting\Analiz trafika`
- Инструменты и venv: `C:\PROGI\Bug Hunting\instrumenti`
- Python: `C:\Program Files\Python312\python.exe`
- Venv Python: `C:\PROGI\Bug Hunting\instrumenti\venvs\srf\Scripts\python.exe`
- GitHub: `crypredator/SecurityResearchFramework`
- Базовый main commit перед PHASE 08: `17f9b35764c013c403e4e7940e2122d55da074a8`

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
- SRF — самостоятельная local-first post-capture платформа. Burp Suite, ZAP, Caido и другие инструменты не являются обязательными runtime dependencies.
- Их локальные экспорты могут подключаться через необязательные format adapters; выбор HAR 1.2 для первой реализации не ограничивает общий контракт.
- Собственный proxy/TLS interception/live capture не входит в текущий продуктовый этап.
- LEVEL 1/2 должны оставаться offline. LEVEL 3 требует отдельного подтверждения и scope validation.
- Репозиторий GitHub публичный: публиковать только проверенные исходники, документацию и синтетические fixtures.
- Не добавлять реальные HAR/PCAP, JWT, Cookies, API keys, private keys, PII, databases или client evidence.

## Контракт идентичности после PHASE 07.1

- ArtifactBlob: SHA-256 и размер исходных байтов; сами bytes не хранятся в Core.
- ArtifactReceipt: отдельный факт поступления с registration-key idempotency.
- SourceRecordOccurrence: case + blob_id + locator_profile + position, namespace v2.
- ReceiptOccurrenceLink: отдельная связь Receipt и Occurrence, namespace v2.
- ProtocolMessage: anchor occurrence + position, namespace v2.
- Автоматическая миграция внешних ссылок v1 отложена до появления постоянного хранения.

## Модель работы ChatGPT и Codex

**ChatGPT выполняет основную архитектурную и аналитическую работу:**
- проектирование контрактов и границ модулей;
- небольшие изолированные Python-компоненты и документационные изменения;
- разработка test cases и synthetic fixtures;
- анализ ошибок, review и независимая приёмка;
- локальные изменения, когда задача ограничена и безопасна.

**Codex подключается для сложной реализации:**
- изменения нескольких взаимосвязанных модулей;
- крупный или рискованный refactoring;
- сложная отладка с влиянием на несколько слоёв;
- реализация адаптера, затрагивающего parser, normalization, Core integration и широкие тесты;
- изменения identity/provenance/serialization, когда требуется автономная работа по точному контракту.

Для каждого задания Codex заранее указываются baseline commit, разрешённые файлы, запрещённые действия, acceptance criteria, обязательные тесты и требования к отчёту. Codex работает локально; параллельное редактирование одного рабочего дерева исключается.

### Выбор режима Codex

| Режим | Использовать для |
| --- | --- |
| Medium | Маленькие изолированные задачи с ясным контрактом, простые тесты и документация |
| High | Ограниченная feature implementation, несколько связанных файлов, обычная интеграция |
| Extra High | Архитектурные изменения Core, identity/provenance, сложная многомодульная отладка или высокий риск регрессии |

Правило: выбирать минимальный достаточный режим. Extra High не использовать автоматически. Перед каждым заданием ChatGPT объясняет выбор и можно ли безопасно понизить режим.

## GitHub и публикация

GitHub main — источник принятого состояния, локальная рабочая папка — место разработки.

После завершения и приёмки каждой фазы:
1. Проверить git status, diff и точный список файлов.
2. Запустить pytest, Ruff и git diff --check.
3. Проверить staged diff на секреты и исследовательские данные.
4. Обновить CHANGELOG.md, DEVELOPMENT_LOG.md и отдельный отчёт PHASE.
5. Получить согласие пользователя на commit/push.
6. Создать именованный commit и выполнить обычный push без force.
7. Сверить локальный HEAD и GitHub main SHA.

Незакоммиченные пользовательские изменения не перезаписывать. Если remote main ушёл вперёд или есть конфликт, остановиться и согласовать решение. Реальные captures, credentials и PII никогда не публиковать.

## Перед следующими изменениями

1. Прочитать `AGENTS.md`, `PROJECT_STATUS.md`, `ARCHITECTURE.md`, `REQUIREMENTS.md`, `CORE_OBSERVATION_MODEL.md` и `CORE_HARDENING.md`.
2. Проверить `git status`, текущий HEAD и remote main.
3. Не перезаписывать удалённую историю и не использовать force push.
4. Не перезаписывать незакоммиченные пользовательские изменения.
5. После каждой завершённой части обновлять changelog, development log и отдельный phase report.

## Следующий этап

PHASE 08 — архитектурный [format-agnostic HTTP Import Contract](HTTP_IMPORT_ADAPTER_CONTRACT.md) согласован. Решение о первом профиле описано в [отчёте](reports/PHASE_08_HTTP_IMPORT_CONTRACT.md). PHASE 09: общий in-memory ImportResult и один HAR 1.2 adapter, без обязательных внешних инструментов. Использовать `tests/fixtures/http/synthetic_har_1_2.json` (ручной synthetic reference, не реальный экспорт) и дополнительные синтетические тесты. Проверка конкретного браузерного exporter остаётся открытой до приёмки совместимости. Codex — High для ограниченной многомодульной реализации; ChatGPT — независимый review. Не менять Core identity, не вводить SQLite, proxy/capture, сетевые действия или Security Engines. Не коммитить и не выполнять push из задания реализации без отдельного согласия.
