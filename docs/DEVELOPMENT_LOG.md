# Журнал разработки SRF

## 2026-11-28 — Project Foundation v0.1

Создан Python project skeleton, src-layout, CLI, пример YAML-конфигурации, базовые тесты, документация для разработчиков и структура каталогов для будущих модулей. Первоначальные smoke tests и Ruff прошли согласно отчёту подготовки среды.

## 2026-11-28 — Repository Security & Git Hygiene

Уточнены правила .gitignore для локальных секретов, ключей, сертификатов, баз, захватов, APK/AAB, evidence, логов и generated artifacts. Исторические проверки git check-ignore описаны в Phase 02 report.

## 2026-11-28 — Product Strategy & Strategic Architecture

Зафиксированы назначение SRF как самостоятельной post-capture analysis platform, границы LEVEL 1–3, архитектурные принципы, требования, roadmap и актуальный handoff. PROJECT_STATUS.md отделяет реализованные возможности от запланированных.

## 2026-11-28 — Vulnerability Coverage Matrix

Добавлена матрица из 37 проектных записей в 10 тематических направлениях. Она описывает целевые сигналы, методы корреляции, evidence, false-positive risks и ограничения, но не заявляет о наличии готовых детекторов.

## 2026-11-29 — Core Observation Model

Создана спецификация Core Observation Model с разделением артефакта, поступления, исходного вхождения, protocol message, observation, evidence, claim, identity context и analyst assessment. Зафиксированы неопределённость, provenance и event identity.

## 2026-11-30 — Python Core v0.2.1

Реализованы immutable Pydantic domain models и in-memory ResearchCase validation. Включены deterministic ProtocolMessage IDs, provenance boundaries, registration-key semantics, независимые Knowledge/Availability/Consistency и safe diagnostics. Перед первоначальной публикацией: pytest 30 passed; Ruff All checks passed. Ограничения JSON container values и отсутствие импортёра/постоянного хранилища отражены в Phase 06 report и Project Status.


## 2026-11-30 — PHASE 07.1: Source Record Identity Hardening

Разделена идентичность исходного вхождения и факта поступления артефакта. SourceRecordOccurrence теперь определяется делом, SHA-256 Blob, locator profile и position, а ReceiptOccurrenceLink связывает отдельные ArtifactReceipt с повторно используемым вхождением. ProtocolMessage identity использует namespace v2. Добавлены проверки соответствия case/blob и provenance, а также позитивные и негативные тесты повторного импорта.

Независимая локальная приёмка на Python 3.12.6: pytest 33 passed; Ruff и git diff --check прошли. Миграция внешних ссылок v1 отложена до появления постоянного хранения. HTTP Import Adapter и SQLite в рамках этапа не реализовывались.

## 2026-12-01 — PHASE 08: Format-Agnostic HTTP Import Contract

Согласован общий offline import contract без привязки к Burp Suite или другому vendor. Уточнены source locators, устойчивые message slots, представления оригинала и derived body, порядок headers, provenance, partial imports, безопасная диагностика и resource limits. Для PHASE 09 предварительно выбран HAR 1.2 по опубликованной спецификации и ручному synthetic reference fixture. Проверка actual browser export остаётся отдельной задачей приёмки; никакой importer code не реализован. Рабочее разделение ChatGPT/Codex зафиксировано в HANDOFF.

## 2026-12-02 — PHASE 09: HTTP Import Foundation & HAR 1.2 Adapter

Реализован offline HAR 1.2 adapter поверх существующего Core Identity v2. Import API возвращает immutable ImportResult с ResearchCase, receipt, normalized exchanges, ImportRun/Summary и безопасными diagnostics. Добавлены ordered headers, Body states, Base64 derived bytes, исходные locators, устойчивые message slots, повторный импорт и conflict handling без изменения Core.

В завершающем structured-fields review добавлены отдельные модели HAR postData.params и request/response cookies (с сохранением ordinal и доступных атрибутов), а также content.compression metadata. Параметры не реконструируют отсутствующее body; cookies не объединяются с Cookie/Set-Cookie headers; compression не трактуется как доказательство wire compression.

Resource semantics: per-run max_entries ограничивает нормализацию; provenance всех обнаруженных entries регистрируется до абсолютного hard ceiling 100,000. Необработанные записи отражаются в skipped_records и partial status. При превышении абсолютного ceiling импорт завершается artifact-level failed до allocation Occurrences.

Независимая проверка на Python 3.12.6: pytest 53 passed; Ruff All checks passed; compileall passed; git diff --check и отдельная проверка whitespace новых файлов прошли. Secret-signature scan по исходникам и тестам совпадений не дал. Использовались только synthetic fixtures. Реальные browser exports не проверялись; CLI import command, SQLite, proxy/capture и Security Engines не реализовывались.
