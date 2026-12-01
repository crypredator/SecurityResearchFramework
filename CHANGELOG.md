# Changelog

Все заметные изменения SRF фиксируются здесь. Пакетная версия и внутренние этапы разработки не смешиваются.

## [0.1.0] — Project Foundation

- Создан Python package с src-layout и CLI.
- Добавлены пример конфигурации, базовые тесты и структура модулей.
- Подготовлены инструкции локальной разработки.

## Repository Security

- Уточнены исключения для секретов, локальных данных, captures, databases, evidence и generated artifacts.
- Сохранена возможность добавлять исходники и синтетические fixtures с именами, содержащими security-термины.

## Product Strategy & Architecture

- Добавлены стратегия продукта, архитектура, требования, обзор, дорожная карта и технические решения.
- Зафиксированы границы offline LEVEL 1/2 и future controlled LEVEL 3.
- Обновлены текущий статус проекта и handoff.

## Vulnerability Coverage Matrix

- Добавлена матрица 37 записей в 10 тематических направлениях.
- Зафиксировано различие между планируемым покрытием и реализованными security engines.

## Core Observation Model

- Специфицированы сущности и связи для наблюдений, доказательств, идентичности и аналитических выводов.
- Описаны partial/truncated/unknown states и повторные события.

## Core v0.2.1 — Domain Models & Hardening

- Реализованы immutable domain models и in-memory ResearchCase.
- Добавлены deterministic ProtocolMessage IDs, provenance validation и registration semantics.
- Добавлены safe diagnostic helpers и независимые состояния Knowledge, Availability и Consistency.
- Проверки: 30 pytest tests passed; Ruff passed.
- HAR/Burp import, persistent storage и vulnerability engines пока не реализованы.


## Core Identity Hardening — PHASE 07.1

- Разделена идентичность ArtifactReceipt и SourceRecordOccurrence: новое поступление не меняет ID исходной записи.
- Добавлена ReceiptOccurrenceLink для связи нескольких поступлений с одним исходным вхождением.
- Зафиксированы versioned identity keys v2 для SourceRecordOccurrence, ReceiptOccurrenceLink и ProtocolMessage.
- Усилена структурная проверка provenance и добавлены тесты повторного импорта и некорректных связей.
- Независимая проверка: 33 pytest tests passed; Ruff и git diff --check passed.
- HTTP Import Adapter, SQLite и Security Engines не реализовывались.

## PHASE 08 — Format-Agnostic HTTP Import Contract

- Согласован независимый архитектурный контракт локального импорта и нормализации HTTP-артефактов, включая identity/provenance, fidelity, частичные ошибки и offline boundaries.
- Burp, ZAP, Caido и другие инструменты остаются необязательными источниками; предварительный первый профиль — HAR 1.2.
- Добавлен ручной synthetic HAR reference fixture без реальных захватов; совместимость с фактическим браузерным экспортом ещё не проверена.
- Импортёр, Core changes, SQLite и Security Engines в PHASE 08 не реализованы.
