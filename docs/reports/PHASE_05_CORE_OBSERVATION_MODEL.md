# 05 — Core Observation Model

**Дата:** 2026-11-29

**Статус:** спецификация создана и прошла архитектурное обсуждение.

## Цель

Определить модель представления исходных артефактов, событий, наблюдений, доказательств, контекста идентичности и аналитических выводов.

## Выполнено

- Разделены ArtifactBlob, ArtifactReceipt и SourceRecordOccurrence.
- Определены ProtocolMessage, Observation, Evidence, Claim, AnalystAssessment, IdentityContext и Finding.
- Зафиксированы provenance и различие исходного события, наблюдаемого факта и вывода аналитика.
- Описаны unknown/partial/truncated/conflicting states.
- Рассмотрены HTTP 200 с Login Page, частичное раскрытие при 403, business success=false, WAF, redirects, повторные события, GraphQL, WebSocket и несколько identity contexts.

## Основной документ

`docs/CORE_OBSERVATION_MODEL.md`.

## Ограничения и открытые вопросы

Спецификация сама по себе не является импортёром или persistent schema. Точный контракт JSON container values и реальные locator profiles должны быть закреплены тестовыми векторами адаптеров.
