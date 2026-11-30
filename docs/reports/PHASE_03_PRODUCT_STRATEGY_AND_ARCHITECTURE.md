# 03 — Product Strategy & Strategic Architecture

**Дата:** 2026-11-28

**Статус:** документация подготовлена; архитектурные возможности не следует путать с реализованным кодом.

## Цель

Определить назначение SRF, архитектурные границы и последовательность разработки.

## Выполнено

- SRF определён как самостоятельная локальная post-capture analysis platform.
- Burp Suite, ZAP и Caido определены как возможные источники данных, а не обязательные runtime-зависимости.
- Зафиксированы offline LEVEL 1 и LEVEL 2, а также будущий Controlled Active Verification LEVEL 3 с отдельным согласием и scope validation.
- Описаны Evidence, provenance, identity context, корреляция и исследовательская оценка.
- Сформированы требования, roadmap и handoff.

## Основные документы

`docs/PRODUCT_STRATEGY.md`, `docs/ARCHITECTURE.md`, `docs/REQUIREMENTS.md`, `docs/PROJECT_OVERVIEW.md`, `docs/PROJECT_STATUS.md`, `docs/ROADMAP.md`, `docs/TECHNICAL_DECISIONS.md`, `docs/HANDOFF.md`.

## Ограничения

Это стратегическая и архитектурная документация. Она не доказывает наличие импортёров, хранилища, корреляционных движков или работающих детекторов.
