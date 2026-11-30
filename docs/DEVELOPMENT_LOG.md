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
