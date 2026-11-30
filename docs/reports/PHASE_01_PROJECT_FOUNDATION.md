# 01 — Project Foundation & Environment

**Дата:** 2026-11-28

**Статус:** реализовано; исходное состояние сохранено в первоначальном архиве SRF.

## Цель

Подготовить независимый Python project skeleton для дальнейшей разработки Security Research Framework.

## Выполнено

- Создан Python package с src-layout.
- Подготовлены CLI entry points: `python -m srf` и console script.
- Добавлены `pyproject.toml`, README и пример YAML-конфигурации.
- Созданы начальные пакеты core, analyzers, engines, integrations и storage.
- Добавлены базовые CLI smoke tests.
- Подготовлены AGENTS.md и структура каталогов для rules, scripts и fixtures.

## Основные файлы

`.gitattributes`, `AGENTS.md`, `README.md`, `pyproject.toml`, `config/example.yaml`, `src/srf/**` (кроме последующей Core domain implementation), `tests/test_cli.py`, служебные `.gitkeep`.

## Проверки

По первоначальному отчёту подготовки среды: CLI help/version работали, pytest — 2 passed, Ruff — All checks passed. Текущая проверка всего проекта перед публикацией приведена в отчёте Phase 06.

## Ограничения

Этот этап не реализовывал импорт HTTP-трафика, анализаторы, хранилище или vulnerability detectors. Python package version остаётся 0.1.0.
