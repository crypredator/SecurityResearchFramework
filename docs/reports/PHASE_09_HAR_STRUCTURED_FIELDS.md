# PHASE 09 — HTTP Import Foundation & HAR 1.2 Adapter

**Дата:** 2026-12-02
**Статус:** локально реализовано и независимо проверено; ожидает публикации.
**Baseline:** `0b2962a584906fe58d4dba1d37e4ad1f0e26bf2d`.

## Цель и архитектурная граница

Создать первый независимый offline HTTP import adapter без зависимости от Burp Suite, ZAP, Caido или другого инструмента. Core Identity v2 остаётся неизменным. HTTP-specific normalized models находятся в import layer и возвращаются через immutable `ImportResult`.

Публичный Python entry point реализации: `srf.integrations.http.har.import_artifact(case, stream, options)`.

## Реализовано

- SHA-256 исходных bytes, ArtifactReceipt, HAR locator profile `har-1.2-entry-index.v1`, устойчивые SourceRecordOccurrence и ReceiptOccurrenceLink.
- Исходный индекс `log.entries` используется как position; request/response slots фиксированы (0/1).
- Ordered headers с сохранением повторов.
- Normalized request/response fields, timings, redirect metadata, URL, method, status и HTTP version.
- Body states: present, empty, omitted, unavailable, truncated, parse_error; явный Base64 decoding как отдельное derived representation с отдельными encoded/decoded limits.
- HAR `request.postData.params` хранится отдельно от Body с ordinal, name, value, fileName, contentType и comment. Параметры не реконструируют отсутствующее body.
- HAR request/response cookies сохраняются отдельно от HTTP headers с ordinal, name/value, path/domain/expires/httpOnly/secure/comment.
- `content.compression` хранится отдельно в Body metadata; это не объявляется доказательством wire-level compression.
- ImportRun и ImportSummary, safe diagnostics, повторный импорт, idempotency и защита от противоречивых NormalizedMessage при Core identity conflict.
- Resource limits и partial import с provenance для всех обнаруженных entries до абсолютного hard ceiling.

## max_entries и Provenance

`max_entries` — per-run budget нормализации, а не предел обнаружения source records. Если количество entries не превышает абсолютный hard ceiling 100,000, Occurrence и ReceiptOccurrenceLink создаются для всех обнаруженных позиций до обработки сообщений. Нормализуются только первые `max_entries`; результат получает `partial`, diagnostic `entry_limit` и точный `skipped_records`.

При количестве entries выше абсолютного ceiling импорт завершается с artifact-level diagnostic `entry_hard_limit` до allocation Occurrences. Это защитная граница памяти; в таком случае Core сохраняет receipt, но record-level provenance не создаётся. Этот крайний сценарий явно отражён тестом и остаётся ограничением текущего bounded in-memory дизайна.

## Проверки

- Полный pytest на Python 3.12.6: **53 passed**.
- Ruff: **All checks passed**.
- compileall: passed.
- `git diff --check`: passed для tracked changes.
- Отдельная whitespace/final-newline проверка всех новых файлов и synthetic fixture: passed.
- Secret-signature scan implementation/tests: совпадений по выбранным private-key, AWS/GitHub/Slack token и JWT signatures не обнаружено.
- Тесты проверяют params с/без postData.text, request/response cookies и атрибуты, отсутствие секретов в diagnostics, compression metadata, повторный импорт, per-run max_entries и hard ceiling.
- Core Identity v2 и package version не менялись.

## Ограничения

- Использован только ручной synthetic HAR fixture; совместимость с конкретными версиями Chrome/Firefox/Edge ещё не проверена.
- HAR может содержать exporter-normalized, sanitized, распакованные или усечённые представления. Импортёр не доказывает wire-level fidelity.
- При превышении max_body сохраняются размер и причина, но не префикс body.
- Deadline проверяется на границах чтения и обработки entries; отдельный блокирующий read/JSON parse/обработка одной записи не прерываются принудительно.
- При превышении абсолютного hard ceiling 100,000 entries provenance не выделяется; возвращается artifact-level failure.
- Импортёр доступен как Python API; CLI workflow и persistent storage не реализованы.

## Вне объёма

Core Identity changes, SQLite, ArtifactStore, Raw HTTP/Burp/ZAP/Caido adapters, proxy/capture, сетевые действия, WAF/response classification и vulnerability engines.

## Следующий этап

Спроектировать PHASE 10 — HTTP Inventory & Endpoint Analysis, включая CLI workflow. Группировка должна сохранять source provenance, различать наблюдавшийся endpoint и inferred operation и не интерпретировать HTTP 200 как доказательство успешной бизнес-операции.
