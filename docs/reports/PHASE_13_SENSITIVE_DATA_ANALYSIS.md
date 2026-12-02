# PHASE 13 — Sensitive Data & Secret Analysis

**Дата:** 2026-12-02
**Статус:** реализовано, независимо проверено и опубликовано в GitHub; integration commit `39ff8170a8369f0fe633adf18ef529dd51a9b563`, remote `main` SHA `6531f26e284502a260fdf2bc17019b19f50c0a32`.
**Baseline:** 97ffd48ab931a863397534d6a92fb8100e333f69.
**Runtime:** Python 3.12.6 x64.

## 1. Цель и границы

Добавлен отдельный LEVEL 1 offline analyzer `srf.analyzers.sensitive_data.analyze_sensitive_data(import_result, options)`. Он принимает immutable HAR `ImportResult`, не выполняет network I/O, не изменяет исходный артефакт или ResearchCase, не проверяет validity/ownership credentials и не создаёт Findings. CLI workflow и persistent storage не добавлялись.

Анализируются request/response headers, structured и header cookies, URL userinfo/query/fragment/path, HAR `postData.params` и полностью доступные textual bodies. Поддерживаются named credentials, Bearer/Basic, JWT/PEM candidates, известные token prefixes, email/phone/SSN/SNILS/IP hints, Luhn-valid payment cards и MOD-97 IBAN.

## 2. Privacy и Provenance

Output содержит deterministic evidence IDs, текущий occurrence ID, canonical message ID, проверенный HAR source selector, direction/source field, safe field name/JSON Pointer, detector/class/confidence/severity, optional body offsets и constant `[REDACTED]`.

Raw credentials, tokens, cookies, URL, body excerpts, private-key material, untrusted selectors и importer exception text не возвращаются. Importer diagnostic code/stage и source field names проходят allowlist/sanitization. Значения используются только внутри локального процесса для pattern matching.

Перед анализом проверяются canonical receipt, occurrence, ReceiptOccurrenceLink, canonical ProtocolMessage, HAR protocol/direction и source selector. Partial, unavailable, truncated, conflicting-charset и unsupported media/body states не трактуются как полный анализ.

## 3. Resource limits и cross-phase hardening

Добавлены charset allowlists/conflict detection, URL/path/body/candidate/JSON/cookie/parameter/evidence/diagnostic limits, strict decoding, bounded JSON traversal и match caps. Oversized или неоднозначный источник приводит к safe diagnostic и partial result.

Во время независимого review устранены и покрыты regression tests:
- Sensitive Data: occurrence attribution, evidence ID collisions, unsafe selectors/diagnostics, sensitive field-name echo, cookie ordinal collision, unbounded cookie parsing, charset bypass, oversized PEM/JWT candidates и PII в encoded URL path/fragment.
- HTTP Inventory: URL cap, safe parameter-name projection, validated source selectors и occurrence-specific evidence references.
- Semantic Response: charset allowlist/conflict handling, diagnostic allowlist/cap, validated selectors, occurrence-specific evidence IDs и conservative pairing.
- Identity & Authorization: occurrence-aware signals, candidate byte budget, URL/credential limits, selector validation и safe diagnostics.

Core и HAR adapter не менялись. Изменения предыдущих analyzers ограничены Provenance, privacy и resource-limit hardening; новая функциональность для них не добавлялась.

## 4. Проверки

- `tests/test_sensitive_data.py`: **51 passed**.
- `tests/test_http_inventory.py`: 20 tests.
- `tests/test_semantic_response.py`: 38 tests.
- `tests/test_identity_authorization.py`: 47 tests.
- Полный `pytest -q -p no:cacheprovider`: **209 passed**.
- `ruff check .`: All checks passed.
- `ruff format --check` для изменённых analyzer/CLI/test paths: 10 files already formatted.
- `compileall -q src tests`: passed.
- `git diff --check`: passed; отдельная проверка новых файлов выполняется перед staging.
- Использованы только synthetic fixtures. Реальные browser exports не проверялись.

Полный `ruff format --check .` дополнительно отмечает два неизменённых baseline-файла PHASE 09: `src/srf/integrations/http/har.py` и `tests/test_har_import.py`. Они не форматировались в рамках PHASE 13, чтобы не включать несвязанные изменения.

## 5. Ограничения и следующий этап

Pattern match — candidate, не доказательство валидности секрета или принадлежности данных реальному лицу. Не реализованы secret verification, external breach lookup, entropy-only detection, NLP/NER, OCR, PDF/Office, JavaScript source maps, Android artifacts и sanitized export pipeline. Отсутствие detection не доказывает отсутствие чувствительных данных.

Следующий этап по roadmap — PHASE 14 Business Logic & Stateful Analysis. Перед реализацией требуется отдельный контракт состояний/событий, правил корреляции, пропусков и неопределённости; SQLite, network activity и vulnerability verdicts не входят автоматически в этот этап.
