# PHASE 13 — Sensitive Data & Secret Analysis Contract

**Статус:** проектный контракт v1 для offline analyzer
**Вход:** immutable `ImportResult` из HAR 1.2 adapter
**Уровень:** LEVEL 1 — Passive Analysis
**Граница:** обнаружение потенциально чувствительных значений и безопасные redaction references; не vulnerability verdict

## 1. Цель

Analyzer помогает исследователю находить секреты и персональные/финансовые данные в уже собранном HTTP traffic, не копируя найденные значения в результаты анализа.

Приоритет:
- authentication credentials и session artifacts;
- API keys и известные token formats;
- JWT compact tokens и private-key PEM blocks;
- secrets в headers, cookies, URL, form parameters и textual bodies;
- PII: email, phone, government identifier и явно названные identity fields;
- финансовые данные: payment card и IBAN.

Каждое обнаружение — Sensitive Data Evidence с source provenance, detector, классификацией и redaction marker. Оно не означает, что данные действительно принадлежат реальному лицу, активны или эксплуатируемы.

## 2. Архитектурные границы

Analyzer:
- принимает immutable `ImportResult`, не HAR JSON;
- анализирует request и response messages;
- проверяет receipt, occurrence, ReceiptOccurrenceLink и canonical ProtocolMessage;
- работает только локально и не выполняет network I/O;
- не изменяет ResearchCase/Core IdentityContext;
- не создаёт Observation, Claim, Finding или vulnerability verdict;
- не пишет данные на диск и не использует persistent storage.

Core, HAR adapter и существующие analyzers не должны изменяться. API v1 доступен как Python API; CLI workflow не добавляется.

## 3. Источники данных

### 3.1 Headers
- Все повторяющиеся headers рассматриваются отдельно по ordinal.
- Known credential header names включают Authorization, Proxy-Authorization, Cookie, Set-Cookie, X-API-Key, API-Key, X-Auth-Token, X-Access-Token, X-Refresh-Token, X-CSRF-Token и X-XSRF-TOKEN.
- Значения не копируются. Для Authorization допускается сообщать только тип credential и наличие JWT-shaped token.
- Cookie/Set-Cookie parsing не должен включать cookie values в output.
- Header cookie segments и structured HAR cookies используют общий лимит 256 элементов на message; oversized Cookie/Set-Cookie header не разбирается.

### 3.2 Structured cookies
- Анализируются HAR request и response cookies.
- Session/auth cookie names рассматриваются как credential hints.
- Остальные cookie values сканируются только на подтверждаемые token/PII patterns.
- Наличие Set-Cookie не доказывает создание или действительность сессии.

### 3.3 URL
- URL userinfo, query, fragment и path могут содержать credentials или PII.
- Query/fragment parameters обрабатываются с bounded parsing и UTF-8 strict decoding.
- Path segments percent-decode-ятся строго перед pattern matching; исходный path и decoded values не возвращаются.
- URL ограничен 1 MiB на message, число path segments — 128 по умолчанию.
- Имена полей могут использоваться для классификации, значения никогда не возвращаются.
- Исходный URL не попадает в result или diagnostics.

### 3.4 Form parameters
- HAR postData.params анализируется по имени и значению.
- Повторяющиеся параметры сохраняют ordinal.
- Значения и file names не копируются в результат.

### 3.5 Bodies
- Полностью доступные textual bodies сканируются в пределах byte limits.
- JSON и application/*+json разбираются ограниченным parser с duplicate-key preservation; nested objects/arrays обходятся в пределах depth/node limits.
- В JSON чувствительные field names классифицируют соответствующие scalar values; generic string patterns также применяются к значениям.
- Text, HTML, JavaScript, XML, URL-encoded и другие явно текстовые media types могут сканироваться bounded pattern rules.
- Binary, неизвестные media types, conflicting Content-Type/charset, неизвестные charset и unavailable/truncated bodies не интерпретируются как текст.
- Charset allowlist применяется и к decoded bytes, и к exporter-provided text; неизвестная или противоречивая charset не обходится через уже декодированное поле text.
- Частично усечённый body никогда не используется для классификации.

## 4. Классы и детекторы v1

### Credentials / secrets
- sensitive field names: password/passwd, secret, api_key/apikey, access_token, refresh_token, id_token, client_secret, authorization, session token, private_key, connection string;
- Authorization Bearer/Basic credentials;
- compact JWT shape с проверкой JSON header/payload structure, без signature verification;
- private key PEM markers;
- high-confidence recognizable formats: GitHub token prefixes, Slack token prefixes, Google API key prefix, AWS access-key identifier, Stripe secret/restricted key prefixes;
- generic key=value / header-like secret assignments в textual bodies.

JWT claims, issuer, audience, expiry, signature и algorithm trust не валидируются. JWT recognition не является authentication verification. AWS access-key identifier сам по себе не доказывает наличие соответствующего secret key или действующего доступа.

### Personal data
- email address;
- phone-like values с консервативными форматными условиями;
- SSN/SNILS-like identifiers только по строгому shape;
- values в явно названных PII fields: phone, email, first/last/full/given/family name, birth date, passport, national/tax identifier, address, postal code, IP address.

Generic `name`, `id`, arbitrary decimal identifiers и обычные числа не классифицируются как PII только по форме.

### Financial data
- payment card number только при 13–19 цифрах и успешной Luhn validation;
- IBAN только при проверке структуры и MOD-97 checksum;
- явно названные card/CVV/IBAN/bank-account fields.

CVV и другие короткие числа не классифицируются без контекстного field name.

## 5. Safe output и masking

Запрещено включать в output:
- raw credentials, tokens, passwords, API keys или private-key material;
- raw cookie/header/query/form/body values;
- raw URL, raw body excerpts или parser exception text;
- value-derived hashes/fingerprints;
- необработанные JSON key strings, если они не проходят safe field-name allowlist;
- untrusted source selectors и importer diagnostic text — selectors проверяются по HAR locator profile, importer diagnostics пропускаются через fixed allowlists.

Каждая запись содержит:
- deterministic evidence ID;
- message/occurrence IDs и source selector;
- direction и source field;
- safe field name/JSON Pointer, если применимо;
- stable detector code;
- data class, sensitive kind, confidence и severity;
- constant redaction marker `[REDACTED]`;
- optional character offsets только для raw textual body matches, без содержимого.

Analyzer не возвращает копию body с применённым masking. Результат сообщает точные source locators и redaction markers; безопасная sanitized export pipeline — отдельный этап. Исходный артефакт остаётся неизменным.

## 6. Provenance

Перед обработкой exchange проверяются:
- receipt существует и совпадает с canonical receipt в ResearchCase;
- occurrence существует, соответствует exchange position и receipt blob;
- receipt имеет ReceiptOccurrenceLink на occurrence;
- каждый message совпадает с canonical Core ProtocolMessage и ссылается на occurrence данного exchange;
- HAR protocol, request/response slot и selector должны соответствовать source position;
- evidence occurrence ID берётся из текущего exchange, а не автоматически из первого occurrence reference сообщения;
- повторные occurrence/message references исключаются.

Невалидный exchange пропускается с safe diagnostic. Нельзя восстанавливать provenance по URL, времени или совпадающим значениям.

## 7. Resource limits

Default limits:
- 100,000 exchanges;
- 10,000 diagnostics;
- 256 evidence records per message;
- 100,000 evidence records per run;
- 512 headers, 256 combined header/structured cookies, 4,096 combined query/fragment/form/body-form parameters per message;
- не более 2 normalized messages per HAR exchange;
- 1 MiB URL и body per message, 128 URL path segments;
- 16 MiB total textual body bytes;
- 64 KiB candidate value, 64 MiB total candidate bytes per run;
- JSON depth 32, 20,000 nodes;
- bounded regex match counts and PEM/JWT candidate lengths.

При превышении лимита затронутый источник/сообщение пропускается, выдаётся stable diagnostic, итоговый status становится partial. Никакой truncated value не классифицируется.

## 8. Result status

- `complete`: все eligible exchanges обработаны; нет provenance/parse/limit diagnostics.
- `partial`: import partial, exchange/message skipped, body unavailable/parse-error/truncated/unsupported/ambiguous, conflicting/unknown charset, malformed text, invalid provenance, unsafe selector или resource limit.
- `failed`: import failed либо отсутствует/не совпадает receipt.

Отсутствие detection не доказывает отсутствие секретов: вывод ограничен поддерживаемыми форматами, allowlists и доступностью экспортированных данных.

## 9. False positives и evidence semantics

- Pattern match — потенциальное чувствительное значение, не доказательство валидности секрета.
- JWT-shaped token — только структурный candidate; подпись не проверяется.
- AWS access-key ID и похожие public identifiers не доказывают secret key exposure.
- Phone-like number — medium-confidence candidate; контекст может быть номером заказа или тестовым значением.
- Email/card/IBAN имеют отдельные format/checksum validation, но это не устанавливает реального владельца или финансовую активность.
- Field-name match может быть placeholder, test fixture или schema example.
- PII classifier не пытается определять имена людей по произвольному тексту.

## 10. Determinism

- Analyzer/ruleset versions фиксированы.
- Evidence IDs вычисляются из версии, occurrence ID, message ID, source locator, detector code и ordinal, не из значения.
- Ordering следует exchange order, message order, source order и match order.
- Нет timestamps, random IDs или environment-dependent fields.
- Повторный запуск с теми же input/options даёт идентичный JSON result.

## 11. Вне объёма

Не реализуются:
- secret validity checks, key verification, credential replay или login attempts;
- JWT signature/issuer/audience/expiry validation;
- external breach databases, SaaS secret scanners или online APIs;
- entropy-only secret detection;
- natural-language named-entity recognition;
- OCR, PDF/Office parsing, PCAP, JavaScript source maps, Android artifacts;
- automatic mutation of source artifact or redacted export generation;
- persistent storage, SQLite, CLI workflow;
- vulnerability findings и active verification.

## 12. Acceptance criteria

1. Analyzer принимает ImportResult и не выполняет network I/O.
2. Receipt/occurrence/link/message provenance, HAR message slot и source selector проверяются.
3. Request и response headers/cookies/URL/form/textual body анализируются в пределах contract.
4. JSON duplicate keys не приводят к потере потенциальных detections.
5. JWT, known token formats, PEM, named secret fields, email, phone, payment card и IBAN имеют synthetic positive/negative fixtures.
6. Percent-encoded path PII, secret-like field names, cookie header budgets, charset conflicts, URL limits и total candidate budget покрыты synthetic tests.
7. Card detection требует Luhn; IBAN detection требует MOD-97.
8. No raw value, URL, body excerpt, token, cookie, unsafe selector, importer exception text или value-derived hash появляется в output/diagnostics.
9. Redaction marker и source locators позволяют исследователю найти значение в локальном оригинале.
10. Partial/truncated/unsupported data не выдаётся как полностью проанализированное.
11. Limits ограничивают CPU/memory amplification.
12. Evidence IDs и output deterministic.
13. Core и HAR adapter остаются неизменными. Предыдущие analyzers могут получить только документированные cross-phase исправления Provenance, privacy и resource limits с regression tests; новая функциональность для них не добавляется.
14. Full pytest, Ruff, compileall и diff checks проходят.
15. Все тесты используют synthetic fixtures; реальные captures не добавляются в Git.
