# PHASE 08 — Format-Agnostic HTTP Import Contract

**Дата:** 2026-12-01

**Статус:** архитектурный контракт согласован; реализация отложена до PHASE 09.

**Baseline:** `17f9b35764c013c403e4e7940e2122d55da074a8`.

## Результат

- Принят [общий контракт](../HTTP_IMPORT_ADAPTER_CONTRACT.md) независимого локального импорта HTTP.
- Отделены формат контейнера, извлечение HTTP, нормализация и Core identity/provenance.
- Зафиксированы требования к неизменяемым исходным байтам, детерминированным source locators, message slots, повторяющимся headers, binary/text views и независимым состояниям доступности.
- Уточнены безопасная диагностика, partial imports, ограничения обработки и запрет сетевых действий.
- Согласованы архитектурные документы и правила работы ChatGPT/Codex.

## Решение для первого профиля PHASE 09

**Предварительный выбор: HAR 1.2, locator profile `har-1.2-entry-index.v1`.** HAR доступен независимо от специализированного proxy и содержит структурированные пары request/response, повторяющиеся headers и timings. Raw HTTP полезен для byte-level fidelity, но отдельные сообщения не дают готовой связи request/response. Tool-specific exports требуют отдельной проверки dialect; на этом этапе они не обязательны.

Основания: [HAR 1.2 format](https://webperfwg.org/specs/HAR/Overview.html), [Chrome DevTools Network reference](https://developer.chrome.com/docs/devtools/network/reference). Chrome sanitized HAR может исключать чувствительные заголовки; отсутствие поля не доказывает отсутствие аутентификации. HAR content может быть декодирован экспортёром; исходный wire framing не гарантируется.

Reference fixture: `tests/fixtures/http/synthetic_har_1_2.json`. Он составлен вручную по структуре спецификации, содержит только синтетические записи на reserved .invalid hostname, пары HTTP, повторяющиеся headers, Base64 body, redirect и отсутствующий content.text, а также повтор одинаковой записи. Это НЕ файл из реального browser exporter и не доказательство совместимости с конкретной версией браузера. До такой compatibility claim требуется проверить безопасный синтетический экспорт браузера.

## Границы следующей реализации

Один HAR 1.2 profile, нулевой исходный индекс log.entries, request slot 0, response slot 1 независимо от наличия второй стороны. Нормализованные HTTP объекты остаются в import-layer ImportResult; Core ProtocolMessage не расширяется. Новый receipt при повторном импорте связывается с прежними occurrences; ProtocolMessage не дублируется. Resource limits и безопасные diagnostics обязательны.

Не входят: Raw HTTP parser, Burp/ZAP/Caido adapters, HTTP wire reconstruction, SQLite, proxy/capture, активные сетевые действия, vulnerability engines. Package version неизменна. Codex High для реализации в нескольких связанных файлах, отдельная независимая приёмка ChatGPT.

## Проверки

- Локальная проверка Python 3.12.6: pytest 33 passed in 1.33s; Ruff — All checks passed; git diff --check (tracked changes) — без замечаний.
- Синтетический fixture успешно прочитан стандартным JSON parser: проверены четыре записи, повтор записи, повторяющиеся headers, Base64 binary body, redirect и отсутствие content.text.
- Предварительный скан всех кандидатных файлов: совпадений по выбранным сигнатурам приватных ключей, GitHub/AWS/Slack tokens и JWT нет. В fixture использованы только искусственные данные.
- Результаты проверок Core не являются проверкой ещё не реализованного HTTP importer.
