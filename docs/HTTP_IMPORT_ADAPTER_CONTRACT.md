# PHASE 08 — Format-Agnostic HTTP Import Contract

**Статус:** Accepted architecture contract (PHASE 08)
**Дата:** 2026-12-01
**Объём:** архитектурный контракт импорта; реализация адаптеров не входит.

## 1. Цель и продуктовая граница

SRF — самостоятельная local-first Post-Capture Security Intelligence Platform. Он анализирует уже собранные локальные материалы и не зависит от запущенного Burp Suite, OWASP ZAP, Caido или другого внешнего инструмента.

PHASE 08 определяет общий контракт, через который SRF принимает HTTP-артефакты разных форматов. Ни один vendor-specific формат не является обязательным или заранее назначенным первым адаптером.

Возможные семейства входов:

- стандартизированные форматы обмена, например HAR;
- Raw HTTP message или явно ограниченные наборы сообщений;
- локальные экспорты инструментов исследования, включая Burp Suite, ZAP, Caido и другие;
- будущие структурированные источники, если они могут быть представлены через тот же контракт.

Каждый формат и его dialect реализуются отдельным необязательным adapter. SRF не запускает и не управляет сторонними инструментами, не требует их API и не включает их в обязательные runtime dependencies.

### Не входит в PHASE 08

- Реализация любого importer или изменение Python Core.
- Собственный proxy, TLS interception или механизм live traffic capture.
- Сетевые запросы, DNS, redirect following и active verification.
- SQLite, постоянное хранилище и управление жизненным циклом файлов.
- WAF detection, response classification, XSS/SQLi analysis и другие Security Engines.
- Импорт PCAP, TLS key logs, HTTP/2/HTTP/3 wire capture, WebSocket и gRPC. Эти форматы могут быть рассмотрены отдельно, если появится практическая необходимость.

## 2. Термины и уровни представления

Термин «raw HTTP» нельзя использовать для любого представления, полученного из экспорта.

| Уровень | Определение |
| --- | --- |
| Original Artifact Bytes | Точные байты выбранного локального файла/потока до разбора и преобразований. |
| ArtifactBlob | Core identity оригинальных байтов: SHA-256 и размер. Текущая модель Core не хранит сами байты и не является ArtifactStore. |
| ArtifactReceipt | Отдельный факт поступления оригинального артефакта в ResearchCase. |
| Source Record | Логическая запись, выделенная из контейнера конкретного формата. |
| SourceRecordOccurrence | Core identity конкретного вхождения Source Record в оригинальном артефакте. |
| Embedded Message Bytes | Байты HTTP message, реально вложенные в Source Record и извлечённые без реконструкции. |
| Exported Structured Fields | Поля, которые экспортёр сохранил отдельно: URL, method, status, headers, timings, body text и т. п. |
| Normalized HTTP Message | Общая модель SRF, построенная из Embedded Message Bytes и/или Exported Structured Fields с provenance каждого значения. |
| Derived Representation | Отдельное декодированное, распакованное, текстовое, разобранное или redacted представление. |

Для каждого Normalized HTTP Message фиксируется fidelity:

- **verbatim_embedded** — байты сообщения действительно присутствовали в source record и извлечены без изменения.
- **exporter_normalized** — источник уже изменил исходное HTTP-представление, например удалил transfer framing, распаковал body или преобразовал charset.
- **reconstructed** — сообщение собрано из структурированных полей; исходные HTTP message bytes недоступны.
- **unknown** — точность представления установить нельзя.

Наличие HAR или экспорта стороннего инструмента само по себе не доказывает wire-level fidelity. SRF не должен утверждать, что получил исходный сетевой поток, если источник сохранил только нормализованные поля.

## 3. Архитектурные слои

Общий pipeline:

1. **Local Artifact Reader** — принимает локальный path или открытый binary stream, применяет ограничения чтения и получает Original Artifact Bytes.
2. **Artifact Registration** — вычисляет ArtifactBlob SHA-256 и регистрирует ArtifactReceipt по существующим правилам Core.
3. **Format Detection / Selection** — определяет подходящий adapter/profile по bounded probe либо использует явно заданный пользователем формат. При неоднозначности не угадывает.
4. **Format Adapter** — разбирает контейнер конкретного формата и перечисляет Source Records с устойчивыми locators.
5. **Message Extraction** — извлекает Embedded Message Bytes и Exported Structured Fields. Не реконструирует отсутствующие данные молча.
6. **Protocol Parsing / Normalization** — преобразует доступные данные в общую HTTP-модель, сохраняя исходные представления и историю преобразований.
7. **Core Registration** — создаёт или повторно использует SourceRecordOccurrence, ReceiptOccurrenceLink и Core ProtocolMessage.
8. **Import Result** — возвращает обновлённый ResearchCase, нормализованные сообщения, provenance, диагностику и статистику.

Format Adapter отвечает за формат контейнера и его поля. Общий HTTP parser/normalizer переиспользуется там, где источник действительно предоставляет HTTP message bytes. Vendor-specific особенности не должны проникать в Core identity model.

Каждый adapter объявляет собственные:
- стабильный adapter identifier и версию;
- format/dialect identifier и версию профиля;
- locator profile;
- поддерживаемые и неподдерживаемые возможности;
- fidelity и ограничения каждого представления;
- parser/schema version;
- resource limits и безопасные diagnostics.

Версия реализации parser не входит в identity SourceRecordOccurrence или ProtocolMessage. Изменение семантики locator требует новой версии locator profile.

## 4. Обязательные инварианты

1. SHA-256 вычисляется по Original Artifact Bytes до JSON/XML parsing, Base64 decoding, decompression, charset conversion или redaction.
2. Оригинальные байты не заменяются нормализованным сообщением или Derived Representation.
3. ArtifactBlob — identity/metadata, а не обещание долговременного хранения оригинала.
4. Каждый Source Record, граница которого достоверно установлена, получает locator до фильтрации, сортировки, дедупликации и попытки разбора.
5. Ошибка разбора не меняет позиции следующих Source Records.
6. SourceRecordOccurrence ID зависит от case, ArtifactBlob, versioned locator profile и исходной position; версия parser не участвует.
7. Новый ArtifactReceipt отражает отдельный факт поступления. Новый registration key создаёт новый Receipt, но повторно использует те же Occurrences и создаёт ReceiptOccurrenceLink.
8. Повтор с тем же registration key, теми же байтами и source сохраняет существующую Core idempotency.
9. Одинаковые записи в разных позициях одного артефакта остаются разными Occurrences.
10. При повторном импорте совпадающий ProtocolMessage ID переиспользуется без дубля. Если новая интерпретация того же ID отличается от уже принятого Core message, не перезаписывать его молча; сохранить отдельное представление ImportRun и диагностировать конфликт. Повторяющиеся HTTP headers и их порядок не сворачиваются в dictionary и не объединяются автоматически.
11. Отсутствующее, пустое, недоступное, усечённое и ошибочно разобранное body — разные состояния.
12. Ошибка одной записи не должна молча удалять остальные корректные записи.
13. Импорт не обращается к целевому приложению и не следует по redirect.
14. Unknown не преобразуется в False, а отсутствие данных в экспорте не трактуется как отсутствие события.
15. Разные source records не объединяются в один exchange только по URL, времени, IP, сходству body или другим эвристикам.

## 5. Identity и locator profiles

В Core PHASE 07.1 SourceRecordOccurrence.position — неотрицательное целое число, а locator_profile — versioned namespace, определяющий семантику position.

Правила:

- Каждый adapter/profile определяет locator на основании исходной структуры формата: исходного порядка массива/элементов, номера записи или другого воспроизводимого source locator.
- Locator назначается до фильтрации и разбора. Неподдерживаемые и повреждённые записи учитываются, если их граница установлена.
- Не сортировать исходные записи по timestamp, URL, status или другим полям до назначения position.
- Locator не зависит от версии parser. Изменение способа перечисления записей требует нового locator profile.
- Если границу Source Record нельзя установить достоверно, не создавать фиктивный position. Вернуть artifact-level diagnostic либо diagnostic для доступного фрагмента.
- Примеры возможных профилей: HAR entry index, индекс элемента конкретного XML export dialect, индекс записи в явно заданном bundle, single-message Raw HTTP profile. Это примеры, не утверждённый список первого релиза.
- Для одного и того же содержимого в разных форматах могут быть разные Occurrence IDs: provenance этих экспортов различается. Сходство содержания может стать гипотезой связи, но не поводом сливать provenance.

### ProtocolMessage position

Core ProtocolMessage ID строится по anchor occurrence и целочисленной position. Если message ссылается на несколько Occurrences, их порядок в occurrence_ids должен быть детерминирован; первый элемент является anchor для ID. Поэтому adapter обязан определить устойчивые message slots внутри Source Record:

- position уникальна в пределах anchor occurrence для всех направлений и потоков;
- slot определяется source profile, а не порядком успешного извлечения;
- если request/response отсутствует или не разобран, slot другого сообщения не сдвигается;
- формат с несколькими сообщениями в одной записи обязан задать детерминированную общую нумерацию;
- если стабильную нумерацию определить нельзя, adapter возвращает partial/unsupported diagnostic, а не угадывает.

Для простого профиля с одним request и одним response можно определить slots 0 и 1 соответственно. Это пример профиля, а не универсальное правило для всех форматов.

## 6. Общая HTTP-модель

### 6.1 Exchange и сообщения

Normalized HTTP Exchange группирует только сообщения, которые Source Record явно связывает в один обмен.

- Request и Response являются отдельными Normalized HTTP Messages.
- Допускается request без response, response без доступного request и промежуточный ответ, если это поддерживает исходный формат.
- Для source record с одним сообщением exchange содержит только это сообщение.
- Не объединять разные Source Records по близости timestamp, URL, IP, connection label или сходству body.
- Redirect chain не подтверждается без явной связи из источника или отдельного evidence.

### 6.2 Normalized HTTP Message

Для каждого сообщения хранить, насколько это доступно:

- direction: request / response / inbound / outbound / unknown;
- protocol и protocol version отдельно;
- request method и request target либо response status/reason; исходный URL, scheme/authority/path/query, где доступны, без подмены исходной строки каноническим представлением;
- headers как упорядоченную последовательность;
- Body View и его completeness;
- timing values с source и precision;
- fidelity и provenance selectors;
- parse status и ограничения видимости;
- Core ProtocolMessage ID, к которому привязано это нормализованное сообщение.

Core ProtocolMessage остаётся компактной identity/provenance envelope: текущая модель содержит occurrence references, protocol, direction, exchange, stream, position и timing, но не HTTP headers и body. Полная HTTP-модель остаётся отдельным import-layer объектом. Не расширять Core ради полей конкретного формата без отдельного архитектурного решения.

### 6.3 Headers

Headers — ordered collection, а не mapping.

Каждая запись сохраняет:
- ordinal;
- исходное имя и регистр, если доступны;
- исходное значение;
- байтовое представление, если источник действительно его предоставляет;
- source selector и fidelity.

Повторяющиеся имена сохраняются отдельными элементами. Нельзя автоматически объединять Set-Cookie, Cookie, Authorization, Warning или любые другие поля. Семантическая интерпретация выполняется отдельным анализатором с учётом правил конкретного header.

Если exporter предоставляет только структурированный список name/value, это exporter-provided representation, а не исходные wire bytes.

### 6.4 Body и доступность

Body должен различать:
- present с ненулевой длиной;
- present с явно нулевой длиной;
- unavailable / not exported;
- omitted;
- truncated;
- parse_error;
- not_applicable;
- unknown.

Для каждого доступного Body View отдельно фиксировать:
- исходные доступные bytes либо текстовое поле exporter;
- заявленный Content-Type и charset;
- Transfer-Encoding и Content-Encoding;
- заявленную длину и фактически доступную длину;
- Base64 marker, если он предусмотрен форматом;
- transformation history;
- fidelity и completeness.

Структурированные параметры формы/JSON не заменяют отсутствующее body. Если исходный body недоступен, параметры остаются отдельным Exported Structured Fields view.

## 7. Decoding и derived representations

1. Base64 decoding выполнять только при явном marker/правиле выбранного format profile. Результат является отдельным Derived Representation.
2. Transfer-Encoding и Content-Encoding — разные свойства. Не смешивать HTTP message framing с content coding.
3. Chunked framing разбирать только когда источник действительно предоставляет message bytes с chunked framing. Для Transfer-Encoding: gzip, chunked сначала снимается chunked framing, затем gzip.
4. Content-Encoding decompression создаёт отдельный derived body; исходные доступные bytes сохраняются. Неизвестную кодировку не угадывать.
5. Charset conversion создаёт отдельный text view. Ошибки декодирования фиксировать; не использовать lossy errors=ignore и не подменять исходные bytes.
6. Не декодировать повторно данные, которые exporter уже представил как decompressed, unchunked или transcoded.
7. Ограничивать размер результата и коэффициент decompression. При превышении лимита сохранить доступное исходное представление и отметить derived view как unavailable/limit_exceeded.
8. Несовпадение Content-Length и экспортных size/bodySize/compression metadata сохранять как discrepancy, а не исправлять исходные значения.
9. Нельзя заявлять verbatim fidelity для reconstructed или exporter-normalized body.

## 8. Семейства источников и форматов-кандидатов

Этот раздел фиксирует кандидатов для оценки, но не устанавливает приоритет реализации.

### 8.1 HAR 1.2

HAR — стандартизированный JSON формат с log.entries, request/response и timing metadata.

При создании отдельного профиля проверить:
- исходные file bytes и UTF-8/BOM handling;
- порядок entries и arrays headers;
- повторяющиеся headers;
- доступность request/response body;
- content.text и явное Base64 encoding;
- случаи, когда exporter уже декодировал, распаковал или преобразовал body;
- startedDateTime, duration и timing precision;
- redirectURL и отсутствие доказанной связи со следующим entry;
- duplicate JSON keys и некорректные entries.

HAR не гарантирует сохранение исходных HTTP message bytes или wire framing.

### 8.2 Raw HTTP

Raw HTTP profile должен явно задавать:
- HTTP version/protocol, если известны;
- direction;
- границу одного сообщения или явно описанного bundle;
- способ представления нескольких сообщений;
- источник и достоверность framing.

Для первого минимального профиля может быть выбран один HTTP/1.x message на artifact, но это решение принимается после проверки реальных локальных материалов. Конкатенированные потоки нельзя разбирать эвристически, если границы сообщений неоднозначны. HTTP/2 и HTTP/3 не являются текстовым HTTP/1.x и требуют отдельных структурированных профилей.

### 8.3 Экспорты сторонних инструментов

Burp Suite, OWASP ZAP, Caido и другие инструменты могут быть необязательными источниками.

Для каждого инструмента:
- каждый export dialect/version рассматривается отдельно;
- traffic export, issue/report export и session/project export не считаются одним форматом;
- adapter не требует установленного или запущенного инструмента;
- доступность исходных message bytes и metadata проверяется на конкретном export profile;
- версия инструмента и формат экспорта фиксируются в ImportRun.

Поддержка одного экспорта не означает автоматическую поддержку всех экспортов этого инструмента.

## 9. Import pipeline и результат

Общий сценарий:

1. Принять только локальный path или локальный binary stream. URL и сетевые источники не принимаются.
2. Прочитать Original Artifact Bytes в пределах resource limits и вычислить ArtifactBlob SHA-256. Если полный артефакт прочитать нельзя, вернуть безопасную ошибку до регистрации: хеш прочитанного префикса не является ID полного артефакта.
3. Зарегистрировать ArtifactReceipt через Core registration semantics.
4. Определить adapter/profile по bounded probe или явному выбору. При неоднозначности запросить выбор, не угадывать.
5. Перечислить Source Records в исходном порядке и назначить locators.
6. Для каждого достоверно выделенного Source Record создать/повторно использовать SourceRecordOccurrence и ReceiptOccurrenceLink, даже если его последующий parsing завершится ошибкой.
7. Извлечь доступные message bytes и structured fields; request и response обрабатывать независимо.
8. Создать Core ProtocolMessage references с устойчивыми message slots.
9. Создать Normalized HTTP Messages/Exchanges и diagnostics, не теряя исходные representation levels.
10. Вернуть immutable ImportResult с обновлённым ResearchCase и нормализованными сообщениями.

### ImportResult и граница хранения

ImportResult концептуально содержит:
- новый immutable ResearchCase;
- ArtifactBlob/ArtifactReceipt references;
- added/reused SourceRecordOccurrences и ReceiptOccurrenceLinks;
- Core ProtocolMessage references;
- Normalized HTTP Exchanges, связанные с Core ProtocolMessage IDs;
- ImportRun metadata;
- diagnostics и counts;
- локальную ссылку/handle на оригинальный артефакт, если она доступна.

Нормализованные HTTP messages не помещаются искусственно в Core ProtocolMessage: текущая Core модель не содержит headers/body.

До появления отдельного ArtifactStore и решения о хранении HTTP-specific objects ImportResult является in-memory результатом. ArtifactBlob хранит только digest/size. Импортёр не копирует, не перемещает и не удаляет исходный файл; пользователь сохраняет его локально. Долговременная доступность Evidence пока не гарантируется.

## 10. Redirects, timing и корреляция

- Импортёр не отправляет запросы и не выполняет redirect following.
- Location и redirectURL являются наблюдаемыми значениями, но не доказывают, что клиент перешёл по адресу.
- Следующий request может быть possible redirect candidate. Подтверждённая цепочка требует явного exporter linkage или отдельного evidence.
- Разные Source Records не объединяются по времени или URL.
- Timing хранит исходный timestamp, duration, precision и source отдельно. Вычисленные значения имеют явный derived marker.
- Неизвестные часы, разница часовых контекстов и timing uncertainty сохраняются. Близость или перекрытие временных интервалов не доказывает race condition.

## 11. Partial и corrupt imports

ImportResult имеет общий статус:
- **complete** — все достоверно обнаруженные records обработаны без record-level errors и unsupported records;
- **partial** — имеются достоверно выделенные records, но есть ошибки, неполнота или unsupported records; допустимо, что ни одна запись не дала полностью разобранного сообщения;
- **failed** — artifact-level failure не позволил достоверно перечислить Source Records.

Статус complete относится к обработке доступного экспорта, а не доказывает полноту захвата реального трафика. Отсутствие body в корректном по формату экспорте отражается отдельно в доступности соответствующего Body View.

Каждая diagnostic включает:
- stable error code;
- stage: detection / container parse / record parse / message parse / body transform / validation;
- source locator, если он достоверно известен;
- severity;
- короткое безопасное сообщение без raw body, токенов, Cookies и секретных значений.

Правила:
- Ошибка одной записи не отменяет успешный импорт других записей.
- Если record boundary известна, Occurrence создаётся даже при parse_error.
- Если граница не известна, не выдумывать position.
- Ошибка response не стирает корректный request той же записи и наоборот.
- Unsupported record не пропускается молча.
- Artifact-level diagnostic может существовать без Occurrence, если контейнер невозможно безопасно перечислить.
- Отсутствие response/body не означает, что приложение не вернуло response/body; это может быть ограничение экспорта.

## 12. Безопасность и offline ограничения

- Принимать только локальные файлы и локальные streams.
- Не обращаться к URL, DNS, proxy, целевому приложению или внешним ресурсам.
- Не исполнять JavaScript, HTML, macros или содержимое body.
- Не разрешать XXE, external DTD, XInclude и внешние schema fetch.
- Ограничивать artifact size, record count, XML depth, JSON nesting, body size, decompressed size, decompression ratio и processing time. Численные defaults выбрать и протестировать при реализации; unbounded limits запрещены.
- Ошибки и логи не должны содержать request/response body, Authorization, Cookie, JWT, API keys или PII.
- Redaction создаёт отдельную Derived Representation и не меняет оригинал.
- Adapter dependencies должны быть локальными и явно объявленными. Никакая зависимость от Burp/ZAP/Caido runtime/API не допускается.
- LEVEL 1/2 не создают сетевых соединений. LEVEL 3 не является частью Import Adapter.
- SQLite и cloud services не требуются.

## 13. Концептуальный интерфейс

- **probe(source_metadata, bounded_prefix)** — возвращает supported/unsupported/ambiguous, adapter/profile и основания. Не выполняет сетевых действий и не читает весь файл без необходимости.
- **import_artifact(research_case, source, options)** — возвращает immutable ImportResult с обновлённым ResearchCase; ошибка до регистрации оставляет входной case неизменным.
- **ImportOptions** — source label, registration key, optional format hint/profile и resource limits.
- **ImportResult** — ResearchCase, normalized exchanges, Core references, ImportRun, diagnostics и counts.
- **ImportRun** — adapter identifier/version, format profile, parser/schema version, безопасные options, время и итоговый статус. Эти значения не входят в Occurrence/ProtocolMessage identity.
- **ImportDiagnostic** — безопасная структурированная ошибка без raw request/response content.
- **AdapterCapabilities** — список поддерживаемых features, fidelity levels, известных ограничений и unsupported cases.

Конкретные Python signatures, классы и dependency choices утверждаются перед реализацией. Adapter не владеет storage, не меняет исходный файл и не скрывает частичные ошибки.

## 14. Критерии приёмки будущих адаптеров

Для каждого format profile обязательны synthetic fixtures и проверки:

1. SHA-256 вычисляется по точным исходным file bytes.
2. Повторный импорт тех же байтов и locator profile даёт те же Occurrence IDs.
3. Новый registration key создаёт новый Receipt и новые ReceiptOccurrenceLinks, но не новые Occurrences.
4. Повтор с тем же registration key сохраняет Core idempotency.
5. Две одинаковые записи в разных позициях имеют разные Occurrence IDs.
6. Ошибочная запись не меняет позиции следующих записей.
7. Repeated headers, original order и casing сохраняются, где доступны.
8. Binary body не декодируется в текст автоматически.
9. Empty body отличается от omitted, unavailable, truncated и parse_error.
10. Base64 decoding выполняется только по marker профиля.
11. Chunked framing и Content-Encoding разделены; исходное доступное представление сохраняется.
12. Уже нормализованное exporter body не декодируется повторно.
13. Redirect не вызывает сетевой запрос и не создаёт неподтверждённую chain.
14. Частичный экспорт возвращает partial status и локализованные diagnostics.
15. Невалидный контейнер возвращает failed status без выдуманных records.
16. XML external entity payload не вызывает file/network access.
17. Resource limits останавливают чрезмерную обработку без потери исходного артефакта.
18. Повторный запуск на том же fixture и той же версии profile/parser даёт воспроизводимый результат.
19. LEVEL 1/2 не создают сетевых соединений.
20. В тестах используются только synthetic fixtures; реальные captures и credentials не коммитятся.

## 15. Выбор первого адаптера — отдельный gate

Общий контракт не назначает обязательный vendor или формат. Порядок реализации фиксируется отдельным decision record после оценки спецификации и доступных синтетических образцов. Ручной synthetic fixture позволяет выбрать предварительный профиль для реализации, но не подтверждает совместимость с конкретным exporter; проверка безопасного фактического экспорта остаётся критерием его приёмки.

Критерии:
1. Практическая частота использования в реальном workflow исследователя.
2. Доступность synthetic export из установленной версии инструмента/формата.
3. Полнота и fidelity: embedded message bytes, repeated headers, binary bodies, timing, redirects, metadata.
4. Документированность формата и стабильность dialect/version.
5. Возможность надёжно назначить Source Record locators и повторно импортировать артефакт.
6. Сложность и безопасность parser, включая partial/corrupt inputs и resource limits.
7. Количество дополнительных зависимостей и пригодность локального offline запуска.
8. Стоимость реализации и возможность покрыть поведение synthetic tests.

Результат выбора фиксируется коротким decision record: выбранный profile, почему он первый, какие данные теряются/недоступны, поддерживаемые функции, ограничения и критерии приёмки. Ни один дополнительный адаптер не становится обязательством. Предварительный выбор для PHASE 09 и его ограничения зафиксированы в [отчёте PHASE 08](reports/PHASE_08_HTTP_IMPORT_CONTRACT.md).

## 16. Открытые решения до реализации

1. HAR 1.2 выбран как предварительный профиль PHASE 09 на основе спецификации и ручного synthetic fixture; совместимость с конкретным браузерным exporter ещё предстоит проверить.
2. Какой минимальный Raw HTTP profile нужен: single-message artifact или явно описанный bundle.
3. На этапе PHASE 09 HTTP-specific normalized objects возвращаются в import-layer ImportResult. Core ProtocolMessage не расширять до отдельного решения.
4. Какие численные resource limits подходят локальному компьютеру и синтетическим stress fixtures.
5. Как обеспечить доступность Original Artifact Bytes и Evidence после завершения процесса; постоянный ArtifactStore не входит в эту фазу.
6. Какие optional parser dependencies оправданы для выбранного первого adapter.

## 17. Нормативные источники

- W3C Web Performance Working Group, [HTTP Archive (HAR) 1.2](https://github.com/w3c/web-performance/blob/gh-pages/specs/HAR/Overview.html): структура log/entries, request/response, headers, content и timings.
- IETF, [RFC 9112 — HTTP/1.1](https://www.rfc-editor.org/rfc/rfc9112.html): HTTP/1.1 message syntax, framing, Transfer-Encoding, chunked и incomplete messages.
- IETF, [RFC 9110 — HTTP Semantics](https://www.rfc-editor.org/rfc/rfc9110.html): HTTP fields, representation metadata и Content-Encoding.

---

**PHASE 08 deliverable:** format-agnostic import contract only. No importer code, database, proxy/capture functionality, network functionality or security engines are authorized by this document.
