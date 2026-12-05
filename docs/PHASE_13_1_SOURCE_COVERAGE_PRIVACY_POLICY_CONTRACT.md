# PHASE 13.1 — Source Coverage & Privacy Policy

**v1.0 — Implemented — Local Technical Review Passed — Release Accepted**

Baseline `d50df833b71d8238a019ab4b0fee09b6aa6fee2a`. Потребитель — [PHASE 14.3 v1.0, §§8–11](PHASE_14_3_ADVANCED_STATEFUL_SECURITY_CANDIDATES_CONTRACT.md). Статус принятия потребителя зафиксирован в [итоговом review](reports/PHASE_14_3_ARCHITECTURE_REVIEW.md).

## 1. Назначение

Предлагается локальная операция проверки допустимости одного конкретного применения captured scalar. Она отвечает, что именно проверила версия политики, на каком источнике и с каким исходом. Решение относится только к представлению HAR в данном импорте. Контракт не утверждает безопасность исходных wire bytes, истинность business state или полноту детекции неизвестных форматов секретов.

## 2. Существующая архитектура PHASE 13

В [sensitive_data.py](../src/srf/analyzers/sensitive_data.py) публичная функция `analyze_sensitive_data(result, options)` принимает ImportResult и SensitiveOptions, возвращает SensitiveDataAnalysis с версиями, case/blob/receipt, import_status, status, summary, diagnostics и evidence. Обход находится внутри функции. Перед обходом проверяются receipt и связи; для exchange проверяются позиция и occurrence, для сообщения — canonical Core object, occurrence membership, направление, slot и selector. Один невалидный message может исключить весь exchange.

Внутренняя `scan_value` использует `_field_class` с нормализацией имени и классификацией credential/PII/financial. Для IP действуют дополнительные проверки формата. Для непустых строк запускаются контекстные pattern checks, включая известные токены, JWT, PEM, email, телефонные форматы, Luhn и IBAN. Проверки зависят от типа и контекста. Для non-string существующая ветвь проверяет имя, для null и пустой строки есть ранний выход. Это важно при проектировании положительного результата. Verdict о произвольном числовом значении нельзя вывести из отсутствия string-match.

Внутренняя `add` устраняет повторы, применяет лимиты evidence и формирует evidence ID v1 по версии, occurrence/message, источнику, безопасному имени, ordinal, JSON pointer и detector code. Evidence описывает найденный признак. `_DiagnosticBuffer` дедуплицирует диагностику и резервирует последнее место под diagnostic_limit. При переполнении детали теряются. [Существующий контракт](SENSITIVE_DATA_ANALYSIS_CONTRACT.md) и [отчёт PHASE 13](reports/PHASE_13_SENSITIVE_DATA_ANALYSIS.md) относятся к этому интерфейсу.

## 3. Аудит источников и пробелы coverage

В таблице «проверка» означает фактическое действие baseline при достижении ветви. Для **всех** строк публичный результат позволяет привязать положительный match к occurrence и receipt запуска при валидном импорте. Он не содержит локальной квитанции о доступности, полноте, проверке имени и значения всеми применимыми детекторами, отсутствии прерывания и однозначности источника. Даже при complete и пустом evidence нельзя восстановить эти девять свойств для отдельного запрошенного поля.

| Источник и фактическая ветвь | Что доступно при обходе, как проверяются имя/значение | Почему локальная полнота неизвестна |
| --- | --- | --- |
| Headers, цикл header_values | Request/response, имя и строка, сохранённый header.ordinal, обработка служебных headers | Срез по числу headers; дубли имени и пропуски импорта; match ordinal может кодировать индекс совпадения |
| Cookies, HAR и Cookie/Set-Cookie | Отдельный проход structured cookies и разбор cookie headers, имя и значение | Общий cookie cap, ограничение строки и различное происхождение. Все cookie sources запрещены для business usage |
| URL | Userinfo, path segments, query, fragment; декодированные части, named parameters и сканирование текста | Разбор зависит от компонента, decoding и budgets URL/path/parameters. Нет доказательства полноты произвольного URL locator |
| Structured form | post_data_params, item.name/value и исходный item.ordinal | Остаточный budget после URL parameters. Missing value и metadata файла не подтверждают scalar |
| JSON | Для application/json и +json: object_pairs_hook, обход вложенности, classifier по имени и scalar | Duplicate keys отмечаются, обход evidence продолжается. Scalar ordinal начинается с 1 и считает листья. Глубина/узлы проверяются после loads. При parse/limit возможен text fallback |
| Прочие textual bodies, включая encoded form text | _decode_body проверяет состояние, MIME, charset, байты; scan_value по тексту либо разобранным form pairs | Regex offsets и decoded representation не удостоверяют конкретный structured field; omitted/empty увеличивают skipped без обязательного partial |
| Binary, truncated, недоступные тела | Состояние из Body, отказ от неподдержанной обработки | Нет положительного evidence содержимого. Никакого восстановления wire bytes |

`_media_type` сопоставляет Content-Type headers и body.mime_type, выявляет несовместимые объявления и charset. `_decode_body` строго декодирует поддержанные UTF-8/ASCII, CP1251 и Latin-1 варианты или проверяет совместимость уже экспортированного текста. Агрегированный статус зависит также от импортной диагностики. Пример complete без clearance — корректный exchange с omitted body и без ошибок: выбранный JSON member вообще не наблюдался. Обратный пример — partial по другой позиции, при котором отдельная новая локальная проверка теоретически может завершиться.

## 4. Публичный API

`inspect_source_coverage(import_result, requests, *, policy, limits) → CoverageBatchV1`. Каждый request содержит typed locator, usage и ссылку на заранее валидированный mapping. Параметры принимаются только в ограниченном представлении. Legacy SensitiveDataAnalysis не служит входным разрешением. Политика принадлежит PHASE 13. Внешний профиль выбирает только допустимое подмножество.

Batch immutable: schema, policy/detector/ruleset и identity эффективной конфигурации, status (complete/partial/failed), таблица проверенных source bindings, records, bounded diagnostics и независимые counters. При ошибке глобальной привязки — failed без разрешений. При исчерпании бюджета — partial с видимым числом необслуженных запросов либо нижней границей для прерванного потока. Lookup без точного действующего record возвращает unknown. Порядок стабильный по occurrence position, slot, kind, ordinal, selector и usage. Одинаковые запросы можно обслужить одной записью в рамках одного вызова. Обход не читает сеть, дисковые захваты или реестр сторонних сервисов.

## 5. PrivacyPolicy.v1

Применять строки сверху вниз. Источник запрета должен быть достоверно привязан к запросу. Статический запрет usage/source действует без чтения значения. Недостоверное совпадение другого сообщения нельзя приписать выбранному полю.

| Условие | Decision | Допуск к сравнению/cache | Пример reason |
| --- | --- | --- | --- |
| Policy явно запрещает usage, source или их комбинацию | block | закрыт | prohibited_usage / prohibited_source |
| Provenance или версия невалидны, либо конфигурация не подтверждена | unknown | закрыт | binding_invalid / policy_mismatch |
| Установлен положительный запрет по имени или значению | block, в том числе при незавершённых остальных checks | закрыт | sensitive_name / sensitive_value |
| Нет однозначного полного источника, не завершён применимый check или область потерь неизвестна | unknown | закрыт | ambiguous_source / inspection_incomplete |
| Точный binding, допустимые source и usage, проверены имя и значение, все применимые проверки данной версии завершены, representation полна, потери исключены или доказанно изолированы | allow | только этот usage | checked_for_usage |

Allow означает допуск по конкретной версии политики. Его нельзя распространять на другое поле, снимок политики, usage или receipt. Отсутствие match само по себе не соответствует последней строке.

### InspectionPlan.v1

Перед выбором ветви проверить источник и запреты §5. Для **каждого наблюдаемого имени**, включая null и пустую строку, план N независимо выполняет (1) классификацию роли источника/usage, (2) семантическую классификацию исходного имени через `_normalized_name` и `_field_class` и (3) bounded проверку содержимого исходного имени общими детекторами PHASE 13, включая embedded matches. Нормализация camelCase/разделителей нужна для поиска в словарях секретов, PII и финансовых полей; она может потерять содержимое, нужное для третьей проверки. `_safe_name` фильтрует формат, ряд полных совпадений, IP, IBAN и Luhn для **отображения** legacy evidence. Возвращённая им строка не удостоверяет ни её семантику, ни отсутствие embedded match. Внешний mapping label вообще не нужен для сравнения. Проверка внутренней конфигурации предшествует использованию mapping (§7).

В таблице «clear» требует положительного завершения N, соответствующего плана значения, §9 и terminal state §11. Общие причины: matched name → block/sensitive_name; matched value → block/sensitive_value; неразрешимая применимость → unknown/applicability_unknown; незавершённое выполнение → unknown/inspection_incomplete. Расход на N и provenance списывается отдельно во всех ветвях. Known-sensitive binding имеет приоритет над незавершённостью оставшихся checks. Отсутствующий источник не получает классификацию по предполагаемому имени.

| Точный тип и вход | План значения, применимость и расход сверх N | Решение при подтверждённом binding и допустимом usage |
| --- | --- | --- |
| Непустая string | Проверить тип, длину, допустимую роль и encoding. Просканировать всю строку всеми применимыми PHASE 13 checks в исходном контексте. Взимать bytes, invocation, enumeration и validation до работы | Clear → allow/checked_for_usage. Match → block. Лимит, uninspected suffix, ошибка декодирования → unknown |
| JSON signed int64 | Только точный integer в [−2^63, 2^63−1]. Проверить диапазон и план I ниже. Резерв до 20 ASCII bytes включая знак, все цифровые checks и validators | Clear → allow/checked_for_usage. Match → block. Вне диапазона → unknown/integer_range; неопределённый обязательный check → unknown |
| JSON boolean | Отдельный тип проверять перед integer. Проверить точный boolean token, boolean mapping и допустимость state usage. Положительное выполнение этих проверок — собственный план B; string pattern checks и цифровой план неприменимы по схеме B. Списать type/mapping checks; без строковой проекции | Clear → allow/checked_for_usage. Запрещённая роль/имя → block. Неудостоверенный тип/план → unknown. False сохраняет тип boolean |
| Явный JSON null | N, проверка наличия member и точного null, без string/value scan. Списать lookup и type check | Sensitive имя → block; иначе unknown/unsupported_operand. Allow отсутствует |
| Пустая string | N, проверка точного типа и длины 0, без сканирования несуществующих байтов | Sensitive имя → block; иначе unknown/empty_value. Allow отсутствует |
| Неподдержанный scalar | N для достоверно локализованного поля, bounded type/representation check; float, включая integral-looking float, не поддержан. При invalid JSON, NaN, Infinity, overflow или malformed number representation невалидна целиком | При установленном запрете → block; иначе unknown/unsupported_operand или invalid_json. Allow отсутствует |
| Missing member / отсутствующее value у structured param | Доказать отсутствие после полного bounded lookup. Для existing param проверить доступное имя; нет value-check. Несуществующему полю нельзя приписать name match | Missing → unknown/source_missing либо value_missing; независимый явный запрет источника/usage §5 сохраняется. Allow отсутствует |

**План I.** Проверить declared numeric domain, назначение и name checks в том числе для named credential, personal и financial fields. На время проверки сформировать каноническую десятичную запись точного integer: ASCII digits, один минус для отрицательных, без padding, группировки или ведущего плюса. Это ограниченный вход для PHASE 13 detector primitives. Результат сравнения downstream сохраняет тип integer. Резервируется место и для временных представлений; они никогда не попадают в output, errors, IDs, logs или cache keys. Экспортированные wire spelling, leading zeros и форматирование идентификаторов из числа восстановить нельзя.

В версии плана фиксируется таблица применимости: card shape и существующий Luhn validator проверяют подходящий цифровой кандидат; SSN и SNILS baseline требуют конкретных разделителей; phone classifier требует контекста/формы; IBAN, JWT и префиксные токены имеют обязательные нецифровые компоненты. Не дорисовывать разделители и не интерпретировать минус как форматирование телефона. Для known named identifiers применять запрет имени независимо от длины числа. Для domain, где проверка государственного, телефонного или иного идентификатора требует утраченного представления, маркировать applicability_unknown. Только явно определённый числовой business domain с полностью разрешённой применимостью допускает clear. Само имя пользовательского mapping не удостоверяет этот domain. Для нуля действует тот же план. Применимость проверяется для каждой версии ruleset; новое правило без disposition исключает allow. Nullable или empty-value clearance возможен только в отдельной версии политики. Ранний выход legacy scan_value для null/empty сохраняется.

## 6. SourceCoverage.v1

В API v1 декларация mapping использует типизированный numeric_domain, независимо от имени и label. Доверенный профиль явно выбирает quantity (0..2^63−1) или signed_delta (−2^63..2^63−1) для состояния либо sequence_number (0..2^63−1) для порядкового номера. Для integer identity/key допускается только явный sequence_number. Неуказанный domain даёт unknown. Допуск действует при договорённости о семантике **именно этого** числового поля в профиле. Утраченная лексическая форма номера телефона или государственного документа не восстанавливается. Для числовой лексики проверяется card shape с Luhn, а именованные sensitive поля блокируются до typed comparison.

Статический запрет (например, Cookie как request header) даёт block без извлечения значения и verified binding. Произвольный sensitive display label в конфигурации даёт invalid_config/unknown. Внутреннее имя для exact lookup может адресовать sensitive поле; классификация **наблюдаемого** имени после привязки даёт block даже при null/empty. Ни имя, ни label не экспортируются. При двух одновременно заданных и неоднозначных представлениях body положительный допуск исключён.

Минимальная неизменяемая запись ссылается на **batch context** (schema, detector, ruleset, privacy-policy и configuration versions/identity), **source binding** (case ref, blob ID, receipt ID, occurrence ID, message ID, direction, slot, representation/version, kind, validated selector ID, original source ordinal) и содержит requested usage, name_outcome, value_outcome, completeness, diagnostic_loss_scope, decision и набор закрытых reason codes. Эти значения логически обязательны даже при хранении контекста один раз на batch. Не копируются Core payload, регистрации или нормализованные тела. Непривязанные отказы адресуются безопасным request slot; им не присваивается проверенный source binding.

Оси инспекции: checked_clear, matched, not_run, incomplete и typed_not_applicable. Последнее допустимо для отдельного detector только при документированном правиле applicability по типу. Оно не означает автоматически checked_clear для значения. Completeness бывает complete, partial, unavailable или ambiguous. Diagnostic loss бывает none, isolated_elsewhere или unknown_or_local. Положительное покрытие включает подтверждение завершения набора **всех** необходимых name/value checks заданной версии. Любая несовместимая версия инвалидирует lookup.

## 7. Exact Source Locator

Tagged union: request_header, request_form_param, request_json_member, response_json_member. Источник задают binding §6 и selector из проверенного реестра mappings; свободный JSONPath, wildcard, вложенный поиск и selector из входного URL запрещены. Header names сравниваются ASCII case-insensitive, JSON и form names — точно. Для headers/form проверяются уникальные неотрицательные строго возрастающие Header.ordinal/FormParam.ordinal из исходной коллекции. [HAR adapter](../src/srf/integrations/http/har.py) перечисляет элементы до фильтрации, а [модели](../src/srf/integrations/http/models.py) сохраняют исходную позицию. Gap допустим структурно. Если из-за пропуска неизвестно, было ли второе совпадающее имя, clearance остаётся unknown. Одинаковые имена неоднозначны даже при разных ordinal. Отсутствующее значение, malformed params или противоречивое объявление form media исключают allow. Файловый параметр запрещён. Нельзя подставить реконструкцию из сырого form body вместо structured params.

JSON locator обозначает top-level member объекта и его zero-based порядковый номер среди **всех** исходных членов до фильтрации. Требуются совместимые JSON MIME и charset, полный present body и согласованное exporter representation. Разбирать с сохранением пар. Отвергать дубли на любом уровне, malformed/truncated JSON, non-finite числа (включая overflow при конверсии), недопустимое кодирование и расхождение имени/ordinal. Проверить весь объект до выдачи допуска; найденный в начале ключ не подтверждает корректность хвоста. Строго различать string, boolean, integer, null и missing. Для MVP integer — bounded signed 64-bit, без coercion, дробные значения не получают clearance. Для integer требуется явно применимый value-check plan, в том числе проверка возможных чувствительных цифровых форматов внутренними классификаторами. Пока паритет/план не подтверждены — unknown. Null наблюдаем как отдельный тип; по умолчанию comparison для null запрещён (unknown по неподдержанной operand representation), missing всегда unknown. Закрытое исключение для nullable state rule требует отдельной версии политики.

### Реестр mapping текущего запуска

Пользовательский versioned profile определяет внутреннее имя, exact source kind/direction, тип, семантическую роль, namespace и подмножество usages. Пользовательские имена допустимы без глобального каталога business fields. Валидатор проверяет схему, размер, отсутствие неоднозначных mappings, type/usage policy и конфигурацию имени до чтения значений. Чувствительное содержимое в profile metadata инвалидирует mapping; наружу выходит invalid_config. Если конфигурация валидна, а проверка фактического имени поля обнаружила чувствительное содержимое, это block/sensitive_name. Правила классификации остаются внутри PHASE 13. Нельзя публиковать raw имя, label или их digest даже при соответствии regex.

Публичный mapping_ref — порядковый номер валидированной декларации в конкретном snapshot профиля; source ordinal независимо обозначает позицию в захвате. Владелец run хранит приватную таблицу mapping_ref → точная конфигурация и сверяет её вместе с version, defaults и порядком деклараций. На выходе — только ref и закрытые policy codes. Смена snapshot запрещает reuse прежнего ref. Внутренний case сравнивается по точному значению Core, публичный case_ref — batch-local ordinal (для одного case — 0). При повторном запуске номера могут совпасть, но lookup имеет смысл только в исходном контексте. Безопасные Core blob/receipt/occurrence/message identities сохраняются; хешей case text, metadata и operands нет.

## 8. Provenance Integrity

Пройти [Core models](../src/srf/core/models.py) и [ResearchCase links](../src/srf/core/validation.py): проверить членство текущего receipt в case, blob и совпадение case/blob у occurrence, locator profile/position обмена и действующий ReceiptOccurrenceLink. Найти ровно один нормализованный exchange для occurrence; сверить canonical message по ID **и содержимому**, occurrence_ids, HTTP, direction, request slot 0 или response slot 1, ожидаемый selector для позиции. Затем сверить kind, representation, mapping и ordinal. Core identity v2 сохраняется.

В [workflow_correlation.py](../src/srf/analyzers/workflow_correlation.py) нормализованные сообщения одного ID сравниваются после выравнивания selector, зависящего от exchange. Для coverage применить тот же смысл ко **всем** появлениям запрошенного ID в данном ImportResult, включая позиции вне страницы requests. Допускается только объяснимое различие позиционного selector. Несовпадающий header/body/form или иной normalized payload делает все связанные разрешения unknown. Если бюджет не позволяет проверить остальные появления, отказаться от допуска. При согласованных payload допустимы отдельные записи на каждый occurrence после собственной проверки link; загрузка прежней записи для другой позиции или другого receipt запрещена.

## 9. Requested usage

MVP использует state_comparison (совместимые поля состояния), resource_identity_comparison (идентификатор в declared namespace), idempotency_comparison (явно разрешённый ключ запроса) и effect_identity_comparison (явно сопоставленный идентификатор эффекта). Каждая пара mapping/usage требует положительной записи в версионированном реестре. Runtime strings не расширяют vocabulary. workflow_correlation зарезервирован, запрещён до отдельной миграции 14.2. Cookie, authorization/session/bearer credentials, JWT, cryptographic material и classified PII/financial values запрещены при любом business usage. Распознанный секрет блокирует также явно зарегистрированный selector.

| Usage | Допустимые kind и тип | Необходимое основание в mapping | Ограничение |
| --- | --- | --- | --- |
| state_comparison | request/response JSON scalar; string, integer или boolean | Поле состояния и тип, boolean только по B, integer по I, string по строковому плану | Header/form и null/empty не дают допуска; intent и observed state различаются у потребителя |
| resource_identity_comparison | request header/form (string), request/response JSON (string или integer) | Явный resource namespace и typed identifier, полный план string/I | Boolean, session/credential-derived IDs и чужой namespace исключены |
| idempotency_comparison | request header/form (string), request JSON (string или integer) | Явное назначение ключа и область операции, полный план string/I | Response, boolean, bearer, cookie и session credentials исключены |
| effect_identity_comparison | response JSON (string или integer) | Типизированное поле идентичности эффекта в объявленном namespace, полный план string/I | Request hints, header/form и boolean исключены; allow не устанавливает финальность эффекта |

Это верхняя граница PrivacyPolicy.v1. Профиль вправе сузить её. Для поддержанного типа при запрещённой комбинации — block/prohibited_usage. Проверка непригодного значения в допустимом mapping (например null вместо ожидаемой строки) даёт результат из §5–6.

## 10. Detector reuse

| Вариант | Паритет, полнота, provenance | Затраты, совместимость и риск |
| --- | --- | --- |
| A. Во время analyze_sensitive_data | Единый проход и те же detector branches. Неизвестны будущие usage и запрошенные локаторы. Evidence ordinal не всегда source ordinal | Сбор записей для всех полей увеличит память и поверхность раскрытия; изменение legacy результата затрагивает 14.2 |
| B. Отдельная targeted операция без общего внутреннего контракта | Хорошо проверяет binding запрошенного локатора, но повторяет ветви и ранние выходы scan_value либо ошибочно трактует пустой результат как success | Публично аддитивна, экономна для редких запросов; расхождение правил и двойное сопровождение |
| C. Общая внутренняя инспекция PHASE 13 | Внутренний pipeline сообщает match, applicability, completion и остановку для конкретного источника независимо от emission. Legacy sink воспроизводит add; coverage sink использует §5 | Аддитивный targeted API как в B. Повторный локальный проход тарифицируется. Рефакторинг scan_value требует parity fixtures, но сохраняет единственного владельца классификации |

Принят вариант C с публичной bounded batch-операцией inspect_source_coverage, SourceCoverage.v1 и PrivacyPolicy.v1. PHASE 13 владеет общей инспекцией и двумя отдельными sinks. Legacy sink сохраняет обход и порядок evidence; coverage sink фиксирует точный occurrence binding и completion. Оркестратор PHASE 14.3.1 остаётся отдельным потребителем.

## 11. Completeness и partial results

| SensitiveOptions / участок baseline | Что фактически ограничивается | Следствие для нового контракта |
| --- | --- | --- |
| max_exchanges, max_messages_per_exchange | Префикс exchanges; слишком много сообщений пропускает весь exchange | Нет квитанции для пропущенных источников |
| max_headers_per_message, max_cookies_per_message, max_parameters_per_message, max_url_bytes, max_path_segments | Коллекции/компоненты; query и form делят бюджет параметров | Нельзя объявить уникальность имени по префиксу |
| max_body_bytes, max_total_body_bytes, max_json_depth, max_json_nodes | Decode, допуск тела, проверка parsed JSON. Total body budget применяется после локальной подготовки | Text fallback может найти sensitive match, но не доказывает coverage JSON member |
| max_candidate_bytes, max_total_candidate_bytes, max_matches_per_value | Участие конкретного значения и дальнейшая работа detector. Для полнотекстового body используется max_body_bytes вместо обычного per-candidate cap. Есть дополнительные caps PEM/JWT | Любой прерванный обязательный check исключает allow; положительный запрет остаётся |
| max_evidence_per_message, max_total_evidence | В add подавляется emission, выставляется partial | Отдельно записать match до emission и completion после выполнения. Отброшенный evidence не является чистым результатом |
| max_diagnostics | Видимая выдача, дедупликация и sentinel, без полного реестра потерь | Новый collector обновляет счётчики и локальный terminal state до фильтра diagnostics |

Новый collector считает requested, examined, completed, allowed, blocked, unknown, unserved, suppressed_records, suppressed_diagnostics, source_bytes, evaluations и peak cache entries/bytes. Признак потери на уровне run обязателен. Изолированная потеря сохраняет allow, только если независимый terminal state доказывает полный binding, однозначность и все применимые checks выбранного поля, а область потерянного события достоверно исключает этот источник и общую зависимость. Import diagnostics без такой локализации дают unknown для затронутого основания.

### Terminal state и область потери

Collector допускает единственный переход pending → complete_clear после подтверждения всех флагов: binding_valid, representation_complete, locator_unique, name_done, value_plan_done, required_checks_done, local_interruptions_resolved, global_dependencies_resolved. Для каждого обязательного detector хранится исполненный результат либо утверждённая причина неприменимости; незаполненная позиция исключает complete_clear. Для найденного match terminal outcome blocked сохраняется до попытки emission. Выдача allow дополнительно требует действительного usage и отсутствия запрета.

До подавления diagnostic записать impact (global, occurrence, message, source-kind или exact locator), affected dependency и факт незавершённости. Scoped impact включает контекст case/receipt и родителя. Рассчитать пересечение с зависимостями поля, включая общую проверку shared canonical payload, media headers, полноту коллекции и общие detector budgets. isolated_elsewhere допустим только при известной области **каждой** потери, доказанном отсутствии пересечения или общей повреждённой зависимости и независимо завершённых обязательных checks. Неизвестный scope или незавершённая глобальная проверка исключают allow. Отсутствие diagnostic для message ID ничего не доказывает.

## 12. Resource limits

### Бюджет выполнения

Предварительные значения **для проверки на синтетике**, отдельно от SensitiveOptions.

| Измерение | Предварительная граница на batch |
| --- | ---: |
| Запросы / локаторы на сообщение | 1024 / 16 |
| Inspect bytes одного источника / всего, включая повторные проходы | 64 KiB / 4 MiB |
| Bytes одного scalar value | 4 KiB |
| Detector evaluations (один применимый detector на один вход) | 32 768 |
| Попытки enumeration, включая проверку окончания поиска | 65 536 |
| Match validations, включая отклонённые кандидаты | 32 768 |
| Candidate bytes, повторно инспектируемые detector passes | 4 MiB |
| Bytes сравнения normalized payload всех появлений canonical IDs | 8 MiB |
| JSON depth / nodes на body | 16 / 2048 |
| Coverage records / diagnostics | 1024 / 100 |
| Cache entries / bytes | 128 / 256 KiB |
| Обход provenance: exchanges / нормализованные сообщения | 10 000 / 20 000 |

До сортировки ограничить число запросов; до построения индексов ограничить также все обходимые Core collections (предварительно суммарно 100 000 ссылок), объём сравнения shared payload и число элементов headers/form (512 на коллекцию). Выход за cap даёт явный отказ или partial. Не материализовать неограниченный iterable ради подсчёта. Резервировать байты до копирования, decoding, canonical comparison или cache insert, считать повторные чтения. Для строк — bounded подсчёт encoding length или консервативная верхняя оценка. Контролировать JSON depth/nodes в токенизаторе до построения дерева либо bounded preflight с тем же синтаксисом перед loads. Если такой контроль не доказан, не объявлять жёсткий allocation bound. До regex/validator резервировать единицу execution и жёстко ограничивать длину входа, до emit — record slot. Cache по проверенному locator/usage/config существует только в одном batch. ImportResult уже материализован. Эти новые лимиты не ограничивают память исходного импорта или интерпретатора. Пиковая память и production defaults требуют измерений.

Списание независимо для invocation, bytes до чтения, каждого advance в iterator matches (включая финальный), каждой проверки кандидата до JWT/Luhn/IBAN/phone validator, каждого сравнения shared payload и каждого emission. Списывать до построения промежуточного списка либо выполнять потоковый bounded обход. Если несколько validators проверяют один match, расходуется несколько validation units. Для parity legacy evidence emission ограничен SensitiveOptions; coverage record и diagnostics имеют собственные caps. Сигнал положительного match фиксируется до всех трёх sinks. Исчерпание enumeration/validation до конца строки превращает незавершённую проверку в unknown при отсутствии уже установленного block. При недостающем provenance budget все зависящие от непроверенных появлений canonical ID теряют допуск. Output counters не заменяют terminal state.

## 13. Privacy-safe output

Все результаты, model_dump/model_dump_json, repr/str, diagnostics, исключения и логи используют закрытые codes, классификации и безопасные ссылки. Не сериализуются raw headers/form/JSON values, JWT, cookies, PII, финансовые данные, body fragments, URL, тексты исключений, сторонние labels, произвольные имена или hashes/fingerprints значений, включая salted. Case identity может быть пользовательским текстом: внутри доверенной границы проверить исходный case, наружу вывести только валидированную безопасную ссылку либо batch-local ordinal. Равным образом валидировать selector/profile metadata до попадания в ошибки, ID или output; ограничение длины и regex сами по себе не доказывают публичность. Для records достаточно составного versioned binding без нового digest операнда. Не передавать ValidationError с input или traceback с локальными данными. Удалять временные ссылки и очищать cache при любом выходе. Гарантированное обнуление Python memory не обещается.

## 14. Backward compatibility

Сохранить сигнатуру и defaults analyze_sensitive_data, schema, status, evidence/diagnostic ordering, тексты закрытых codes, deterministic evidence IDs и detector behavior. В частности, новый top-level ordinal не заменяет scalar ordinal legacy evidence. На одном synthetic corpus сравнить до/после полные legacy dumps, summary и коды diagnostics, включая truncation и limit branches. Отдельно проверить соответствие классификации общего pipeline и coverage для одинаковых применимых checks. Более строгий отказ coverage допустим при неизменном legacy output. Регрессии сравнивать с [PHASE 13 tests](../tests/test_sensitive_data.py) и [workflow tests](../tests/test_workflow_correlation.py). Миграция 14.2 с private symbols и реализация новых правил бизнес-логики отложены.

**Parity gate для будущей реализации.** Зафиксировать baseline SHA, версии Python/Pydantic, fixture bytes, options с defaults и синтетические case/registration/time inputs. На одних и тех же детерминированных ImportResult сохранить baseline/after полные model_dump(mode="json") и model_dump_json для legacy analysis и workflow results, без удаления полей, сортировки evidence/diagnostic arrays или обновления expected на основании нового кода. Сравнить значения и порядок, deterministic IDs, statuses и defaults; для JSON text использовать одинаковый serializer и параметры. Корпус включает null/empty, числовые поля, повторяющиеся имена, suppressed evidence/diagnostics и partial import. Запустить существующие suites и отдельно coverage-only cases: различие с legacy допустимо в новом результате, любое расхождение старых dumps требует разбора до приёмки.

## 15. Интеграция PHASE 14.3.1

**Доверенный lookup.** Оркестратор одного запуска владеет приватным context, создаёт его для конкретного экземпляра ImportResult и вызывает публичную операцию PHASE 13 сам. PHASE 13 создаёт batch; оркестратор регистрирует возвращённый экземпляр и его записи непосредственно в context. Публичный entry point потребителя принимает запрос на использование, но не внешние batch, records, decision или manifest. При lookup использовать только эту внутреннюю таблицу, проверить тот же экземпляр входа, полные effective config (все defaults, limits, mappings, usage restrictions и версии схемы/плана/detector/ruleset/policy), §8 и binding §6. Внешне равный dump или объект с allow не участвует в lookup. Для нового ImportResult или изменённого payload выполнить новую проверку; при нарушении неизменности доверенного представления инвалидировать зависимые записи до сравнения. Context закрывается по завершении запуска. Frozen model и локальный ordinal не удостоверяют происхождение. Эта граница предполагает доверенный Python process; публичный record не является переносимым authorization token и не требует криптографической подписи.

Trusted orchestrator вызывает §4 для своего ImportResult и declared usage. Manifest фиксирует context versions, effective policy/options и counters. Перед сравнением **и до помещения raw operand в downstream transient cache** потребитель требует точный record с allow, complete, совпадающими binding, usage, policy и detector/ruleset. Он перепроверяет source slot и ordinal resolver относительно той же representation. Изменение receipt, версии, payload, usage или selector требует новой инспекции. При отсутствии record lookup закрыт. В отчёт analysis foundation переходят только безопасные references и причины. Это закрывает зависимость, установленную в [утверждённом контракте](PHASE_14_3_ADVANCED_STATEFUL_SECURITY_CANDIDATES_CONTRACT.md), после отдельной приёмки реализации 13.1.

## 16. Synthetic acceptance matrix

Будущие испытания. Базовый fixture для строк с одним отличием — один синтетический HAR, валидные links, точный request/response locator, поддержанные версии, зарегистрированное назначение, достаточные бюджеты. Checked означает завершённую привязанную локальную проверку. В колонке decision **allow открывает только заявленный downstream usage**, block/unknown закрывают его, включая cache. «—» в diagnostics допускает пустой список при наличии reason в record.

| № | Предпосылка и синтетический вход | Ожидаемое coverage | Decision | Diagnostic/reason | Недопустимый вывод |
| --- | --- | --- | --- | --- | --- |
| 1 | Полный JSON response, разрешённое поле состояния с benign enum | checked | allow | checked_for_usage | Все поля безопасны |
| 2 | Распознанное sensitive имя со спокойным значением | name matched | block | sensitive_name | Значение отменяет запрет |
| 3 | Benign имя с synthetic detector-positive value | value matched | block | sensitive_value | Доверять имени |
| 4 | Незарегистрированное назначение | без инспекции | block | prohibited_usage | Профиль расширяет политику |
| 5 | Полный объект без выбранного поля | missing | unknown | source_missing | Значение null |
| 6 | Выбранный member равен JSON null | найден, тип null, MVP без nullable clearance | unknown | unsupported_operand | Поле отсутствует |
| 7 | Два выбранных JSON key | ambiguous | unknown | duplicate_key | Допустимо первое вхождение |
| 8 | Дубликат внутри другого объекта в конце body | ambiguous | unknown | duplicate_key | Проверки префикса достаточно |
| 9 | Truncated JSON с читаемым первым member | partial | unknown | source_truncated | Видимый member полностью проверен |
| 10 | Недопустимый JSON после scalar | ambiguous | unknown | invalid_json | Text fallback даёт JSON clearance |
| 11 | Неподдержанный charset | unavailable | unknown | charset_unsupported | Угадать кодировку |
| 12 | Header и Body объявляют разные MIME | ambiguous | unknown | media_conflict | Выбрать первое объявление |
| 13 | Body длиннее cap до decoding | partial | unknown | source_limit | Проверить только начало |
| 14 | Бюджет исчерпан перед последним required check | partial | unknown | detector_limit | Отсутствие match означает allow |
| 15 | Нет места для следующей записи | record отсутствует, batch partial, suppression +1 | unknown при lookup | record_limit | Пропуск равен clearance |
| 16 | Потеря diagnostics без области | incomplete proof | unknown | diagnostic_loss_unknown | Пустой список достаточен |
| 17 | Потеря на иной позиции, локальное завершение независимо доказано | checked, isolated_elsewhere | allow | scoped_loss в batch | Весь batch полон |
| 18 | Два request headers с одним именем в разных регистрах | ambiguous | unknown | duplicate_name | Ordinal снимает неоднозначность назначения |
| 19 | Единственный header совпадает с mapping при ASCII case fold | checked, original ordinal | allow | checked_for_usage | Все header names публичны |
| 20 | Structured parameter имеет имя, value отсутствует | missing value | unknown | value_missing | Пустая строка наблюдалась |
| 21 | HAR отбрасывает malformed header 0, сохраняет header 1; имя пропуска неизвестно | позиция 1 сохранена, уникальность не доказана | unknown | collection_incomplete | Перенумеровать в 0 |
| 22 | Запрошен tuple index 0 при sole original ordinal 1 | binding invalid | unknown | ordinal_mismatch | Индексы взаимозаменяемы |
| 23 | Повторный, отрицательный или убывающий ordinal (три варианта) | ambiguous | unknown | invalid_ordinals | Можно отсортировать и продолжить |
| 24 | Запрошен request для response slot | invalid | unknown | direction_mismatch | Подменить направление |
| 25 | Тот же blob зарегистрирован с новым receipt, подставлен прежний record | invalid | unknown | receipt_mismatch | Общий blob даёт переносимый допуск |
| 26 | Прежний record выбран для соседнего occurrence | invalid | unknown | occurrence_mismatch | Одного message ID достаточно |
| 27 | Два валидных occurrence делят согласованный message, оба отдельно запрошены | две checked записи | allow для каждой | checked_for_usage | Достаточно одной записи на двоих |
| 28 | Один message ID, различный normalized payload, конфликт за пределами выбранной страницы | invalid для обеих позиций | unknown | payload_conflict | Доверять первому payload |
| 29 | Link отсутствует или связан с чужим blob | invalid | unknown | link_invalid | Receipt membership достаточно |
| 30 | Представлен только пустой evidence | нет record | unknown | coverage_missing | Секреты исключены |
| 31 | Aggregate complete без проверки данного locator | нет record | unknown | locator_unverified | Complete разрешает сравнение |
| 32 | Match установлен, evidence sink заполнен | matched до emission | block | sensitive_value, evidence_limit | Подавленный match безопасен |
| 33 | Дважды локально проверен тот же benign locator с той же config | идентичные bindings, records и counters | allow для обоих | checked_for_usage | Повтор даёт независимое подтверждение |
| 34 | Lookup ожидает другую версию policy | invalid для потребителя | unknown | policy_mismatch | Разрешение переживает смену политики |
| 35 | Synthetic markers в value, имени, profile label и invalid request | нет утечки в dumps/repr/log/errors; непроверенная config отвергнута | unknown для invalid config, block для отдельно привязанного sensitive value | invalid_config / sensitive_value | Можно вывести marker или его digest |
| 36 | Прогон старых PHASE 13 fixtures через legacy entry point | прежние dumps/IDs/status, без нового record | unknown при lookup без отдельного вызова | legacy diagnostics без изменений | Legacy evidence автоматически становится clearance |
| 37 | Прогон прежних synthetic workflow cases | прежние результаты 14.2, без record | unknown для нового usage без вызова | прежние коды 14.2 | Миграция 14.2 обязательна сейчас |
| 38 | Запрет socket/DNS, benign JSON fixture из строки 1 | checked локально | allow | checked_for_usage | Требуется сетевой вызов |
| 39 | Sensitive JSON member присутствует с null | N matched до nullable branch | block | sensitive_name | Null отменяет чувствительность имени |
| 40 | Тот же member с пустой строкой | N matched до проверки длины | block | sensitive_name | Ранний выход coverage допустим |
| 41 | JSON integer 17 в approved bounded quantity mapping с известным domain | N + I завершены | allow | checked_for_usage | Любое число безопасно |
| 42 | Benign имя, synthetic positive Luhn test integer в signed range | Цифровой detector подтвердил match | block | sensitive_value | Исходное число можно вывести |
| 43 | JSON integer 2^63, записанный цифрами, benign имя | Точный диапазон проверен, I недоступен | unknown | integer_range | Допустимо округление |
| 44 | JSON false в boolean state mapping; отдельно тот же input в integer-only mapping | B завершён; второй operand отклонён до I | allow / unknown | checked_for_usage / type_mismatch | False есть integer 0 |
| 45 | Пять независимых fixture для одного state field с соответствующим типом: 0, false, null, пустая строка, missing | I, B, явный null, empty, missing соответственно | allow, allow, unknown, unknown, unknown | checked_for_usage для первых двух; unsupported_operand, empty_value, source_missing | Truthiness определяет доступность |
| 46 | Integer в неопределённом domain, обязательная applicability цифрового идентификатора не установлена | I incomplete | unknown | applicability_unknown | Отсутствие regex match закрывает план |
| 47 | Внешний объект SourceCoverage с точными ID и allow; в context нет результата вызова | Запись не зарегистрирована | unknown | untrusted_record | Frozen объект даёт clearance |
| 48 | Trusted state record запрошен для другого разрешённого mapping usage, свежей проверки нет | usage binding не совпал | unknown | usage_mismatch | Допуск переносится между usages |
| 49 | Тот же profile/version и locator, другое effective значение limit | config snapshot отличается | unknown | config_mismatch | Достаточно версии профиля |
| 50 | Synthetic marker внутри фактического имени поля (валидный trusted selector); отдельно marker в metadata пользовательского mapping | Name content matched либо config rejected до lookup | block / unknown | sensitive_name / invalid_config | Regex-safe имя или hash можно опубликовать |
| 51 | Marker в case text, валидные links, обычный разрешённый state scalar | Exact internal case verified, снаружи только case_ref 0 | allow для scalar | checked_for_usage | Case text безопасен для logs или case_ref глобален |
| 52 | Потерян diagnostic; сообщение предположительно другое, влияние на global dependency неизвестно | Нет положительного terminal state | unknown | diagnostic_loss_unknown | Иной message ID доказывает изоляцию |
| 53 | Detector начат, validation budget заканчивается перед проверкой следующего match; положительного match пока нет | Value plan incomplete | unknown | match_validation_limit | Invocation равнозначен завершению |
| 54 | Не хватает comparison bytes до сверки последнего shared message | Provenance incomplete для всех его запрошенных появлений | unknown | payload_comparison_limit | Можно доверять проверенному префиксу |
| 55 | Новый benign member пользовательского versioned profile в допустимом state mapping | N и string plan завершены, наружу только mapping_ref | allow | checked_for_usage | Имя требуется внести в глобальный словарь |
| 56 | Один synthetic sensitive member с null и второй с пустой строкой проходят legacy и coverage | Legacy ранний выход, прежние dumps; coverage N matched в обоих случаях | block у coverage, legacy clearance не выдаёт | sensitive_name только у coverage | Legacy evidence требуется изменить |

Дополнительные граничные варианты к строкам 1, 13, 20 и 23: bool против integer, non-finite и exponent overflow, file_name даже при наличии value, скрытый дубликат form-name, несовместимая representation version, лимиты depth/nodes и active cache. Положительные тесты требуют только synthetic fixtures.

## 17. Границы реализации

PHASE 13.1 включает API инспекции, модели локаторов и политики, общие внутренние детекторы, счётчики, synthetic benchmark и parity tests. Код Core, HAR, workflow engine и оркестратор PHASE 14.3.1 находятся за границей этапа. Если нормализация потеряла сведения, необходимые для положительного решения, вернуть unknown и отдельно обсудить изменение import contract.

## 18. Известные ограничения

Полнота рассчитана для указанных detector versions и usage. HAR может быть sanitized, не сохранять wire bytes или потерять malformed элементы. У существующего импортёра и diagnostic buffer не всегда достаточно данных для локализации пропуска. Даже правильная структурная классификация не обнаружит все proprietary secrets. Повторный проход и проверка shared messages имеют собственную стоимость.

## 19. Открытые решения

Архитектура и четыре usage утверждены. Независимому техническому review подлежат реализация InspectionPlan.v1, точность bindings и соблюдение бюджета до каждой операции. Неподтверждённая область потери диагностики или неизвестная полнота коллекции оставляют locator в состоянии unknown. Потенциальное расширение provenance в HAR оформляется отдельно. Предварительные лимиты предназначены для оценки на синтетических нагрузках.

## 20. Definition of Done

Независимая техническая приёмка требует сценарии §16, detector parity, стабильные legacy evidence IDs, регрессии PHASE 14.1/14.2, отрицательные provenance/limit tests, проверки публичных каналов, локальную работу без сети и измерение peak allocations. Задание Implementation & Regression Hardening разрешает реализацию PHASE 13.1. Решение о технической приёмке принимает независимый review.


### Local implementation clarifications (2026-12-05)

- The implemented public API uses SourceCoverageV1.complete and CoverageProof for positive clearance. The proof lists exact completed name/value checks of the shared versioned plan; static denies and unknown records do not carry a positive proof. Generated reason/check codes and diagnostic codes are closed. CoverageContext.permits is a boolean lookup into its own in-process run; illustrative consumer mismatch reasons in the matrix do not imply a diagnostic result API. A closed context cannot authorize further lookups.
- SourceMapping names/labels are private configuration and excluded from public serialization. Config_ref and case_ref are run-local references, not cross-run semantic identity or authentication. Effective policy and limits are compared structurally inside the owning context.
- Supported int64 storage does not imply unrestricted numeric clearance: the current version admits quantity and sequence_number only for nonnegative integers, signed_delta for signed state comparisons, and requires absolute value <= 99,999,999 after applicable detector checks. Other numeric usage/domain combinations and unresolved applicability are unknown; a positive card match blocks. Boolean is separate. Values and arbitrary mapping metadata are not emitted.
- For structured-only urlencoded forms the structured HAR params are the source. If raw form text is present, supported UTF-8/ASCII percent-decoded pairs must agree exactly with the structured ordered pairs; raw text is not an alternate operand source. Inconsistent, unsupported or malformed representations deny clearance. JSON with competing structured form params is denied. Original ordinals and full source/receipt completeness remain required.
- Current import diagnostics are conservatively scoped to message or global dependencies. A more specific observed truncation/payload conflict is retained across repeated requests. Collection incompleteness can take precedence over a wrong ordinal. The unsupported arbitrary runtime usage is rejected by typed validation; reserved workflow_correlation yields a static block.
- Summary records current limit exhaustion independently of diagnostic emission, including separate depth/node reasons. Source/candidate/comparison bytes represent conservative bounded work accounting, cache bytes are an estimate of reference storage. The existing ImportResult allocation and Python runtime are not covered by a strict total memory guarantee. Default detector budget may yield partial for 1000 distinct requests; benchmark overrides are explicit.
- Final local technical review, exact baseline parity, 170 targeted and 884 full tests, benchmark and all 56 scenario mappings are documented in [implementation report](reports/PHASE_13_1_SOURCE_COVERAGE_PRIVACY_POLICY.md). The assistant completed part of the implementation after Codex stopped; this is not a separate author-independent review. Publication remains pending.

Release authorized on 2026-12-05. The prior pending-publication note is historical. PHASE 14.3.1 remains a separate next task; no separate author-independent review is claimed.
