# PHASE 14.3 — Advanced Stateful Security Candidates

**v1.0 — Approved Architecture — Stages A-C Implemented; Stage D Pending**
4 декабря 2026 · baseline `20d1cd7a7b971083b4221da1dbbe273f4013fafb`

## 1. Назначение и границы

Один запуск оценивает явно заданные свойства приложения по одному локальному импорту. Результат отвечает на вопрос «какие наблюдения расходятся с этим правилом, при каких предположениях и какие данные могут это объяснить?». Уровень — офлайн-корреляция существующих материалов. Источники ограничены памятью процесса. Сетевые запросы, replay, перехват трафика, database inspection, SQLite, постоянное хранение, автоматические Findings и пользовательский исполняемый код исключены. Ни HTTP-ответ, ни workflow candidate сами по себе не устанавливают состояние backend.

## 2. Зависимости и граница ответственности

| Слой baseline | Предоставляет | Что остаётся за PHASE 14.3 |
| --- | --- | --- |
| Core и HAR | Blob исходных байтов, receipt регистрации, occurrence позиции, link, canonical message, structured fields и видимость тела | Проверить текущий источник и пригодность поля для конкретного правила. Отдельный receipt не увеличивает число событий |
| PHASE 13 | SensitiveDataAnalysis с классификацией источников и ограничениями coverage | Применить запрет на использование чувствительного локатора. Пустая выдача не удостоверяет безопасность произвольного значения |
| PHASE 14.1 | ObservedExchangeEvent, OperationIntentCandidate, RequestedStateHint, observed fields, частичные snapshots и transition candidates | Применить инвариант к сопоставимым полям. Намерение клиента не заменяет observed response |
| PHASE 14.2 | WorkflowAnalysis с группами, links, tenant evidence, async и trace candidates | Использовать основание конкретной связи. Trace и близость событий не устанавливают business identity |

См. [Core](CORE_OBSERVATION_MODEL.md), [HAR](HTTP_IMPORT_ADAPTER_CONTRACT.md), [PHASE 13](SENSITIVE_DATA_ANALYSIS_CONTRACT.md), [PHASE 14.1](BUSINESS_LOGIC_STATEFUL_ANALYSIS_CONTRACT.md), [PHASE 14.2](PHASE_14_2_WORKFLOW_CORRELATION_CONTRACT.md) и [матрицу B01–B04](VULNERABILITY_COVERAGE_MATRIX.md).

Архитектор выбрал вариант C. Отдельный оркестратор в памяти фиксирует входы и передаёт проверенный immutable bundle чистому evaluator. Публичных полей независимо построенных результатов недостаточно для проверки effective options, особенно при пустой выдаче. Повторное использование результатов ограничено одним доверенным запуском.

На baseline analyze_workflows уже вызывает business logic и sensitive data внутри себя. Его результат хранит статусы и некоторые версии, но не предоставляет полный комплект этих входов. При запрете изменений предыдущих фаз первый оркестратор может вычислить PHASE 14.1 и 13 вторично **один раз на bundle** с идентичными настройками. Этот расход включается в общий бюджет. Получение уже вычисленных объектов из workflow runner требует отдельного решения. Добавлять правила PHASE 14.3 непосредственно в workflow_correlation.py (2622 строки на baseline) не предлагается: там уже сосредоточены извлечение ключей, scope, проверка provenance, async, trace и бюджетирование. Модуль импортирует private _SECRET_FIELDS, _PII_FIELDS и _FINANCIAL_FIELDS. Предлагаемый будущий публичный privacy-policy интерфейс возвращал бы решение allow/block/unknown, версию и причину по типу источника и локатору. Для этого нужны согласование владельца PHASE 13 и проверка паритета отказов. Настоящий проект не требует рефакторинга. [Отчёт 14.2](reports/PHASE_14_2_WORKFLOW_CORRELATION_ARCHITECTURE.md).

## 3. Термины и уровни доказательности

Observed fact фиксирует значение в конкретном представлении. Derived relation ссылается на факты и правило сопоставления. Security hypothesis хранит возможное объяснение. Vulnerability candidate требует конкретного инварианта, применимой области и достаточного положительного evidence несоответствия. Confirmed vulnerability требует отдельной проверки исследователем и находится вне выхода анализатора. Противоречие между двумя ответами может быть фактом о представлениях при полностью неизвестном состоянии origin.

## 4. Семантика оценки

Сначала установить применимость profile/rule, общий origin, известную tenant partition, совместимость resource/operation и источников. Далее вычислить `consistent_with_observations`, `candidate`, `indeterminate` либо `not_applicable`. Для первого результата нужны все операнды и наблюдаемое выполнение проверяемого отношения. Неполное наблюдение не даёт отрицательного verdict. Опровергнутая предпосылка исключает candidate. При конкурирующих свидетельствах о самом эффекте сохранить обе стороны с contested confidence или abstain, если пропадает обязательное основание. Confidence измеряет опору гипотезы на указанные источники; предлагаемые категории limited, corroborated, contested. Corroborated требует независимого источника. Повторное декодирование одних байтов не повышает confidence. Severity не вычисляется.

## 5. Типизированные бизнес-инварианты

Профиль имеет публичный безопасный ID, версию, ruleset и canonical configuration identity. Декларация правила — tagged union с rule ID/version, областью операции, источниками, типами операндов, отношением, допустимыми значениями и условиями полноты. Допустимы bounded membership, exact typed equality, порядковое сравнение одного типа и принадлежность пары конечному списку. Типы — enum, ограниченный integer, boolean и одобренные типизированные references. Запретить неявное приведение, ввод выражений, eval/exec, callbacks, рекурсию, regex пользователя, динамические импорты и внешние ссылки. Ошибки типа, неизвестный tag, двусмысленные mappings и дубли rule ID отклоняют профиль целиком. В таблице каждая проверка требует source refs всех операндов.

| Правило | Вход, положительное evidence и проверка | Контрсвидетельство / альтернативы | Условие abstain или partial |
| --- | --- | --- | --- |
| Allowed transitions | Два сопоставимых observed состояния и явная непосредственность перехода по профилю. Проверить пару по исчерпывающему списку | Промежуточный шаг, альтернативный маршрут, другая редакция политики | При двух разнесённых снимках без непосредственности допустимо лишь сравнение endpoints, если профиль отдельно нормирует endpoints |
| Forbidden transitions | Аналогичная пара и применимая явно запрещённая пара | Отмена, разрешённое исключение, compensation | Неизвестный tenant, порядок или роль для исключения исключает candidate |
| Monotonic state | Одна версия ресурса/эпоха и упорядоченные типизированные наблюдения одной шкалы. Снижение даёт candidate | Сброс эпохи, кеш, replica lag | Несопоставимые версии или неизвестное направление шкалы |
| Required relationship | Два явно полученных поля в одной версии/контексте. Проверить объявленное равенство или включение | Другая проекция, разновременные чтения | Отсутствие поля даёт unknown. JSON null может быть проверен только при явной семантике null |
| Ownership consistency | Явное утверждение владельца и получателя, политика делегирования и конкретная выдача или эффект | Shared ownership, временная передача, service account | Равенства path ID и субъекта недостаточно. Без политики или источника owner воздержаться |
| Tenant isolation | Известные разные tenant утверждения на двух ролях одной доказуемо связанной выдачи плюс запрет такой выдачи | Разрешённый межорганизационный доступ, публичный объект | Одинаковые ID разных tenant остаются в отдельных группах. Связь между tenant допустима лишь как явно засвидетельствованный предмет проверки, без объединения partitions |
| Workflow precondition | Положительно наблюдаемый запрещённый pre-state и связанное выполнение защищаемого шага, курс правила по версии workflow | Параллельное изменение, альтернативное условие | Запрос шага без результата или отсутствующее событие проверки не доказывают обход |
| Expected steps | Версионированный конечный маршрут и положительное свидетельство несовместимого завершения, например явная закрытая история шагов от профильного источника | Внутренние шаги, async, другие допустимые ветви | Обычная последовательность HAR не гарантирует полноту истории. При отсутствии закрытого источника — coverage gap |

### Область первых правил и таблица решений

Первые четыре строки §5 образуют MVP. Ownership, tenant isolation, workflow preconditions и expected steps отложены до появления достаточных source contracts. Пропущенный шаг в HAR не доказывает bypass.

До сравнения для каждой строки проверяются версия политики, операция, единый origin, namespace ресурса, partition и эпоха. Разные tenant partitions никогда не объединяются. При unknown tenant межсобытийная оценка indeterminate. При assumed_single_tenant предположение хранится явно и не удовлетворяет требованию подтверждённого tenant; допустима только оценка внутри одного сообщения по tenant-независимому правилу. При tenant_not_applicable профиль должен явно обосновывать отсутствие tenant dimension у операции; явный tenant в источнике опровергает эту предпосылку. Будущая проверка межтенантной выдачи потребует отдельного правила и положительной связи субъект–ресурс–эффект.

| Rule tag | Операнды, обязательная конфигурация и evidence | consistent_with_observations / candidate при выполненных предпосылках | indeterminate / not_applicable / опровергающее evidence |
| --- | --- | --- | --- |
| allowed_transition | Два observed enum одного словаря. Профиль задаёт before/after selectors, исчерпывающий набор разрешённых пар, operation и источник непосредственности. Для MVP нужна явная запись одного перехода с двумя top-level scalar fields; полная история между версиями отложена | Пара входит / отсутствует в полном наборе | Нет доказательства непосредственности / другая операция / наблюдаемый промежуточный шаг отменяет оценку этой пары |
| forbidden_transition | Два observed enum, before/after selectors, запрещённые пары и условия исключений. Та же версия политики и доказанная непосредственность через явную запись одного перехода с двумя top-level scalar fields | Пара вне запрета или доказано исключение / пара запрещена и условия исключений проверены | Неизвестная применимость исключения / другой namespace / подтверждённая компенсация, разрешённая политикой, снимает кандидата |
| monotonic_constraint | Два bounded integer одной единицы либо ordinal enum одного объявленного порядка. Профиль задаёт selector, направление, допустимость равенства, источник порядка версий и reset/epoch mapping. Обе версии относятся к одной эпохе | Сравнение удовлетворяет объявленному порядку / нарушает его | Неизвестен порядок, шкала или авторитетность проекции / разные эпохи / подтверждённый reset или stale replica опровергает единый ряд |
| required_relationship | Два scalar одинакового объявленного типа из одной версии и проекции ресурса, полной в отношении обоих операндов (не backend state). Профиль задаёт оба selector, совместимую проекцию, null policy и exact equality либо конечную таблицу допустимых typed pairs | Отношение выполнено / оба операнда наблюдаются и отношение ложно | Поле отсутствует или тип неоднозначен / другой тип операции / установленное различие версий снимает кандидата |

Для MVP источники непосредственности ограничены явной записью перехода с доступными before/after top-level scalar fields и профильным доказательством их семантики. Nested history, реконструкция пропущенных шагов и вывод о непосредственности из двух разнесённых snapshots не поддерживаются. Для межсобытийного правила требуется проверенная принадлежность к одной resource identity и tenant partition, а не просто членство в workflow/trace group. Использовать только validated upstream identity evidence и явно поддержанные source bindings; неизвестность или privacy gap в обязательной привязке блокируют правило.

Порядок решения общий. Недоверенный bundle даёт failed. Доказанная неприменимость области даёт not_applicable. Недостаточные предпосылки дают indeterminate. Только затем вычисляется отношение. Опровержение обязательной предпосылки аннулирует candidate и запускает повторную оценку применимости. Для сохранившегося кандидата limited означает одну достаточную цепочку источников; corroborated требует второй независимой цепочки с отдельным происхождением наблюдения эффекта. Два анализатора, повторный импорт и две проекции одного сообщения такой цепочки не дают. Существенное встречное свидетельство при сохранении всех предпосылок переводит любой из этих уровней в contested. Возврат возможен после явного разрешения противоречия со ссылкой на основание. Проценты не назначаются.

## 6. Идемпотентность

Профиль задаёт operation tag, method/route mapping, тип ключа, partition, область resource/operation, совместимые типизированные request-поля, TTL с единицей и наблюдаемым началом окна. Окно полуоткрытое. Для сравнения обе попытки должны гарантированно попадать в одно окно с учётом погрешности. Истёкший TTL разделяет окна, неизвестный TTL, область или неоднозначная граница дают indeterminate. Строка и число не сравниваются как один ключ. Для retry требуются совместимые операция, ресурс и семантические поля; повторное использование ключа с иным содержимым не доказывает повтор эффекта.

Профиль задаёт effect namespace, тип устойчивого ключа бизнес-записи, авторитетное поле результата, терминальные статусы, правила aliases, reversal и связь request–effect. Различимость требует двух канонических идентичностей в этой области и наблюдаемой финальности обеих записей по указанному источнику. Разные response IDs, URL и polling receipts могут представлять один эффект. Pending/202 не финальны. Несовместимые terminal outcomes дают только отдельную гипотезу о противоречии представлений, если независимость эффектов неизвестна.

Разрешать только явную профильную привязку ключа к конкретному request header (включая Idempotency-Key), top-level scalar JSON или структурированному form parameter с единственным типизированным значением. Источник, направление, имя и ordinal проверяются. Дублированные или conflicting keys делают оценку неоднозначной. Cookies, JWT, bearer/session credentials, произвольные query/URL, trace IDs и классифицированные чувствительные поля исключены. Equality transient в памяти, с лимитом длины. Повторное использование Core registration_key не связано с операцией приложения.

Для idempotency candidate нужны разные occurrence, ссылки на запросы и финальные эффекты, удовлетворяющие критериям выше. Повтор запроса без ключа даёт observed repeat. Совпадение ключа у разных ресурсов не объединяет ресурсы. Одно наблюдаемое создание при двух ответах опровергает гипотезу двух эффектов, если источник гарантирует полноту в нужном окне.

## 7. Конкурентный доступ и согласованность

| Вариант | Минимальное основание для candidate | Предел вывода |
| --- | --- | --- |
| Potential Race Condition | Два различимых mutation attempts одного ресурса в известном контексте, совместимые интервалы экспортёра с наблюдаемым перекрытием, конкретный инвариант и положительное свидетельство конфликтующего применения, например два разных результата принятия одной ожидаемой версии | Только гипотеза о механизме. Если известны лишь времена, вернуть relation overlap. Повтор одного результата не считать вторым эффектом |
| Potential TOCTOU | Явно сопоставленные check и use одной операции, проверенное условие или версия, свидетельство изменения между ними и результата use на устаревшем основании | Последовательности GET/PUT недостаточно. Без evidence основания use допустим stale candidate при выполнении его собственного правила |
| Stale state | Наблюдаемая версия и относящееся к тому же ресурсу действие со старой версией плюс профильная политика версии и свидетельство несовместимого принятия | Кешированное чтение или отклонённое условное изменение само по себе допустимо |
| Conflicting transition | Один ресурс, известные tenant/эпоха и версия, два взаимоисключающих observed значения согласно профилю | Конфликт представлений сохраняется даже при неизвестном порядке. Он не устанавливает две записи на backend |

В baseline бизнес-функция `_interval` возвращает nominal start/end и внешние границы, иногда только часть этой тройки. Workflow-функция `_temporal_bounds` проверяет finite duration и возвращает только внешние границы. Для нового отношения берутся исходные started и duration одного exporter clock domain одного blob. Само объединение нескольких clocks в одном HAR не подтверждает общий clock domain. Требуются корректная дата, явный offset (кроме -00:00), приведение к UTC, 1–6 fractional digits и конечная неотрицательная duration в миллисекундах, исключая bool. При ошибке, overflow, неустановленном общем clock или недостаточной precision результат unknown.

Для точности p знаков, начала s и конца e=s+duration взять консервативный запас m=10^(-p) секунды + 1 мс, как в обеих функциях. Возможное начало лежит в [s−m,s+m], конец в [e−m,e+m]. Если верхний возможный конец A строго меньше нижнего начала B, вернуть strict_exporter_order(A,B), симметрично для обратного порядка. Иначе robust_exporter_overlap требует положительной duration обоих и строгого max(sA+mA,sB+mB) < min(eA−mA,eB−mB). Все прочие валидные случаи — possible_overlap, включая касание внешних или внутренних границ и точечный интервал без строгого порядка. Это категория неопределённости, допустим нулевой общий интервал. Только robust допускается как временная предпосылка race candidate. Ни одно отношение не подтверждает серверную конкуренцию, причинность или commit order.

## 8. Input contract и совместимость

Trusted bundle содержит один ImportResult, BusinessLogicAnalysis, WorkflowAnalysis, SensitiveDataAnalysis и immutable manifest оркестратора. Manifest фиксирует baseline схемы, case identity, receipt ID, blob digest, locator profile, версии адаптера/анализаторов, профиль lifecycle и workflow, tenant policy, все effective options и бюджеты, статусы и покрытые локаторы. Использовать детерминированную типизированную сериализацию безопасной конфигурации с версией. Не хешировать трафик для идентификации профиля. Указатель на тот же immutable ImportResult связывает результаты в памяти. Самодекларация manifest неизвестным вызывающим недостаточна.

Перед evaluation сверить manifest с ожидаемой конфигурацией и native metadata каждого результата. Для 14.1, где нет полного run-level receipt/options, дополнительно проверить event references; даже при пустом списке нужен доверенный manifest. Для 14.2 сверить lifecycle profile, workflow profile, tenant policy и statuses upstream. При расхождении case/blob/receipt, подмене профиля, options, ruleset либо невозможности удостоверить происхождение вернуть failed без candidates. Частичная обработка того же входа может обслужить только правила с доказанной локальной полнотой. Нельзя брать положительный privacy clearance из другого receipt, даже при совпадающем blob.

### Manifest v1 и владение входами (вариант C)

Единственный публичный вход оркестратора — ImportResult и проверяемые конфигурации. Он создаёт bundle внутри вызова, владеет ссылками до завершения и передаёт их внутреннему evaluator. Bundle, manifest или upstream results вызывающего не принимаются, включая десериализованные и пустые объекты. Frozen models защищают от обычной мутации, но не удостоверяют происхождение и не изолируют произвольный Python-код в процессе.

| Обязательное поле manifest | Тип и правило сверки |
| --- | --- |
| schema, configuration_schema | Фиксированные version tags orchestration и canonical configuration |
| source | (case, blob SHA-256, receipt ID, locator profile, import adapter/version, format, parser/schema, import status); из одного удерживаемого ImportResult, с проверкой receipt membership и всех задействованных links |
| configs | Полные effective import, workflow, business, sensitive и evaluator options; lifecycle, workflow и rule profiles, tenant policy, policy version и budgets. Для каждого — тип конфигурации, версия, нормализованное содержимое и config ID внутри доверенного запуска |
| runs | Для каждого из трёх upstream — роль, analyzer/ruleset и доступные native versions, status, ссылка на экземпляр результата в памяти; для workflow также статусы внутренних запусков |
| coverage | Версия coverage schema, detector/policy versions, binding к текущему экземпляру и ограниченная таблица подтверждений §10; отсутствие записи явно означает unknown |

После валидации профилей вычислить SHA-256 от versioned UTF-8 canonical JSON конфигурации с явными schema/type tags, сортированными ключами, без пробелов, с заполнением defaults. Порядок значимых списков сохранить, set-поля упорядочить по каноническому элементу. Допускать только заданные schema-specific типы: целые числа, bool, null и утверждённые публичные символы. Исключение для фактического `ImportLimits.max_seconds: float`: конечное число в допустимом диапазоне кодируется типизированным точным IEEE-754 binary64 представлением (canonical `float.hex()`), без округления или преобразования к integer. NaN и infinity отклоняются. `ImportRun.options` содержит именно ImportLimits; произвольные `ImportOptions.source` и `registration_key` не являются effective limits и не входят в configuration digest. Они не публикуются через manifest. Произвольные строки, непроверенные metadata и значения трафика отвергаются до хеширования. Проверяются и структура, и digest. Lifecycle mappings, vocabulary и scope должны обеспечивать типы и области, заявленные workflow и правилом. Совпадающие имена и версии при разном содержимом несовместимы.

В baseline `analyze_workflows` строит следующие параметры. W означает **фактический** WorkflowCorrelationOptions после применения всех defaults. Значения справа без W являются собственными defaults downstream-моделей.

| Модель | Прямой перенос одноимённых полей W | Переименование | Остальные effective defaults |
| --- | --- | --- | --- |
| BusinessLogicOptions | max_exchanges, max_url_bytes, max_json_bytes, max_json_depth, max_json_nodes, max_diagnostics | max_total_bytes ← W.max_total_json_bytes | max_fields=4096, max_comparisons=4096 |
| SensitiveOptions | max_exchanges, max_diagnostics, max_url_bytes, max_json_depth, max_json_nodes, max_headers_per_message, max_parameters_per_message | max_body_bytes ← W.max_json_bytes, max_total_body_bytes ← W.max_total_json_bytes | max_evidence_per_message=256, max_total_evidence=100000, max_candidate_bytes=65536, max_total_candidate_bytes=67108864, max_path_segments=128, max_cookies_per_message=256, max_messages_per_exchange=2, max_matches_per_value=128 |

Сверять полную схему полей при изменении версии. Незнакомое поле требует обновления mapping. Оркестратор повторяет PHASE 13 и 14.1 максимум один раз на bundle, используя указанные значения и тот же lifecycle profile. Сопоставляет SensitiveDataAnalysis по analyzer/version/ruleset, case/blob/receipt, import_status и status; BusinessLogicAnalysis по ruleset, profile_id/version и status; WorkflowAnalysis дополнительно по lifecycle/profile IDs и versions, tenant_policy и обоим сохранённым upstream statuses. Все используемые event, group и field refs разрешаются до той же позиции, canonical message и receipt link. Для пустого результата сохраняются те же проверки native полей и привязка вызова к конфигурации через manifest. Любое глобальное расхождение — failed даже при нуле кандидатов.

## 9. Output contract

Immutable StatefulSecurityAnalysis хранит безопасные ссылки на run, версию политики и ruleset, статус, таблицу CandidateEvidence, кандидаты, diagnostics и summary. Один StatefulSecurityCandidate имеет discriminator invariant/idempotency/race/toctou/stale/conflicting_transition. Общие поля — ID, профиль и правило с версиями, scope ref, ссылки на операнды, supporting/contradicting evidence IDs, temporal basis/uncertainty, confidence и основание, alternative codes и limitation codes. Пустой supporting набор недопустим. Отсутствие найденного counterevidence при неполном покрытии сохраняется как unknown.

CandidateEvidence хранит роль свидетельства, occurrence, canonical message ID, проверенный selector и ordinal, upstream observation/group/snapshot ID, версию преобразования и coverage. CandidateDiagnostic возвращает allowlisted stage/code и безопасные ссылки. Summary раздельно считает evaluated, consistent, indeterminate, inapplicable, emitted, suppressed, skipped и исчерпанные бюджеты. Outcome candidate не добавляет объекты в ResearchCase.

## 10. Provenance и privacy

Проверять путь от каждой стороны сравнения через upstream evidence к текущему exchange occurrence, его canonical ProtocolMessage, ReceiptOccurrenceLink, ArtifactReceipt и ArtifactBlob. Для shared message нужен именно текущий occurrence. Проверять direction, slot, selector, membership и совпадение нормализованного источника; ссылки с одинаковым ID и расходящимся payload исключать. Один и тот же вывод из двух проекций одних байтов не становится независимым подтверждением.

Candidate ID — versioned SHA-256 канонического массива из namespace анализа, validated safe profile/rule configuration identity+version, candidate type и source-linked evidence roles/IDs. Изменённая семантическая конфигурация не должна давать прежний ID даже при повторном использовании её имени и версии; внутри bundle такое расхождение отклоняется. Run options сами по себе не входят в candidate identity. Использование существующих Core source IDs для привязки evidence допустимо, но новые fingerprints из raw operand values запрещены. Упорядочить симметричные роли; направление check/use сохранить. Timestamp запуска и receipt ID хранить в run provenance отдельно: идентичный повторный импорт в деле сохраняет source-linked IDs при новой регистрации. Изменение смыслового правила требует новой версии. Raw key, value hash, URL, токены, cookie, PII и произвольный текст не включать в IDs, label, исключения, diagnostics или сериализацию.

Для каждого mapped source проверять declared sensitivity, безопасную роль, exact occurrence/message/field/ordinal и coverage PHASE 13. Отсутствие sensitive evidence при пропущенном обходе поля означает unknown. Профиль не может разрешить privacy-blocked источник. Если baseline не позволяет положительно установить охват конкретного локатора, выключить зависимую оценку и вернуть partial. Даже при полном обходе сохранять allowlist источников и проекций; pattern detector не гарантирует обнаружение всех proprietary secrets.

### SourceCoverage.v1 / PrivacyPolicy.v1

Минимальное предварительное изменение PHASE 13 для будущего MVP — публичная bounded операция классификации запрошенного локатора либо эквивалентная выдача подтверждений из фактического обхода. Она использует собственную политику PHASE 13 и сообщает, завершены ли проверки имени **и** значения. Копирование private classification constants и вывод allow из aggregate status/evidence запрещены.

Coverage record привязан к (case, blob, receipt, occurrence, canonical message, slot/direction, representation version, source kind, mapped selector ID, zero-based source ordinal). Ordinal отсчитывается до фильтрации в исходной коллекции; JSON selector обозначает однозначный top-level member, ordinal — его номер в порядке исходного объекта. Для headers/form использовать именно `Header.ordinal` / `FormParam.ordinal`, то есть сохранённую позицию в исходной HAR-коллекции до фильтрации, а не индекс нормализованного tuple. Пропущенная некорректная запись может оставлять разрыв ordinals. Отрицательные, повторяющиеся или неупорядоченные ordinals, несовместимость локатора и неизвестная полнота соответствующего source исключают разрешение. Внешний selector — утверждённый код, без свободного имени. При несовпадении направления, ordinal, selector или canonical payload разрешение недействительно.

Подтверждение содержит schema, detector/ruleset и policy versions, requested usage, две классификации (имя и значение), состояние обхода, completeness и информацию о потерях диагностики. **Block** имеет приоритет при явном запрете источника, роли или положительном sensitive match. **Allow** требует поддержанной политики и использования, положительного завершения всех необходимых проверок обеих частей, полной и однозначной source representation и проверенной привязки. **Unknown** покрывает остальные случаи, включая truncated source, незавершённый detector, лимит и потерянную диагностику с неизвестной областью действия. При подавлении diagnostics разрешение сохраняется только с независимым явным подтверждением полноты данного локатора и доказанной изоляцией потери. Block и unknown исключают операнд. Allow разрешает конкретное применение по версии политики; неизвестные ей секреты возможны.

### Transient operand resolver

ObservedStateField предоставляет тип и label, WorkflowAnalysis скрывает correlation values. Поэтому resolver обращается к исходному ImportResult только по проверенному локатору. MVP поддерживает top-level scalar JSON request/response, явно заданный одиночный request header и структурированный request form parameter. Коллекции, вложенные пути, arbitrary URL/query, credentials и неполные тела исключены. Для каждого operand проверяются §8 и chain §10, direction, selector, ordinal, уникальность и соответствие upstream observation. Конфликтующий canonical payload инвалидирует binding до извлечения.

Проверять размер до копирования и декодирования. Ограниченный разбор всего JSON проверяет глубину, число узлов и повтор ключей во всех объектах до принятия значения; запрещены неоднозначности, non-finite и неявное преобразование scalar. Missing даёт indeterminate, null — отдельный тип, сравнимый только при явном nullable contract. Bounded signed integer, strict bool, публичный enum и bounded opaque string/ref разных namespace имеют независимые типы; JSON float для integer отклоняется. Header/form text не превращается в число. Разбор/классификация значения допустимы только внутри доверенной границы; сравнение и помещение в transient cache требуют locator-specific allow. Ключ cache — локатор, тип, версия политики и usage. До удержания значения резервируются bytes/count; reuse разрешён только в том же bundle при совпадении привязки. После оценки, ошибки или исчерпания бюджета освободить ссылки, очистить cache и parser buffers в finally. Гарантированное обнуление Python memory недостижимо. Выход, dump, логи и исключения содержат только safe projections, outcomes и source refs; запрещены raw operands, idempotency keys, resource/credential values и их fingerprints, включая salted hashes.

## 11. Ресурсные бюджеты

Предварительные default / hard ceiling на запуск. Production defaults требуют синтетических измерений.

| Измерение | Default | Ceiling |
| --- | ---: | ---: |
| Профили | 1 | 4 |
| Правила на профиль | 16 | 64 |
| События | 1 000 | 10 000 |
| Rule evaluations | 16 000 | 100 000 |
| State/pair comparisons | 8 000 | 64 000 |
| Активные интервалы на partition | 32 | 128 |
| Кандидаты | 256 | 2 048 |
| Ссылки evidence суммарно, включая counterevidence | 2 048 | 16 384 |
| Diagnostics | 64 | 512 |
| Байты transient ключей суммарно / на значение | 262 144 / 128 | 2 097 152 / 512 |
| Входные байты одного профиля до разбора | 16 KiB | 64 KiB |
| Попытки извлечения операнда | 8 000 | 64 000 |
| Source bytes inspected resolver, включая повторные проходы | 4 MiB | 32 MiB |

До вызовов рассчитать совокупную стоимость верхних границ workflow и двух проходов каждого из 13/14.1 (внутреннего и самостоятельного), плюс resolver и удерживаемые результаты. Учитывать bytes, entries, headers, JSON nodes, comparisons, evidence и diagnostics каждого прохода отдельно. Если доступный бюджет не покрывает консервативную оценку, отказать до запуска. Существующий ImportResult уже материализован; его размер и case collections проверяются до построения новых индексов. Не заявлять жёсткий общий CPU/RAM bound для upstream без доказанных проверок до allocation. Списывать до чтения, разворачивания коллекции, вставки в active set, сравнения и публикации. Счётчики подавленных diagnostics, evidence, кандидатов и незаконченных evaluations независимы от вместимости списков. Стабильный обход §11 определяет первый исчерпанный лимит и воспроизводимый partial result.

Валидировать диапазоны до обхода и ограничивать входные конфигурации upstream. Профиль сверх лимита нельзя частично интерпретировать как полноценную политику. Для принятого набора стабильный порядок — profile/rule, occurrence, slot, ordinal. Индексировать по scope/operation/typed key. Упорядочивать интервалы внутри partition; bounded sweep списывает comparison до рассмотрения каждой пары. Переполнение active set прекращает оценку затронутого окна с явным gap. Запрещено сначала материализовать все пары или граф, а затем обрезать результат. Целевая сложность O(N log N + evaluations + comparisons + evidence refs); память ограничена входными upstream результатами и заданными бюджетами индексов/выхода. Замерять общий peak включая внутренние вызовы 14.2.

## 12. Partial results

Ошибочный профиль или недоверенная глобальная привязка — failed. При частичном импорте, недоступном теле, privacy gap, неизвестном времени или budget exhaustion сохранить проверенные независимые факты и отметить границу применения правила. Отдельно считать пропущенные записи, окна и незавершённые правила. Не выдумывать точное число потенциальных пар при остановке до их перечисления. Кандидат публикуется атомарно со всеми обязательными ссылками и известным counterevidence. Если места на них не хватает — подавить весь кандидат. Ограничение diagnostics не скрывает partial flag и счётчик suppressions. Complete описывает исполнение над предоставленным материалом, а не полноту событий приложения.

## 13. Контроль ложных срабатываний

Clock skew, округление и network delay снижают применимость temporal rule. Retry может повторно показать один эффект. Cache, CDN, WAF и разные projections могут вернуть несовместимые представления. При признаках посредника origin остаётся unknown. Async и eventual consistency объясняют переход от pending к terminal и возврат старой версии на реплике. Missing response, truncated body и выборочный HAR лишают оснований для отрицания события. Для каждого применимого объяснения хранить код и evidence за или против. «Нарушение» не выводится из HTTP 200, подтверждения приложением приёма, тайминга, отсутствия шага или сходства непрозрачных ID.

## 14. Synthetic acceptance matrix

Все примеры генерируются локально. Общая предпосылка — канонический bundle, явное правило, один известный origin/tenant, если строка не меняет условие. «Нет» в графе кандидатов означает отсутствие результата именно по проверяемому правилу. Диагностические коды ниже предлагаются как закрытый словарь.

| № · предпосылка и synthetic input | Ожидаемые наблюдения | Кандидат | Недопустимый вывод | Diagnostic |
| --- | --- | --- | --- | --- |
| 1 Разрешена пара A→B, обе стороны и непосредственность известны | Две версии, допустимая пара | Нет | Весь workflow безопасен | — |
| 2 Явно запрещена A→C, та же эпоха и запись перехода | Наблюдаемая запрещённая пара | invariant | Подтверждена порча БД | — |
| 3 Требуется B, захвачены только A и C без полной истории | Два endpoint состояния | Нет | Шаг B пропущен | missing_observation |
| 4 Tenant неизвестен у одного сообщения | Видна операция, scope неизвестен | Нет межсобытийного | Оба принадлежат одному tenant | unknown_scope |
| 5 Один ID встречается в двух tenant без связи выдачи | Две partitions | Нет | Доказан BOLA или общий ресурс | — |
| 6 Ключ повторён, один effect ref и та же операция | Две попытки, согласованные результаты | Нет | Доказана гарантия exactly-once | — |
| 7 Один ключ в сроке действия, два различимых финальных effect refs, профиль допускает один | Две выдачи с источниками | idempotency | Доказаны два списания только по HAR | — |
| 8 Две mutation с надёжным клиентским overlap, эффекты неизвестны; вариант с положительным конфликтом одной версии | Overlap в обоих вариантах | Нет в первом; race во втором при выполнении §7 | Доказана серверная конкуренция | missing_effect в первом |
| 9 Неперекрывающиеся интервалы двух mutation | Exporter ordering | Нет race по overlap | Доказан DB commit order | — |
| 10 Чтение v1, затем видна v2, mutation сообщает принятие v1 вопреки политике; вариант с явными связями check/use и промежуточного изменения | Связанные версии и effect ref | stale; toctou только во втором варианте | Любой GET был security check | — |
| 11 202, Location, две записи polling с одной operation ref | Async candidate, промежуточные представления | Нет idempotency | Каждое чтение создало эффект | — |
| 12 Partial import с известными пропущенными позициями | Coverage gap | Только независимо полностью обоснованные | Пустой список означает отсутствие нарушений | partial_input |
| 13 Response без тела либо truncated, поле обязательно | Доступность и предел поля | Нет по данному полю | Значение равно false | missing_observation |
| 14 Профиль назначает cookie/JWT ключом либо разрешённое поле отмечено sensitive | Отклонена конфигурация либо исключён локатор | Нет | Секрет допустим для публичной группировки | invalid_mapping / privacy_blocked |
| 15 Workflow от иного receipt либо effective options не совпадают | Binding failure | Нет, failed | Можно соединить по совпадению URL | dependency_mismatch |
| 16 Тот же blob зарегистрирован снова, upstream пересчитан | Те же occurrences, новая run provenance | Те же source-linked IDs | Новый эффект из-за receipt | — |
| 17 Одна плотная группа превышает comparison budget | Детерминированный обработанный префикс, gap | Только завершённые кандидаты | Проверены остальные пары | comparison_limit |
| 18 За нарушение есть два эффекта; независимый источник ставит под сомнение их финальность | Обе стороны evidence | contested либо abstain при утрате обязательного условия | Удалить counterevidence | conflicting_evidence |
| 19 Кешированная v1 после v2, видна смена replica, authoritative mutation отсутствует | Расхождение ответов и cache alternative | Нет stale-write | Доказан lost update | insufficient_basis |
| 20 В захвате redirect и внешние URL, sockets/DNS запрещены тестовой средой | Только локальные facts | Как при обычном локальном запуске | Переход по ссылке необходим | — |

Дополнительные контрпримеры обязательны для каждого rule tag: несопоставимые типы, одна строка HAR с повторным импортом, разные namespace, невалидные clocks, конфликт canonical payload и пограничное касание интервалов. Тест тайны использует synthetic markers в значении, имени, URL и исключении и проверяет весь сериализованный результат.

### Ожидаемые решения для матрицы §14

Для строк 1–20 соответственно: 1 consistent_with_observations; 2 candidate; 3–4 indeterminate; 5 not_applicable; 6 consistent_with_observations; 7 candidate только с доказанной независимостью эффектов; 8 indeterminate / candidate; 9 not_applicable для overlap-правила; 10 candidate в описанных вариантах; 11 not_applicable для дубликата финального эффекта; 12 partial с локальным outcome по каждой завершённой оценке; 13 indeterminate; 14 failed для запрещённой конфигурации либо indeterminate для заблокированного поля; 15 failed; 16 outcome исходного запуска; 17 partial с outcome завершённых сравнений; 18 contested candidate либо indeterminate при утрате предпосылки; 19 indeterminate; 20 outcome того же fixture без redirect. Failed/partial описывают запуск, остальные verdicts — конкретную оценку.

| № · Синтетический случай | Outcome | Кандидат | Diagnostic | Запрещённый вывод |
| --- | --- | --- | --- | --- |
| 21 Нет публичного положительного coverage | indeterminate | нет | coverage_unknown | Пустая выдача разрешает сравнение |
| 22 Sensitive complete, поле без подтверждения | indeterminate | нет | locator_uncovered | Проверены все значения |
| 23 Diagnostics усечены, локализация потери неизвестна | indeterminate | нет | diagnostic_limit | Все проверки поля завершились |
| 24 Значение effective max_fields расходится | failed | нет | dependency_mismatch | Defaults можно пропустить |
| 25 Один ID/version, разные mappings | failed | нет | config_mismatch | Профили эквивалентны |
| 26 Внешний bundle с правдоподобным manifest | failed до evaluation | нет | untrusted_bundle | Frozen объект удостоверяет запуск |
| 27 Пустой upstream другого receipt | failed | нет | dependency_mismatch | Пустота обходит binding |
| 28 Разрешённые integer одной шкалы убывают вопреки правилу | candidate | monotonic_constraint | — | Допустимо вывести числа или их digest |
| 29 Duplicate JSON key вне выбранного поля | indeterminate | нет | duplicate_key | Выбрана корректная интерпретация |
| 30 Строковый ключ и числовой ключ | indeterminate для сравнения | нет | type_mismatch | Ключи равны после coercion |
| 31 Повтор гарантированно после TTL | not_applicable | нет | window_expired | Ключ глобально уникален |
| 32 Два ответа с разными alias одного финального эффекта | consistent_with_observations | нет | — | Выполнены две операции |
| 33 Пересеклись только внешние bounds | indeterminate для race | нет | possible_overlap | Измерен robust overlap |
| 34 Внешние интервалы касаются | indeterminate для race | нет | possible_overlap | Доказан строгий порядок |
| 35 Подтверждён reset эпохи monotonic rule | not_applicable | нет | premise_refuted | Достаточно снизить confidence |
| 36 Исчерпан лимит source bytes перед чтением второго операнда | partial / indeterminate | нет по этой оценке | operand_limit | Оба операнда сравнены |
| 37 Synthetic sensitive marker в profile metadata | failed | нет | invalid_profile | Можно вывести marker или его digest |
| 38 Unknown и assumed tenant без наблюдаемого binding | indeterminate для межсобытийной оценки | нет | unknown_scope | Это одна подтверждённая partition |
| 39 Effective ImportLimits.max_seconds=15.0, повтор той же конфигурации, затем 15.125; отдельный вариант NaN/Infinity | Стабильная typed config identity для равного значения, различная для 15.125; невалидный float отклонён | нет по невалидному входу | config_mismatch / invalid_profile при расхождении или невалидном вводе | Округление времени сохраняет совместимость |
| 40 Два разных rule configurations с одинаковыми именем/версией и evidence | config_mismatch внутри bundle; в отдельных запусках различная семантика не даёт коллизию candidate ID | только по применимому валидному правилу | config_mismatch при нарушении binding | Одинаковые ID/version доказывают одинаковую семантику |
| 41 Два endpoint snapshots без explicit transition record; отдельный вариант с before/after top-level scalar fields и профильной семантикой записи | indeterminate / evaluation по §5 | нет в первом; во втором по правилу | missing_observation в первом | Прямой переход доказан двумя snapshots |
| 42 Malformed header/form element пропущен импортёром, оставшийся элемент имеет source ordinal, не равный tuple index; подмена ordinal | indeterminate для неполного или несовместимого source; в полном допустимом источнике проверяется точный сохранённый ordinal | нет по невалидной привязке | locator_uncovered / dependency_mismatch | Нормализованный tuple index эквивалентен source ordinal |

## 15. Известные ограничения

HAR отражает представления экспортёра и может исключать внутренние проверки, фоновую обработку и окончательные проводки. Без требуемых операндов правило останется indeterminate даже в complete import. Вывод ограничен одним делом, blob и доверенным запуском. Работа на реальных browser exports, показатели точности и нагрузочные характеристики 14.3 ещё не проверялись. Числа PHASE 14.2 не являются benchmark нового evaluator.

## 16. Этапы и решения для Final Architecture Review

| Этап | Зависимости и результат для приёмки | Synthetic tests | Вне этапа |
| --- | --- | --- | --- |
| Предварительный PHASE 13 hardening | Согласованный публичный coverage API владельца PHASE 13. Подтверждение имени, значения, completeness и версии по точному локатору | 14, 21–23, 42, усечённый body и смена направления | Любые бизнес-инварианты |
| A. Foundation | Hardening и вариант C. Trusted bundle, fail-closed resolver, provenance, immutable result и бюджеты до allocation | 12–17, 21–30, 36–40, 42; числовое сравнение через внутренний synthetic evaluator | Публикация доменных кандидатов |
| B. Базовые правила | A и утверждённые typed profiles §5. Четыре тега проходят все ветви решений и suppression | 1–5, 18, 28, 35, 40–41, missing/null и разные эпохи | Ownership, межтенантные выдачи и пропущенные шаги |
| C. Идемпотентность | A/B, профиль области, окна и авторитетной конечной записи. Различать повтор, polling и два эффекта | 6–7, 11, 16, 30–32; неизвестный TTL, aliases и compensation | Автоматическое воспроизведение запросов |
| D. Время и конфликты | A–C и профильные evidence о версиях, check/use и эффектах. Четыре temporal relations и отдельные правила race/TOCTOU/stale/conflicting transition | 8–10, 18–20, 33–35; zero duration, разные clocks, опровергнутая предпосылка | Утверждения о серверном commit order |
| Последующая оптимизация orchestration API | После измерения A–D. Версионированный возврат внутренних upstream из workflow runner, паритет всех bindings, budgets и outcomes | Тот же corpus при обоих способах orchestration, включая пустые и partial результаты | Изменение правил оценки |

Вариант C и одно дополнительное вычисление 13/14.1 утверждены как архитектура MVP. Обязательный первый этап — отдельный контракт и приёмка PHASE 13 Source Coverage & Privacy Policy Hardening; затем A–D (PHASE 14.3.1–14.3.4). Утверждение этой архитектуры не разрешает реализацию последующих этапов без отдельного scope и критериев приёмки. До включения каждого доменного правила необходимо утвердить конкретные профильные источники непосредственности, финальности и версии; неподдержанные источники дают indeterminate. Production defaults требуют benchmark; tenant isolation остаётся отдельным будущим решением.

## 17. Definition of Done

Для последующей реализации требуется отдельно утверждённое техническое задание каждого этапа. Приёмка включает 42 сценария, отрицательные тесты rule tags, стабильные IDs, проверку provenance и privacy при частичных и пустых результатах, отсутствие network I/O и Core mutation, deterministic truncation на плотной группе и замер общего пика памяти. Должны проходить baseline regression, targeted tests, Ruff, scoped format, compileall и pip check. Отчёт фиксирует границы достоверности и результаты синтетических испытаний. Architecture contract принят; реализация, выполнение новых synthetic scenarios и performance acceptance ещё не проводились.

## 18. Stage A implementation checkpoint (2026-12-05)

PHASE 13.1 prerequisite published at `9c9c4076d4b1e21f4330a76fe5181066b55b98aa`. Stage A Foundation is implemented and accepted for publication after local technical review (972 full pytest, 88 targeted; synthetic benchmark and scoped quality checks passed). [Implementation and final-review report](reports/PHASE_14_3_1_ANALYSIS_FOUNDATION.md). The commit containing this record identifies the release. Earlier implementation-pending statements refer to the original architecture approval or remaining stages. The 42-row master matrix remains the specification, not a claim that stages B-D have passed. No changes to the semantics of those stages.

The public manifest uses a versioned digest of numeric effective options only, with private profiles/policies bound structurally inside the owning run. Stage B must establish validated semantic rule/candidate identity separately without leaking configuration metadata. Cross-event comparisons currently require observed tenant/origin, an upstream resource relation and exact positive clearance of the resource and separately declared tenant resource identity in distinct namespaces. Unsupported tenant sources/multiple mappings are indeterminate; no expansion of PHASE 13.1 usages. Aggregate reservations are provisional declared work allowances, not hard CPU/RSS bounds. Private version-pinned resolver/native helper use, author-independent review, actual HAR validation and CI remain limitations.

Stage B requires its own approved scope and criteria. No business invariant, idempotency, concurrency or other security candidates are emitted by stage A.

## 19. Stage B implementation checkpoint (2026-12-05)

Stage A Foundation published at `00fce16646c59b30949474c96746ac2e9ab5a720`. Stage B is implemented and accepted for publication after local technical review (1049 full pytest, 77 Stage B targeted; 88 unchanged Foundation tests; five synthetic workloads and scoped quality checks passed). [Stage B implementation and final-review report](reports/PHASE_14_3_2_BUSINESS_INVARIANTS.md). The commit containing this record identifies release. Earlier pending statements refer to historical checkpoints or remaining stages. The 42-row master matrix remains the specification; no claim that C/D passed.

Implemented MVP is four typed rules only, closed profile vocabulary, explicit collection/operation and semantic source declarations, exact caller-supplied coverage requests, positive proof for every proven verdict, atomic candidate output and bounded shared budgets. Tenant-dependent Stage B relations require the exact same cleared response JSON tenant member referenced by workflow and lifecycle resource evidence; other joins abstain. Same-record rules do not establish backend state. Monotonic relations use independent authoritative sequence, epoch and projection guard, not HAR ordering. Confidence limited; unsearched counterevidence unknown. Full private workflow/policy snapshot bound to safe semantic configuration identity. No new parser/classifier, prior analyzer or dependency changes. No separate author-independent review, real HAR validation, CI or production accuracy guarantee. Stage C (Idempotency) and D (Concurrency) require separate implementation/acceptance; no changes to their contract semantics.

## 20. Stage C implementation checkpoint (2026-12-05)

Stage C Idempotency implemented; local technical verification 1191 full / 142 targeted tests, all 1049 prior tests retained; Ruff, scoped format, compileall, pip check, diff check and seven synthetic workloads passed. Mixed 1000 exchanges (100 applicable, 1700 locators) 3.9293 s, peak Python bytes 35143317 excluding import. Fully applicable 500/1000 capacity workloads abstain because of existing coverage/request limits. Closed explicit profiles, exact locators, narrow item routes/tenant binding/authoritative relative clock/final record semantics, conservative group taint, complete shared proofs and atomic evidence limits. No author-independent review, actual HAR validation or measured production accuracy. Next separately scoped PHASE 14.3.4 Concurrency. [Stage C implementation and verification report](reports/PHASE_14_3_3_IDEMPOTENCY.md). The commit containing this record identifies release. Master matrix remains the specification, not a claim that Stage D passed. Earlier pending statements are historical. Candidate hypotheses do not prove backend duplicate execution. No changes to Stage D contract.
