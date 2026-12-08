# Changelog

Все заметные изменения SRF фиксируются здесь. Пакетная версия и внутренние этапы разработки не смешиваются.

## [0.1.0] — Project Foundation

- Создан Python package с src-layout и CLI.
- Добавлены пример конфигурации, базовые тесты и структура модулей.
- Подготовлены инструкции локальной разработки.

## Repository Security

- Уточнены исключения для секретов, локальных данных, captures, databases, evidence и generated artifacts.
- Сохранена возможность добавлять исходники и синтетические fixtures с именами, содержащими security-термины.

## Product Strategy & Architecture

- Добавлены стратегия продукта, архитектура, требования, обзор, дорожная карта и технические решения.
- Зафиксированы границы offline LEVEL 1/2 и future controlled LEVEL 3.
- Обновлены текущий статус проекта и handoff.

## Vulnerability Coverage Matrix

- Добавлена матрица 37 записей в 10 тематических направлениях.
- Зафиксировано различие между планируемым покрытием и реализованными security engines.

## Core Observation Model

- Специфицированы сущности и связи для наблюдений, доказательств, идентичности и аналитических выводов.
- Описаны partial/truncated/unknown states и повторные события.

## Core v0.2.1 — Domain Models & Hardening

- Реализованы immutable domain models и in-memory ResearchCase.
- Добавлены deterministic ProtocolMessage IDs, provenance validation и registration semantics.
- Добавлены safe diagnostic helpers и независимые состояния Knowledge, Availability и Consistency.
- Проверки: 30 pytest tests passed; Ruff passed.
- HAR/Burp import, persistent storage и vulnerability engines пока не реализованы.


## Core Identity Hardening — PHASE 07.1

- Разделена идентичность ArtifactReceipt и SourceRecordOccurrence: новое поступление не меняет ID исходной записи.
- Добавлена ReceiptOccurrenceLink для связи нескольких поступлений с одним исходным вхождением.
- Зафиксированы versioned identity keys v2 для SourceRecordOccurrence, ReceiptOccurrenceLink и ProtocolMessage.
- Усилена структурная проверка provenance и добавлены тесты повторного импорта и некорректных связей.
- Независимая проверка: 33 pytest tests passed; Ruff и git diff --check passed.
- HTTP Import Adapter, SQLite и Security Engines не реализовывались.

## PHASE 08 — Format-Agnostic HTTP Import Contract

- Согласован независимый архитектурный контракт локального импорта и нормализации HTTP-артефактов, включая identity/provenance, fidelity, частичные ошибки и offline boundaries.
- Burp, ZAP, Caido и другие инструменты остаются необязательными источниками; предварительный первый профиль — HAR 1.2.
- Добавлен ручной synthetic HAR reference fixture без реальных захватов; совместимость с фактическим браузерным экспортом ещё не проверена.
- Импортёр, Core changes, SQLite и Security Engines в PHASE 08 не реализованы.

## PHASE 09 — HAR 1.2 Adapter & Structured Fields

- Реализован offline HAR 1.2 import API поверх Core Identity v2 без изменения Core.
- Нормализуются request/response, ordered headers, Body views и явный Base64; исходные HAR bytes остаются отдельным ArtifactBlob identity.
- Сохранены HAR `request.postData.params` как отдельные структурированные поля, request/response cookies и `content.compression` metadata без wire-level claims.
- Повторный импорт сохраняет identity; конфликтующий ProtocolMessage не создаёт противоречивый normalized view.
- `max_entries` ограничивает число нормализуемых записей, при этом все обнаруженные entries до абсолютного hard ceiling 100,000 получают Occurrence/ReceiptOccurrenceLink; пропуски отражаются в `skipped_records`.
- Добавлены synthetic tests для structured fields, cookie secrecy in diagnostics, compression, idempotency, resource limits и provenance.
- Независимая локальная проверка: 53 pytest passed; Ruff, compileall, diff/whitespace checks passed.
- Реальные HAR exports из браузеров ещё не проверялись; CLI integration, persistent storage и Security Engines не входят в этап.

## PHASE 10 — HTTP Inventory & Endpoint Analysis

- Добавлен offline analyzer поверх normalized ImportResult; HAR parser не смешан с endpoint analysis.
- Endpoint key: canonical origin + exact path; operation key: endpoint + observed HTTP method. IDs deterministic и case-scoped.
- Canonicalization покрывает scheme/host case, IDNA, IPv6, default ports и empty path. Query, fragment и userinfo не входят в endpoint key.
- Добавлен inventory query/form parameter names с repeated occurrence counts и source provenance; values не копируются в inventory.
- Добавлены response status counts и response evidence без business-success labels.
- Response pairing выполняется только внутри source exchange; ambiguous и orphan messages остаются unattributed.
- Проверяется соответствие normalized messages canonical Core ProtocolMessage, SourceRecordOccurrence и ReceiptOccurrenceLink текущего ArtifactReceipt.
- Добавлены bounded limits и safe diagnostics.
- CLI: `srf http inventory <local-har-path> [--case-id CASE_ID]`; JSON stdout, exit codes 0/1/2.
- Synthetic tests: endpoint grouping, method separation, exact path behavior, query/form inventory, value secrecy, response pairing, provenance, resource limits и CLI offline behavior.
- Локальная приёмка: 73 pytest passed; Ruff и compileall passed. PHASE 10 опубликована в GitHub в integration commit `39ff8170a8369f0fe633adf18ef529dd51a9b563`; remote `main` SHA `6531f26e284502a260fdf2bc17019b19f50c0a32`.

## PHASE 11 — Semantic Response Analysis

- Добавлен отдельный offline analyzer `srf.analyzers.semantic_response` поверх immutable HAR `ImportResult`; Core, HAR adapter и PHASE 10 Inventory не менялись.
- Разделены observed HTTP status/status class, application JSON signals и business operation status. Business status в v1 всегда `unknown` без endpoint-specific business contract.
- Разрешены только top-level JSON fields `error`, `errors`, `success`, `ok`; generic `status`, `code`, `message` и nested/vendor-specific поля не интерпретируются.
- JSON parsing требует заявленного `application/json` или `application/*+json`, полного доступного body, strict UTF-8, duplicate-key rejection и запрета NaN/Infinity.
- Добавлены per-response/total byte, depth/node/evidence/exchange limits, deterministic assessment/evidence IDs и safe diagnostics без raw JSON/field values.
- Добавлены JSON Pointer evidence, qualitative confidence, alternative explanations и receipt/occurrence/canonical message provenance checks.
- Redirect status/metadata фиксируются без redirect following, chain reconstruction или origin attribution.
- CLI не расширялся: API остаётся отдельным модулем до согласования workflow.
- Synthetic tests: explicit positive/negative/conflicting signals, ambiguous values, unknown fields, media type conflicts, empty/missing/truncated/malformed body, duplicate keys, invalid UTF-8, resource limits, redirects, pairing, provenance, determinism и offline behavior.
- Локальная приёмка: 33 targeted tests passed; полный pytest **106 passed**; Ruff и compileall passed. PHASE 11 опубликована в GitHub в integration commit `39ff8170a8369f0fe633adf18ef529dd51a9b563`; после cross-phase hardening текущий targeted suite — 38 tests. Remote `main` SHA `6531f26e284502a260fdf2bc17019b19f50c0a32`.

## PHASE 12 — Identity & Authorization Correlation

- Добавлен отдельный offline analyzer для allowlisted identity/access-control hints из HTTP request messages.
- Извлекаются Authorization scheme, JWT header/payload metadata, allowlisted top-level claims, identity headers, query/form parameter hints, session/token cookie hints и ограниченные path collection candidates.
- JWT compact structure разбирается локально; подпись, issuer, audience, expiry и key trust не проверяются. Все claims явно маркируются как unverified.
- Opaque Authorization credentials и cookie values участвуют только в in-memory exact equality comparison; исходные credentials и значения не попадают в result.
- Exact equality groups ссылаются на deterministic signal IDs, не содержат raw values и не вычисляют hashes из значений.
- Добавлены только candidate relations для exact equality между subject/user/resource/tenant hints. Они не означают ownership, authentication success, authorization decision или BOLA.
- Authentication и Authorization status остаются unknown. Core IdentityContext не мутируется; Findings и CLI workflow не добавлялись.
- Добавлены receipt/occurrence/canonical ProtocolMessage Provenance checks, duplicate-reference rejection, deterministic IDs, strict parsing и bounded diagnostics/credential/parameter/token/signal processing.
- Synthetic tests: JWT parsing/duplicate keys, unverified claims, identity headers, query/form/path hints, cookie and opaque credential equality, privacy, type preservation, limits, Provenance, determinism и no-network behavior.
- Локальная приёмка: 41 targeted tests passed; полный pytest 147 passed; Ruff и compileall passed. PHASE 12 опубликована в GitHub в integration commit `39ff8170a8369f0fe633adf18ef529dd51a9b563`; после cross-phase hardening текущий targeted suite — 47 tests. Remote `main` SHA `6531f26e284502a260fdf2bc17019b19f50c0a32`.


## PHASE 13 — Sensitive Data & Secret Analysis

- Добавлен отдельный offline analyzer `srf.analyzers.sensitive_data` с Python API и safe evidence models; CLI workflow не расширялся.
- Анализируются request/response headers, cookies, URL userinfo/query/fragment/path, HAR form parameters и доступные textual bodies.
- Добавлены conservative detectors для named credentials, Bearer/Basic, JWT/PEM, GitHub/Slack/Google/AWS/Stripe formats, email/phone/SSN/SNILS/IP, Luhn-valid cards и MOD-97 IBAN.
- Raw values, URLs, body excerpts, cookie/token values, untrusted selectors и importer exception text не попадают в output. Evidence использует deterministic IDs, validated source selectors, safe field names/JSON Pointers, offsets и постоянный redaction marker.
- Добавлены charset conflict/allowlist validation, URL/path/cookie/parameter/body/candidate/JSON/evidence/diagnostic limits, safe partial states, strict receipt/occurrence/message provenance и no-network tests.
- Исправлены occurrence attribution и evidence ID collisions для shared messages, unsafe selectors/diagnostics, sensitive field-name echo, cookie ordinal collision, unbounded cookie parsing, unsupported charset bypass и silent oversized PEM/JWT candidates.
- Synthetic tests: 51 targeted passed; полный pytest **209 passed**; Ruff check, scoped format check и compileall passed. Реальные browser exports не проверялись. PHASE 13 опубликована в GitHub в integration commit `39ff8170a8369f0fe633adf18ef529dd51a9b563`; remote `main` SHA `6531f26e284502a260fdf2bc17019b19f50c0a32`.
- Отчёт: `docs/reports/PHASE_13_SENSITIVE_DATA_ANALYSIS.md`.

## PHASE 14 — Business Logic & Stateful Analysis Contract

- Утверждён архитектурный контракт offline Business Logic & Stateful Analysis: observed facts, derived relations, hypotheses и vulnerability candidates имеют разную семантику.
- Зафиксированы RequestedStateHint отдельно от response-only ObservedStateField/StateSnapshot, conservative ResourceIdentity, строгий Provenance, temporal uncertainty, Unknown semantics и bounded processing.
- Установлено, что совпадение resource identifier не доказывает ownership, HAR timestamp не доказывает backend commit order, а HTTP 200 не доказывает бизнес-успех.
- PHASE 14 разделена на 14.1 Stateful Observation, 14.2 Workflow Correlation и 14.3 Advanced Stateful Security Candidates; последующие части требуют отдельного согласования.
- Контракт: `docs/BUSINESS_LOGIC_STATEFUL_ANALYSIS_CONTRACT.md`; отчёт: `docs/reports/PHASE_14_BUSINESS_LOGIC_ARCHITECTURE.md`.

## PHASE 14.1 — Stateful Observation

- Добавлен offline analyzer `srf.analyzers.business_logic.analyze_business_logic(import_result, options, profile)`; публичный API экспортирован через `srf.analyzers`.
- Добавлены immutable models для events, operation-intent candidates, resource identity inputs, RequestedStateHint, ObservedStateField, partial StateSnapshot и exporter-interval StateTransitionCandidate.
- Resource identity строится независимо от наличия state fields; grouping сохраняет origin/collection/typed identifier/tenant boundaries. Unknown tenant не объединяется автоматически.
- StateSnapshot строится только по response. HTTP status не превращается в business-success verdict; transition остаётся кандидатом по exporter intervals, не доказательством server order/causality.
- LifecycleProfile поддерживает bounded custom top-level JSON vocabulary. Sensitive field guard основан на PHASE 13 `_SECRET_FIELDS`, `_PII_FIELDS`, `_FINANCIAL_FIELDS` плюс explicit aliases; нормализация учитывает case, underscore, hyphen и camelCase во всех mapping roles.
- PHASE 13 не изменялась и продолжает независимо находить synthetic financial-data evidence. Raw sensitive values не попадают в BusinessLogicAnalysis.
- Проверки: `tests/test_business_logic.py` — **349 passed**; полный pytest — **558 passed**; Ruff check/format и compileall passed. Только synthetic fixtures; реальные browser exports и нагрузочный benchmark не выполнялись.
- Отчёт: `docs/reports/PHASE_14_1_STATEFUL_OBSERVATION.md`.

## PHASE 14.2 — Workflow Correlation (MVP implementation)

- Contract v1.0 утверждён в рамках поручения продолжить PHASE 14.2; реализация изолирована в `srf.analyzers.workflow_correlation` и экспортирована через `srf.analyzers`.
- Добавлены immutable options/profile/mapping/result models: typed workflow/async/parent-operation keys, tenant scope mappings, tenant policy, provenance-rich events/observations/groups/links/workflow candidates, async candidates, trace groups, diagnostics и summary.
- Correlation использует explicit mappings только из headers, URL query, structured HAR form params и top-level JSON scalar fields. Nested JSON traversal, raw form body parsing и automatic workflow-key inference отсутствуют.
- Tenant policies: require_known_match по умолчанию; single_tenant_capture и tenant_not_applicable только explicit. Unknown/conflicting/unavailable tenant fail-closed; origin isolation сохраняется.
- PHASE 13 SensitiveDataAnalysis используется как source-level privacy gate; sensitive field names, sensitive mapping metadata, credential-like values и недоступные/truncated sources исключаются. Raw correlation/tenant/trace values не попадают в output или IDs.
- Добавлены canonical ProtocolMessage/occurrence/selector/receipt provenance checks, including shared canonical messages across occurrences.
- Добавлен indexed bounded graph: equality groups, explicit parent-operation edges, cycle diagnostics, connected workflow candidates и full member counts при bounded output truncation.
- Добавлены 202/Location handoff и exact same-origin follow-up/poll candidates с temporal uncertainty; HTTP 200 не трактуется как operation success. W3C traceparent v00 анализируется отдельной trace plane и не объединяет business workflows.
- Добавлены resource caps для exchanges, mappings, headers/parameters, URL/JSON bytes/depth/nodes, observations, values, groups, links, workflows и diagnostics; превышения дают partial result и safe counters.
- Final targeted tests after independent review: **156 passed**; full repository pytest: **714 passed**. Full Ruff check, scoped Ruff format, compileall, pip check and git diff --check passed. The repository-wide Ruff format check still reports two unchanged PHASE 09 baseline files.
- Reproducible benchmark without tracemalloc: 1,000 exchanges — 0.86 s; 5,000 — 4.81 s; 10,000 — 9.69 s. A separate 5,000-exchange tracemalloc run measured 115.03 MiB Python peak and 34.56 s instrumentation time. At 10,000 exchanges, 10,000 events/observations and one group/workflow candidate were produced; no observations were skipped and network access was absent.
- Добавлен benchmark runner: `scripts/benchmark_workflow_correlation.py`.
- Контракт: `docs/PHASE_14_2_WORKFLOW_CORRELATION_CONTRACT.md`; implementation report: `docs/reports/PHASE_14_2_WORKFLOW_CORRELATION_ARCHITECTURE.md`.
- PHASE 14 и 14.1 опубликованы в integration commit `e09a67aa87ede2ca572ab578eff0485e4e513bfc`; PHASE 14.2 опубликована в `main` commit `a55189ab6150bf9b57549246ac05eb673e7c4f0f` (обычный fast-forward push).


## PHASE 14.2 — Independent Review & Final Acceptance (2026-12-04)

- Independent review identified and fixed shared canonical ProtocolMessage IDs with conflicting normalized headers/body across occurrences; all affected occurrences now fail closed. Regression tests cover header and JSON-body conflicts.
- Header/form ordinal validation skips collections above configured caps; Content-Type, form media-type and 202/Location header inspection stop before scanning over-limit headers. URL whitespace/control characters no longer establish origin scope.
- Final verification: 156 targeted workflow-correlation tests; 714 full pytest; full Ruff check, changed-path Ruff format, compileall, pip check and git diff --check passed. Two unchanged PHASE 09 files remain outside repository-wide Ruff format baseline.
- High-confidence secret-pattern scan found no PEM private keys, AWS/GitHub/Google/Slack/Stripe tokens or compact JWTs in the changeset. No real HAR/PCAP/evidence files are included; all fixtures are synthetic.
- Benchmark: 1,000 / 5,000 / 10,000 exchanges — 0.86 / 4.81 / 9.69 s without tracemalloc; 5,000-exchange memory run — 115.03 MiB Python peak.
- GitHub Actions workflow/CI run для репозитория отсутствует; acceptance основана на локальных checks. GitHub API подтвердил опубликованный main HEAD `a55189ab6150bf9b57549246ac05eb673e7c4f0f`.


## PHASE 14.3 — Architecture Contract v1.0 (2026-12-04)

- Утверждена архитектура Advanced Stateful Security Candidates (documentation-only): trusted in-memory orchestration, locator-specific privacy coverage, transient typed operands, four basic invariants, idempotency and conservative temporal candidates.
- Final review уточнил canonical configuration для finite float ImportLimits.max_seconds, source ordinals, identity семантических конфигураций и explicit transition evidence; acceptance matrix содержит 42 будущих synthetic scenarios.
- Обязательный следующий этап: отдельный контракт PHASE 13 Source Coverage & Privacy Policy Hardening. Код PHASE 14.3, новые тесты и benchmark ещё не реализованы.


## PHASE 13.1 — Source Coverage & Privacy Policy (local, publication pending; 2026-12-05)

- Add receipt-bound typed source coverage inspection, shared PHASE 13 detector primitives, positive proof, allow/block/unknown policy and run-local trusted lookup.
- Harden normalized representation checks, canonical shared provenance, explicit limit/diagnostic accounting and privacy-safe output. Preserve existing Core, HAR, PHASE 14.1/14.2 source and legacy parity.
- Local tests: 884 full, 170 targeted; 4 fixed parity cases and 30 extra differential comparisons. Synthetic benchmark and 56-scenario traceability recorded. Not yet published; no separate author-independent review claimed.

PHASE 13.1 release authorized on 2026-12-05; repeat pre-publication suite 884 passed. This entry supersedes the earlier local pending-publication marker. PHASE 14.3.1 is not implemented in this release.

## PHASE 14.3.1 — Analysis Foundation (2026-12-05)

- Add offline trusted orchestration, typed manifest, effective option mapping, positive PHASE 13.1 clearance, bounded transient operands and privacy-safe references.
- Require explicit tenant/resource evidence for cross-event comparisons; reject incompatible source, dependency, configuration and coverage records before resolution. No domain candidate generation.
- Final local technical verification: 972 full / 88 targeted tests, all 884 previous tests retained; Ruff, scoped formatting, compileall, pip check and diff check passed. Seven synthetic benchmark workloads passed.
- Release authorized after local technical review. No separate author-independent review or production validation is claimed. Next separate implementation task: PHASE 14.3.2.

## PHASE 14.3.2 — Business Invariants (2026-12-05)

- Add offline typed allowed_transition, forbidden_transition, monotonic_constraint and required_relationship evaluation in a single owning Foundation run.
- Require positive exact operand coverage, explicit operation/projection semantics, compatible resource/tenant bindings, authoritative sequence/epoch evidence and privacy-safe semantic candidate IDs.
- Atomic candidate and verdict proofs share existing comparison/evidence/diagnostic budgets; bounded planning and explicit partial/suppression counters.
- Final local technical verification: 1049 full / 77 Stage B targeted / 88 Foundation tests, all 972 previous tests retained; Ruff, scoped format, compileall, pip check, diff check and five synthetic workloads passed.
- Release authorized after local technical review; no separate author-independent or production validation is claimed. Next separate implementation task: PHASE 14.3.3 Idempotency.

## PHASE 14.3.3 — Idempotency (2026-12-05)

- Add typed offline retry/window and final-effect analysis, group counterevidence checks, privacy-safe proof references and stable candidate identity in one owning Foundation run.
- Stage C Idempotency implemented; local technical verification 1191 full / 142 targeted tests, all 1049 prior tests retained; Ruff, scoped format, compileall, pip check, diff check and seven synthetic workloads passed. Mixed 1000 exchanges (100 applicable, 1700 locators) 3.9293 s, peak Python bytes 35143317 excluding import. Fully applicable 500/1000 capacity workloads abstain because of existing coverage/request limits. Closed explicit profiles, exact locators, narrow item routes/tenant binding/authoritative relative clock/final record semantics, conservative group taint, complete shared proofs and atomic evidence limits. No author-independent review, actual HAR validation or measured production accuracy. Next separately scoped PHASE 14.3.4 Concurrency.

## 2026-12-06 - MVP release checkpoint

User authorized publication of the bounded Stage D MVP subset and experimental Clock Provenance prototype. Parent published baseline: 772bb320d8ef7a14563edc8d2b2fd4339026c37b. Local verification: 1239 pytest passed (25 Concurrency tests, 48 new tests since the published baseline); Ruff, scoped formatting, compileall, pip check and diff check passed. The commit containing this record identifies the new release checkpoint; verify remote main after push.

- Stage D: only conflicting_transition, explicit typed profile and positive coverage, exact resource/tenant/origin/epoch/base-version binding, twelve evidence references, conservative membership and aggregate-budget checks. Confidence limited; temporal_relation always unknown. This is not completion of the full Stage D master contract.
- Experimental Burp Clock Capture v0.1.1 and standalone Ed25519 verifier: signed exact-HAR binding, bounded capture, frozen Stop counters, fail-closed trust and clock status. Actual exports verified locally; controlled six-exchange capture had zero pending/orphan/resource skips, but wall mapping was unstable. G0 remains open, production allowlist empty. No Race Condition, TOCTOU or Stale State inference.
- Default HAR budget 32 MiB, explicit maximum 64 MiB. Earlier source/analysis limits otherwise unchanged.
- See [Stage D MVP report](docs/reports/PHASE_14_3_4_CONCURRENCY.md), [Clock Provenance report](docs/reports/PHASE_14_3_4A_CLOCK_DOMAIN_PROVENANCE.md) and repository-root ACTIVE_CHECKPOINT.md. Older pending checkpoints are historical.
- Next: separately scope Unified Analysis Pipeline for MVP, then desktop GUI, practical validation and Windows packaging. Defer clock research and temporal rules; do not weaken the master contract or repeat accepted implementation phases. No production accuracy or author-independent review of assistant-authored fixes is claimed.

## 2026-12-06 - Clock Provenance prototype and Concurrency MVP subset

User authorized publication on 2026-12-06. Parent published main: 772bb320d8ef7a14563edc8d2b2fd4339026c37b. The commit containing this checkpoint identifies the new development baseline; verify the remote main after push.

- PHASE 14.3.4a: experimental Burp Proxy-only Clock Capture 0.1.1 source, build and synthetic interop tests; detached Ed25519 attestation bound to exact HAR bytes and entry positions. Actual runtime exports verified locally. Controlled six-exchange capture had zero pending/orphan/skips, all 15 callback interval pairs disjoint, but unstable wall mapping. G0 remains open, production allowlist empty, temporal capability unknown. No backend overlap claim.
- HAR default import budget 32 MiB, configurable up to 64 MiB via API/CLI; other limits unchanged.
- PHASE 14.3.4 MVP subset: offline conflicting_transition only, explicit typed ConflictProfile, one trusted Foundation run, resource/tenant/origin/epoch/base-version binding, declared exclusive outcomes, complete evidence, aggregate preflight and fail-closed membership. Race Condition, TOCTOU and Stale State deferred. No master contract change or full Stage D/14.3.4a acceptance.
- Full regression 1239 passed in 16.23 s; 25 Concurrency tests, 48 new tests since the published baseline; Ruff, scoped formatting, compileall, pip check and diff checks passed. Small bounded synthetic smoke benchmarks passed repeat checks. No measured field precision/recall or full independent audit of assistant-authored changes.
- Next: separately scope Unified Analysis Pipeline, then desktop GUI, practical validation and Windows packaging. Do not reopen clock investigation for MVP. Preserve all earlier public APIs and positive-evidence/uncertainty constraints.
- Only source, docs and synthetic tests are published. No real HAR, keys, capture sidecars, generated JAR/dependency binaries or local test lab files.

See [Clock Provenance report](docs/reports/PHASE_14_3_4A_CLOCK_DOMAIN_PROVENANCE.md) and [Concurrency MVP report](docs/reports/PHASE_14_3_4_CONCURRENCY.md). Earlier pending checkpoints are historical.

## 2026-12-06 - PHASE 15.1 Baseline Pipeline publication

User authorized publication on 2026-12-06. Parent published main: e880b37dd4a2495726833e4ab5354c3cbd1fb3c9. The commit containing this record is the intended new main baseline, subject to remote verification.

- Public analyze_pipeline(import_result, *, options=None) orchestrates six existing baseline analyzers sequentially on one import; typed native results are local-only and excluded from serialization. CLI http analyze prints a closed numeric/status summary with no native payloads. Existing inventory CLI is preserved.
- Baseline preflight: 1000 exchanges and 64 MiB normalized-input allowance (not a measured CPU/RSS cap); raw HAR default/max remain 32/64 MiB. No upstream/Core/HAR contract change. Native limits and internal dependency calls remain in effect.
- Final local technical verification: 1261 pytest passed in 16.58 s (22 targeted, 22 new since published baseline); Ruff and scoped format passed, compileall, pip check and diff check passed during review. Three local integration smoke checks returned six stage summaries. The two real captures had partial native stages; controlled synthetic capture complete. No measured field precision/recall. An old short-substring privacy assertion failed once; synthetic receipt-ID substring coincidence reproduced, exact original failing ID not retained. Original test unchanged; final suite passed.
- Next: PHASE 15.2 profile-driven Advanced Pipeline, then desktop GUI. Keep explicit source-bound requests/profiles and privacy policies, no auto-inference of business semantics, no Clock Provenance promotion or temporal Stage D expansion.
- Publish source, synthetic tests and sanitized documentation only; no real captures or private evidence.

See [PHASE 15.1 report](docs/reports/PHASE_15_1_BASELINE_PIPELINE.md). Earlier pending markers and old test totals are historical.

## 2026-12-06 - PHASE 15.2 Advanced Pipeline publication

User authorized publication on 2026-12-06. Parent published main: af3c47a721d517f8915121e123df1cbaee0c6217. The commit containing this record is the intended new main baseline, subject to remote verification.

- Public analyze_advanced_pipeline(import_result, *, options) runs explicitly configured advanced stages; analyze_research(import_result, *, options=None, advanced=None) combines the six baseline stages and up to four advanced stages on the same local ImportResult.
- Typed, source-bound profiles, PrivacyPolicy and Coverage Requests are required. No inferred business semantics, no external trusted bundles, no temporal promotion. Native results remain local-only and excluded from serialization. Missing configuration, partial analysis and failure remain distinct.
- Commander review fixed the global preflight gate, invalid import status, strengthened manifest/configuration checks and twelve-proof Concurrency membership checks. Native analyzer budgets remain independent. Existing CLI and analyzer algorithms unchanged.
- Final local technical verification: 1289 pytest passed in 15.42 s (28 new tests, 13 Codex + 15 review); Ruff, scoped format, compileall, pip check and diff check passed. Three synthetic explicit-profile integration checks yielded one candidate each; Invariants and Concurrency complete, Idempotency partial; repeated summaries identical. No measured field precision/recall, aggregate CPU/RSS bound or independent review of assistant-authored changes. The historical short-substring test caveat remains.
- Next: PHASE 16 Desktop GUI. First build a responsive local baseline viewer, then explicit advanced configuration and evidence workflow. No automatic profile inference or clock research. Advanced configuration currently remains Python API only.
- Publish source, synthetic tests and sanitized documentation only; no real capture, credentials or private evidence.

See [PHASE 15.2 report](docs/reports/PHASE_15_2_ADVANCED_PIPELINE.md). Earlier pending markers and old test totals are historical.

## 2026-12-07 - PHASE 16.1 Desktop GUI Foundation

User authorized publication after technical acceptance on 2026-12-07. Parent published main: 6e658152a1c87a28e1a3f83f6aaf9c6108cfc047. The commit containing this record is the intended new main baseline, subject to remote verification.

- Local Tkinter/ttk desktop entry point: python -m srf.gui. Dashboard and HAR Import are implemented; eight remaining navigation views are explicit placeholders.
- One background worker imports a local HAR and runs the existing baseline Research Pipeline; Tk updates stay on the main thread. A new job clears old session results, duplicate starts are refused, closing discards late results; this is not cooperative cancellation.
- Review normalized missing-file validation errors and formatted the new code. GUI rejects remote paths, relative paths and Windows reparse points before opening under ordinary path conditions. These checks are not a race-proof filesystem sandbox. A real symlink creation test lacked Windows privilege; rejection was tested using a simulated reparse attribute.
- Final local pytest: 1303 passed in 17.46 s (14 new GUI tests). Ruff check, scoped formatting, compileall, pip check and diff check passed. Repository-wide format check reports two pre-existing unrelated files (har.py and test_har_import.py), left unchanged.
- Windows Tk mainloop smoke: two consecutive local imports returned 6 and 538 exchanges; import complete in both, baseline complete and partial respectively. Observed UI heartbeats during both jobs, no claim of smooth rendering or comprehensive latency measurements. No capture content exported.
- Only fixed summary counts/statuses are shown; native results retained in memory for the session. No new dependencies, CLI/Core/HAR/analyzer changes or network analysis. Privacy test blocks Python sockets/DNS; not a system-wide network isolation proof. Native file dialog is an OS component.
- Next: PHASE 16.2 local result and evidence views, then explicit advanced profile workflow. No automatic profile inference or temporal rule expansion. Manual visual/accessibility review, field accuracy and packaging remain pending.

See [PHASE 16.1 report](docs/reports/PHASE_16_1_DESKTOP_GUI.md). Earlier GUI-not-implemented statements are historical.

## 2026-12-07 - PHASE 16.2 Evidence Decision release

User authorized publication on 2026-12-07. Published parent a033dba497263e5b29e710b1304211bfecec6e7d. Final technical verification: 1349 pytest passed (17.88 s), including 46 new tests; Ruff, scoped format, compileall, pip check and diff check passed. The first synthetic I01 owner-only GET slice supports conditional evidence_satisfied, refuted and inconclusive decisions, and explicit analyst confirmation with one stable finding identity. Separate owner document provenance and four observed facts support an inferred claim. Complete fresh single-capture cases only; HTTP 200, exact locators and positive privacy coverage required. No arbitrary HAR vulnerability verdicts, real-world precision/recall, active requests or GUI integration. See docs/reports/PHASE_16_2_EVIDENCE_DECISION.md. Next: PHASE 16.3 authorization/data exposure, incrementally scoped, with reusable context and class-specific evidence gates. Prior pending statements are historical. The commit containing this record is intended for main, subject to remote verification.

## 2026-12-07 - PHASE 16.3 release

User authorized publication on 2026-12-07. Parent published main: 68ddb2480ec6d3d45f0e4b764227f313ba384899. The commit containing this record is intended for main, subject to remote verification.

- Final recovered-worktree verification: 1452 pytest passed in 18.52 s (103 new, all 1349 previous retained); Ruff, scoped format, compileall, pip check and diff check passed.
- I02 privileged GET, I03 protected-field GET and D01 restricted credential GET are narrow offline synthetic policy decision slices. I01 compatibility retained. Existing Core, HAR, analyzer, pipeline and GUI contracts unchanged. Explicit accepted context, positive captured evidence and separate analyst assessment required. D01 uses fresh redacted detector evidence, not credential verification.
- Twelve labelled synthetic decision controls agreed with expected results; no representative accuracy or real vulnerability discovery claim. Implementation and review by ChatGPT, not independently reviewed by another author. No automatic policy inference, active requests or GUI integration.
- Next: PHASE 16.4 Business Logic Findings, then guided verification and usable findings workflow. Preserve privacy and evidence requirements; do not promote stateful candidates without established policy and impact.

See docs/PHASE_16_3_AUTHORIZATION_DATA_EXPOSURE_SCOPE.md and docs/reports/PHASE_16_3_AUTHORIZATION_DATA_EXPOSURE.md. Older pending markers are historical.

## 2026-12-08 - PHASE 16.4.1 and 16.4.2 release

User authorized publication of the two locally accepted slices. Parent main 6b7932c3d5e32d156eafc8018ba59d4918468c02 verified before staging. Final combined verification: 1602 pytest passed in 25.45 s (150 new tests across the two slices), Ruff/scoped format, compileall, pip check and diff check passed. RequiredRelationship and Idempotency Findings now provide narrowly scoped synthetic offline policy decisions, exact source binding and explicit analyst assessment. No backend execution, financial loss, real-world accuracy, general schema coverage or active verification claim. No new dependencies or changes to existing analyzer semantics. Implementation and review not author-independent. The commit containing this record is intended for main, subject to remote verification. Earlier pending-publication statements are historical. Next: PHASE 16.4.3 non-temporal Conflicting State Transition Findings; preserve the G0 clock provenance gate.

## 2026-12-08 - PHASE 16.4.3 and 16.5 release

User authorized publication of the two locally accepted phases. Parent main 581ed297ff921365a719e225e6a8a6add16a2d38 verified before staging. Final combined verification: 1748 pytest passed in 26.19 s (146 new tests across the two phases), Ruff/scoped format, compileall, pip check and diff check passed. Non-temporal conflict decisions and Guided Verification now support the seven existing narrow synthetic offline policy rule subsets. Shape suggestions are not findings; independent accepted context and explicit assessment remain mandatory. No automatic policy inference, active verification, backend-effect, real-world accuracy or general schema coverage claim. Implementation and review not author-independent. The commit containing this record is intended for main, subject to remote verification. Earlier pending-publication statements are historical. Next: PHASE 16.6 Findings & Evidence GUI; preserve source and privacy boundaries and G0 clock gate.
