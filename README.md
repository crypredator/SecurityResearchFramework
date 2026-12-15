# SecurityResearchFramework (SRF)

Modular security research framework for authorized Web, API and Mobile security testing, HTTP analysis, vulnerability assessment, OWASP, CWE and CVE correlation.

SRF — самостоятельный локальный Security Research Framework для post-capture анализа Web Applications, API и других исследовательских артефактов.

## Исторический обзор базовой версии

- Python package version: `0.1.0`.
- Python: `3.12.x`.
- Реализованы immutable domain models, in-memory `ResearchCase` validation и offline HAR 1.2 import.
- PHASE 10 добавляет HTTP endpoint/operation inventory с deterministic IDs, query/form parameter names и Provenance.
- PHASE 11 добавляет offline Semantic Response Analysis: HTTP status, application JSON signals и business status разделены; business status остаётся `unknown` без endpoint-specific contract.
- PHASE 12 добавляет Identity & Authorization Correlation: allowlisted identity hints, unverified JWT claims, exact equality groups и candidate relations без вывода об ownership или BOLA.
- PHASE 13 добавляет offline Sensitive Data Analysis: credential/PII/financial-data candidates, безопасные source locators, masking markers и bounded scanning без сохранения raw values.
- PHASE 14.1 добавляет offline Business Logic & Stateful Observation: operation-intent candidates, resource identity candidates, RequestedStateHint, response-only partial StateSnapshot и осторожные exporter-interval transition candidates. Бизнес-результат остаётся `unknown`; ownership, причинность и уязвимость не подтверждаются.
- LifecycleProfile поддерживает custom top-level JSON vocabulary с guard на основе PHASE 13 secret/PII/financial field sets; sensitive field names запрещены для resource/state/tenant mappings.
- PHASE 14.2-14.3.3: offline Workflow Correlation, Source Coverage & Privacy Policy, Analysis Foundation, Business Invariants and Idempotency candidates.
- PHASE 14.3.4 MVP: Conflicting State Transition candidates only, with explicit profiles, positive coverage, observed tenant/resource binding and unknown temporal order.
- Experimental [Burp Clock Capture v0.1.1](extensions/burp-clock-capture/README.md) and standalone Ed25519 verification; no production temporal profile is enabled.
- CLI: `srf http inventory <local-har-path> [--case-id CASE_ID] [--max-har-mib 1..64]`; default HAR budget 32 MiB. Baseline pipeline CLI: `srf http analyze <local-har-path>` (six stages, safe numeric summary). Profile-driven Advanced Pipeline and combined analyze_research are available through explicit typed Python APIs. Advanced configuration is not available in CLI yet.
- Historical local verification of this baseline: **1748 passed**. This is not a current full-project regression result.

SRF does not confirm vulnerabilities from observations alone. The I01 owner-only read, I02 privileged read, I03 protected-field read and D01 restricted-credential read decision APIs support narrow controlled synthetic policy-verification scenarios with explicitly accepted independent context and separate analyst assessment. The RequiredRelationship and Idempotency Findings decision APIs add narrowly scoped synthetic business-policy verification with independently accepted context. Non-temporal exclusive projection decisions complete the three narrow business-policy slices. Guided Verification provides a unified local Python API for all seven rules, with shape-only suggestions, incomplete context drafts, fresh evaluation and explicit assessment. These decision APIs are not integrated into CLI or GUI. Race Condition, TOCTOU and Stale State are deferred. Desktop GUI foundation is available via `python -m srf.gui`: local HAR import and baseline Dashboard. Detailed result views, interactive advanced profiles, persistent storage, additional import adapters and packaging remain pending.

SRF now provides unified analysis APIs and a baseline desktop Dashboard. Persistent storage, detailed desktop views, general automatic vulnerability verdicts and supported Race Condition/TOCTOU/Stale State detection remain unavailable. The stateful rules produce evidence-linked hypotheses under explicit profiles.

## Текущая локальная разработка (2026-12-12)

Этот раздел относится к локальной рабочей копии. Новые компоненты могут отсутствовать в опубликованной ветке main. Версия пакета остаётся 0.1.0; полноценный Alpha Release не принят.

- R2: локальная регистрация целостности явно предоставленных файлов и минимальная JSON-проекция метаданных. Digest не доказывает подлинность или происхождение.
- R3: диагностическая оценка качества отчётов. Независимая оценка R3c ещё не проведена.
- R4: ручные оценки C1–C8 (PASS / FAIL / UNKNOWN), локальная JSON-сериализация, контролируемое сохранение и загрузка, отдельное окно Tkinter и вход из основного GUI через Manual Report Ratings. Оценки не являются техническим доказательством, автоматическим подтверждением находки или разрешением публикации.

Проверки R2–R4 от 2026-12-12: 186 профильных тестов прошли без ошибок и пропусков. Изолированная регрессия отдельного редактора: 98 тестов. Совокупное branch-aware Coverage трёх модулей R4: 98%. Отдельно подтверждён запуск редактора в новом временном VENV без сторонних пакетов. Это разные диагностические наборы; их результаты не следует складывать. Полная регрессия актуальной рабочей копии, установка полного пакета в чистое окружение и ручная визуальная приёмка остаются открытыми.

Подробнее: [R4 functional readiness](docs/reports/REPORT_REVIEW_R4_FINAL.md), [R4 consolidation](docs/reports/R4_CONSOLIDATION_REVIEW.md), [R4 clean runtime](docs/reports/R4_CLEAN_RUNTIME_REVIEW.md), [R3c independent evaluation protocol](docs/specs/REPORT_REVIEW_R3C.md).

### Локальный редактор ручных оценок

```powershell
$python = 'C:\PROGI\Bug Hunting\instrumenti\venvs\srf\Scripts\python.exe'
& $python -m srf.gui
# Standalone alternative:
& $python -m srf.gui.manual_review_window
```

В основном окне выбрать Manual Report Ratings. Использовать нейтральные идентификаторы; UNKNOWN не является PASS. Сохранять JSON в явно выбранной локальной папке вне Git и общего хранилища. Существующие файлы не перезаписываются. При ошибке записи форма сохраняется, но на диске может остаться неполный новый файл. Полные исходные материалы и обоснования хранятся отдельно. Шифрование, атомарность записи и аутентификация оценок не гарантируются.

## Принципы

- SRF работает самостоятельно и не зависит от запущенного Burp Suite, ZAP или Caido.
- LEVEL 1 и LEVEL 2 проектируются как offline analysis.
- LEVEL 3 отключён по умолчанию и требует отдельного согласования, scope validation и redirect control.
- Unknown не означает False.
- Каждый аналитический вывод должен иметь прослеживаемую связь с Evidence и исходным материалом.
- Реальные захваты, токены, ключи, Cookies, PII и материалы исследований остаются локально и не добавляются в Git.

## Локальная разработка (PowerShell)

```powershell
$python = 'C:\PROGI\Bug Hunting\instrumenti\venvs\srf\Scripts\python.exe'
& $python -m srf --help
& $python -m srf --version
& $python -m srf http inventory .\capture.har --case-id demo
# Optional: explicitly choose a HAR input budget (default 32 MiB, maximum 64 MiB)
& $python -m srf http inventory .\capture.har --case-id demo --max-har-mib 64
& $python -m pytest
& $python -m ruff check .
```

Установка проекта в существующее окружение при необходимости:

```powershell
& $python -m pip install -e '.[dev]'
```

## Документация

- [Product Strategy](docs/PRODUCT_STRATEGY.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Requirements](docs/REQUIREMENTS.md)
- [Vulnerability Coverage Matrix](docs/VULNERABILITY_COVERAGE_MATRIX.md)
- [Core Observation Model](docs/CORE_OBSERVATION_MODEL.md)
- [Core Hardening Contract](docs/CORE_HARDENING.md)
- [HTTP Inventory Contract](docs/HTTP_INVENTORY_CONTRACT.md)
- [Semantic Response Analysis Contract](docs/SEMANTIC_RESPONSE_ANALYSIS_CONTRACT.md)
- [Identity & Authorization Correlation Contract](docs/IDENTITY_AUTHORIZATION_CORRELATION_CONTRACT.md)
- [Sensitive Data Analysis Contract](docs/SENSITIVE_DATA_ANALYSIS_CONTRACT.md)
- [Business Logic & Stateful Analysis Contract](docs/BUSINESS_LOGIC_STATEFUL_ANALYSIS_CONTRACT.md)
- [Project Status](docs/PROJECT_STATUS.md)
- [Roadmap](docs/ROADMAP.md)
- [Development Log](docs/DEVELOPMENT_LOG.md)
- [Phase Reports](docs/reports/)

## Security and publication policy

This repository is currently public. Only reviewed source code, documentation and synthetic fixtures may be committed. Never commit real HAR/PCAP files, credentials, JWTs, Cookies, API keys, private keys, databases, PII or client evidence. `.gitignore` is a safeguard, not a substitute for reviewing the staged diff and repository history.
