# SecurityResearchFramework (SRF)

Modular security research framework for authorized Web, API and Mobile security testing, HTTP analysis, vulnerability assessment, OWASP, CWE and CVE correlation.

SRF — самостоятельный локальный Security Research Framework для post-capture анализа Web Applications, API и других исследовательских артефактов.

## Текущее состояние

- Python package version: `0.1.0`.
- Python: `3.12.x`.
- Реализованы immutable domain models, in-memory `ResearchCase` validation и offline HAR 1.2 import.
- PHASE 10 добавляет HTTP endpoint/operation inventory с deterministic IDs, query/form parameter names и Provenance.
- PHASE 11 добавляет offline Semantic Response Analysis: HTTP status, application JSON signals и business status разделены; business status остаётся `unknown` без endpoint-specific contract.
- PHASE 12 добавляет Identity & Authorization Correlation: allowlisted identity hints, unverified JWT claims, exact equality groups и candidate relations без вывода об ownership или BOLA.
- PHASE 13 добавляет offline Sensitive Data Analysis: credential/PII/financial-data candidates, безопасные source locators, masking markers и bounded scanning без сохранения raw values.
- CLI поддерживает `srf http inventory <local-har-path> [--case-id CASE_ID]`; четыре analyzer доступны как Python API, Sensitive Data Analysis не добавляет CLI workflow.
- Последняя локальная проверка: `209 passed`, `ruff check .` и format check изменённых файлов пройдены, compileall passed.

SRF пока не выполняет endpoint-specific business outcome verification, async state correlation, WAF/cache attribution или vulnerability detection. Persistent storage и дополнительные import adapters ещё не реализованы.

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
- [Project Status](docs/PROJECT_STATUS.md)
- [Roadmap](docs/ROADMAP.md)
- [Development Log](docs/DEVELOPMENT_LOG.md)
- [Phase Reports](docs/reports/)

## Security and publication policy

This repository is currently public. Only reviewed source code, documentation and synthetic fixtures may be committed. Never commit real HAR/PCAP files, credentials, JWTs, Cookies, API keys, private keys, databases, PII or client evidence. `.gitignore` is a safeguard, not a substitute for reviewing the staged diff and repository history.
