# SecurityResearchFramework (SRF)

Modular security research framework for authorized Web, API and Mobile security testing, HTTP analysis, vulnerability assessment, OWASP, CWE and CVE correlation.

SRF — самостоятельный локальный Security Research Framework для post-capture анализа Web Applications, API и других исследовательских артефактов.

## Текущее состояние

- Python package version: `0.1.0`.
- Python: `3.12.x`.
- Реализованы CLI, immutable domain models и in-memory `ResearchCase` validation.
- Core включает Artifact / Receipt / Occurrence identity, ProtocolMessage identity, Evidence, Claim, IdentityContext и AnalystAssessment.
- Последняя локальная проверка перед первоначальной публикацией: `30 passed`, Ruff: `All checks passed`.

Core пока не является полноценным HTTP-анализатором: импорт HAR/Burp/Raw HTTP, постоянное хранилище, корреляционные и security engines ещё не реализованы.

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
- [Project Status](docs/PROJECT_STATUS.md)
- [Roadmap](docs/ROADMAP.md)
- [Development Log](docs/DEVELOPMENT_LOG.md)
- [Phase Reports](docs/reports/)

## Security and publication policy

This repository is currently public. Only reviewed source code, documentation and synthetic fixtures may be committed. Never commit real HAR/PCAP files, credentials, JWTs, Cookies, API keys, private keys, databases, PII or client evidence. `.gitignore` is a safeguard, not a substitute for reviewing the staged diff and repository history.
