# Работа над SRF

Используй Python 3.12.6 x64 и VENV из README. Запускай pip, pytest и ruff через интерпретатор VENV. Объявляй зависимости в pyproject.toml. Перед изменениями проверяй рабочий каталог и git status. Сохраняй пользовательские файлы.

Используй синтетические fixtures для тестов. Храни захваты, токены, ключи, отчёты и материалы исследований локально вне Git. Не передавай их внешним сервисам. Для нового анализатора опиши вход, выход, ограничения и критерии доказательности в docs и добавь тесты.

Сохраняй пустой scope и выключенное активное тестирование по умолчанию. Полноценные движки требуют отдельного согласования. Не создавай commit, remote и push без разрешения пользователя.

## Development responsibilities

Complex detection, correlation, reasoning, applicability and false-positive reduction algorithms must be implemented by Codex from a narrowly specified, reviewed contract. Codex writes only the narrowly assigned algorithm implementation, not phase orchestration, tests, integration, documentation, acceptance or releases. ChatGPT designs the interface and scope, writes all acceptance and adversarial tests, reviews and integrates the algorithm, runs all checks, and owns documentation, checkpoints and authorized releases. Codex receives focused algorithm corrections when review finds defects; it does not accept its own work. Routine storage, GUI and release maintenance may be implemented directly by ChatGPT. Never report that Codex executed a task unless execution is verified. Do not send real captures, credentials or research data to Codex or any external service; use synthetic fixtures only. Do not grant extra permissions or bypass sandbox controls.


## Connected tools and plugin use

At each development phase, actively consider the available connected plugins and use those that materially improve the task, not just Remote Desktop Commander. Use GitHub for independent remote repository verification, Context7 for library/API documentation where relevant, Firecrawl for public technical research, and available security review tools (including Daybreak and Codex Security if accessible) for separately authorized audits. Other connected plugins may be used when their capabilities fit the task. Do not send real HAR, credentials, private research or unpublished code to external services without explicit permission. Do not grant extra permissions or run active target scans by default. Record actual plugin usage, results and blockers in acceptance reports. Do not invoke unrelated plugins merely to demonstrate usage. Preserve this policy when restoring context in new chats.


## Codex budget and algorithm-only boundary (2026-12-11)

User explicitly tightened the division of work. ChatGPT must first decide
whether the task genuinely requires a complex algorithm. Deterministic
filtering, ordinary grouping/deduplication, bounded metadata projection,
model reconstruction/defensive validation, adapters and routine graph
algorithms are ChatGPT-owned; do not delegate them merely because they
concern security. For genuinely complex inference, ChatGPT prepares the
validated input and output contracts, including validation wrappers, and
provides Codex only the compact necessary algorithm specification and
minimal relevant interface definitions. Do not instruct Codex to read
acceptance tests, full project history, unrelated modules or reports, or
perform validation plumbing, test design/execution, static checks, review,
integration or documentation. Choose the lowest adequate reasoning effort;
no automatic High/Very High/Ultra. Codex edits only the designated complex
algorithm core and stops. ChatGPT independently verifies all code, tests,
fixes routine defects and integrates results. This refinement supersedes
broader delegation wording above and in older phase-specific contracts
for future assignments. Do not weaken existing runtime safety checks or
remove tests to save Codex quota. H1b already returned by Codex is accepted
or corrected locally without requesting another Codex run.


### Codex execution boundary — user clarification (2026-12-11)

Supply the exact designated algorithm file/path, necessary interfaces and
compact implementation contract directly in the prompt. Codex writes only
that algorithm code and stops. Do not assign repository exploration,
directory traversal/search, review of unrelated files, shell commands,
test creation or execution, linting, compilation, self-review, verification,
acceptance, documentation, integration, commit or push to Codex. ChatGPT
performs all preparation, inspections, validation and testing independently.
Do not ask Codex to confirm its own result or spend reasoning quota on
routine ancillary work. This boundary governs development assignments;
retain all required checks in ChatGPT's acceptance workflow.
