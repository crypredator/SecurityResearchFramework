# Работа над SRF

Используй Python 3.12.6 x64 и VENV из README. Запускай pip, pytest и ruff через интерпретатор VENV. Объявляй зависимости в pyproject.toml. Перед изменениями проверяй рабочий каталог и git status. Сохраняй пользовательские файлы.

Используй синтетические fixtures для тестов. Храни захваты, токены, ключи, отчёты и материалы исследований локально вне Git. Не передавай их внешним сервисам. Для нового анализатора опиши вход, выход, ограничения и критерии доказательности в docs и добавь тесты.

Сохраняй пустой scope и выключенное активное тестирование по умолчанию. Полноценные движки требуют отдельного согласования. Не создавай commit, remote и push без разрешения пользователя.

## Development responsibilities

Complex detection, correlation, reasoning, applicability and false-positive reduction algorithms must be implemented by Codex from a narrowly specified, reviewed contract. Codex writes only the narrowly assigned algorithm implementation, not phase orchestration, tests, integration, documentation, acceptance or releases. ChatGPT designs the interface and scope, writes all acceptance and adversarial tests, reviews and integrates the algorithm, runs all checks, and owns documentation, checkpoints and authorized releases. Codex receives focused algorithm corrections when review finds defects; it does not accept its own work. Routine storage, GUI and release maintenance may be implemented directly by ChatGPT. Never report that Codex executed a task unless execution is verified. Do not send real captures, credentials or research data to Codex or any external service; use synthetic fixtures only. Do not grant extra permissions or bypass sandbox controls.
