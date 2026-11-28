# AppSecGate MCP

[![Release](https://img.shields.io/github/v/release/moondoom/appsecgate-mcp?label=release)](https://github.com/moondoom/appsecgate-mcp/releases)
[![Docker Pulls](https://img.shields.io/docker/pulls/moondoom/appsecgate-mcp)](https://hub.docker.com/r/moondoom/appsecgate-mcp)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Локальный MCP-сервер безопасности для AI-агентов (AppSecGate Phase 1).

Запускает Semgrep, Gitleaks, TruffleHog и Trivy параллельно, нормализует
находки в единый формат `Finding`, ведёт журнал показанного (`shown_findings.db`),
применяет локальные suppression и двойной контур gates (warn-only локально,
block в CI). Фикс генерирует внешний AI-агент; сервер не вызывает LLM.

## Разработка

Проект использует [uv](https://docs.astral.sh/uv/) как менеджер пакетов.

```bash
# Из корня репозитория (рекомендуется)
make setup     # установить зависимости (uv sync --extra dev)
make test      # запустить тесты
make lint      # проверка ruff
make format    # форматирование ruff
make check     # lint + test перед коммитом
make clean     # удалить локальные артефакты

# Эквивалентные команды uv из каталога mcp-server/
# uv sync --extra dev
# uv run pytest
# uv run ruff check src tests
# uv run ruff format src tests
```

## Запуск

```bash
# stdio (основной режим; без подкоманды тоже поддерживается)
appsecgate-mcp serve --transport stdio --project /workspace

# streamable-http (HTTP-демон)
appsecgate-mcp serve --transport streamable-http --host 0.0.0.0 --port 8765

# RO-agent: advisory-отчёт, проект не изменяется
appsecgate-mcp agent --mode=ro --project /workspace \
  --llm-url http://localhost:11434/v1 --llm-model qwen --output-format json

# Импорт SARIF-отчёта внешнего сканера (host-side, ADR-0021)
appsecgate-mcp import --format sarif --scanner codeql \
  --project /workspace --data-dir ~/.appsecgate-mcp results.sarif
```

## Режимы транспорта

- `stdio` — основной; агент запускает процесс и общается через stdin/stdout.
- `streamable-http` — долгоживущий HTTP-демон для нескольких клиентов.
  Единая точка входа: `http://<host>:<port>/mcp`.
- `sse` — **устаревший** транспорт (deprecated в MCP spec 2025-03-26).
  Оставлен для обратной совместимости; при запуске печатает `DeprecationWarning`.
  Используйте `streamable-http`.

## Конфигурация

Приоритет: `.appsecgate-mcp/config.yaml` в проекте → `/etc/appsecgate/default.yaml`
в образе → переменные окружения `APPSECGATE_*`.

## Инструменты MCP

`scan_file`, `scan_diff`, `scan_project`, `get_scan_findings`, `get_fix_context`,
`get_fix_context_batch`, `read_project_file`, `verify_fix`, `verify_fix_batch`,
`query_findings_db`, `export_snapshot`, `get_config`, `update_config`, `submit_feedback`,
`get_scan_history`, `suppress_finding`, `check_gate`, `emit_scan_started`,
`emit_scan_completed`, `get_project_counters`, `get_pattern_library`,
`submit_triage_summary`, `submit_project_summary`, `submit_assessment`.

## Хуки

`session_start`, `pre_tool_use`, `post_tool_use`.

## Подключение AI-агентов

Continue, Claude Code, Cline и Cursor: инструкция, примеры конфигов
и диагностика — в [`docs/deploy-agents.md`](../docs/deploy-agents.md).
