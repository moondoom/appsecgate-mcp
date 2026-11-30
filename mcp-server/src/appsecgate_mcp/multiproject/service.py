"""Сборка multi-project runtime из CLI-аргументов (ADR-0027 §3.1, MP-3).

Fail-closed правила:
- ``--multi-project`` требует ``--project-registry`` и хотя бы один
  ``--allowed-root``;
- ``--project alias=path`` (повторяемый) — начальная явная регистрация;
  повторный запуск с тем же alias/path идемпотентен (skip), конфликт alias
  на другой путь — ошибка запуска;
- любые ошибки валидации путей — ошибка запуска (SystemExit), сервер не
  поднимается в половинчатом состоянии.
"""

from __future__ import annotations

import logging
from pathlib import Path

from appsecgate_mcp.multiproject.broker import ProjectBroker
from appsecgate_mcp.multiproject.errors import (
    DuplicateAliasError,
    DuplicatePathError,
    RegistryError,
)
from appsecgate_mcp.multiproject.paths import validate_project_path
from appsecgate_mcp.multiproject.registry import ProjectRegistry

logger = logging.getLogger(__name__)


def parse_project_entry(entry: str) -> tuple[str, str]:
    """Разбирает ``alias=path``; путь не должен содержать '=' в alias-части."""
    alias, sep, path = entry.partition("=")
    if not sep or not alias.strip() or not path.strip():
        raise SystemExit(f"invalid --project entry (expected alias=path): {entry!r}")
    return alias.strip(), path.strip()


def build_multi_project_runtime(
    *,
    registry_path: str | None,
    allowed_roots: list[str] | None,
    project_entries: list[str],
) -> ProjectBroker:
    """Создаёт реестр + брокер и регистрирует преднастроенные проекты."""
    if not registry_path:
        raise SystemExit("--multi-project requires --project-registry <state-path>")
    if not allowed_roots:
        raise SystemExit("--multi-project requires at least one --allowed-root")
    roots = tuple(str(Path(root).expanduser()) for root in allowed_roots)
    try:
        registry = ProjectRegistry(registry_path, roots)
        for entry in project_entries:
            alias, path = parse_project_entry(entry)
            try:
                record = registry.register(path, alias)
                logger.info(
                    "pre-registered project alias=%s id=%s", record.alias, record.project_id
                )
            except (DuplicateAliasError, DuplicatePathError):
                # Повторный запуск с теми же --project: идемпотентно, не ошибка.
                existing = next((r for r in registry.list_projects() if r.alias == alias), None)
                if existing is None:
                    raise SystemExit(f"--project path already registered: {entry!r}") from None
                if existing.path != validate_project_path(path, roots):
                    raise SystemExit(
                        f"--project alias {alias!r} conflicts with an existing "
                        f"registration (id={existing.project_id})"
                    ) from None
                logger.info("project alias=%s already registered id=%s", alias, existing.project_id)
    except RegistryError as exc:
        raise SystemExit(f"multi-project startup failed: {exc}") from exc
    return ProjectBroker(registry)
