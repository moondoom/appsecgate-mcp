"""Multi-project management-тулы (ADR-0027 §3.3, MP-3).

Регистрируются на FastMCP-инстансе ТОЛЬКО при запуске с ``--multi-project``
(``register_management_tools`` в serve_main), поэтому базовый single-project
контракт (24 тула, README) не меняется. Без брокера (режим выключен) тулы
детерминированно возвращают ошибку. Это broker-level операции: единственные
тулы без project_id-селектора. Доверенному агенту разрешены
register/update/detach в границах operator allowed_root; серверные гарантии —
canonical containment, консистентность реестра, валидные ID.
"""

from __future__ import annotations

import logging
from typing import Any

from appsecgate_mcp.multiproject.errors import RegistryError
from appsecgate_mcp.multiproject.registry import ProjectRecord
from appsecgate_mcp.server.logging_utils import _log_tool
from appsecgate_mcp.server.tools.common import broker_or_none

logger = logging.getLogger(__name__)

_DISABLED = (
    "multi-project mode is disabled: start the server with --multi-project "
    "--project-registry <state-path> --allowed-root <dir>"
)


def _disabled_error() -> dict[str, Any]:
    return {"status": "error", "reason": _DISABLED, "next_action": "restart_with_multi_project"}


def _record_payload(record: ProjectRecord) -> dict[str, Any]:
    return {
        "project_id": record.project_id,
        "alias": record.alias,
        "path": record.path,
        "state_path": record.state_path,
        "revision": record.revision,
        "status": record.status.value,
        "registered_at": record.registered_at,
        "updated_at": record.updated_at,
    }


@_log_tool
async def list_projects() -> dict[str, Any]:
    """List registered projects (deterministic page, multi-project mode only)."""
    broker = broker_or_none()
    if broker is None:
        return _disabled_error()
    records = broker.registry.list_projects()
    return {
        "status": "ok",
        "count": len(records),
        "projects": [_record_payload(r) for r in records],
    }


@_log_tool
async def register_project(path: str, alias: str) -> dict[str, Any]:
    """Register a project under an operator allowed_root (multi-project mode).

    path — host path inside an allowed_root; alias — unique human-facing name.
    The system generates the canonical project_id; explicit IDs are rejected.
    """
    broker = broker_or_none()
    if broker is None:
        return _disabled_error()
    try:
        record = broker.registry.register(path, alias)
    except RegistryError as exc:
        return {"status": "error", "reason": str(exc)}
    logger.info("registered project id=%s alias=%s", record.project_id, record.alias)
    return {"status": "registered", "project": _record_payload(record)}


@_log_tool
async def update_project(
    project_id: str,
    expected_revision: int,
    path: str | None = None,
    alias: str | None = None,
) -> dict[str, Any]:
    """Update a project's path and/or alias (multi-project mode).

    expected_revision — optimistic concurrency token from list_projects.
    A path move retains project_id/history; the old worker session is drained
    and lazily rebuilt on the next call. A failed update keeps the old binding.
    """
    broker = broker_or_none()
    if broker is None:
        return _disabled_error()
    try:
        before = broker.registry.get(project_id)
        record = broker.registry.update(project_id, expected_revision, path=path, alias=alias)
    except RegistryError as exc:
        return {"status": "error", "reason": str(exc)}
    if record.path != before.path:
        await broker.drop_session(project_id)
        logger.info("project id=%s moved, session drained", project_id)
    return {"status": "updated", "project": _record_payload(record)}


@_log_tool
async def detach_project(project_id: str, expected_revision: int) -> dict[str, Any]:
    """Detach a project: stops routing; source/findings/state are kept.

    Permanent deletion is not performed by this operation.
    """
    broker = broker_or_none()
    if broker is None:
        return _disabled_error()
    try:
        record = broker.registry.detach(project_id, expected_revision)
    except RegistryError as exc:
        return {"status": "error", "reason": str(exc)}
    await broker.drop_session(project_id)
    logger.info("project id=%s detached", project_id)
    return {"status": "detached", "project": _record_payload(record)}


MANAGEMENT_TOOLS = (list_projects, register_project, update_project, detach_project)


def register_management_tools(mcp: Any) -> None:
    """Регистрирует management-тулы на FastMCP (только multi-project запуск)."""
    existing = {tool.name for tool in mcp._tool_manager.list_tools()}
    for fn in MANAGEMENT_TOOLS:
        if fn.__name__ not in existing:
            mcp.add_tool(fn)


def unregister_management_tools(mcp: Any) -> None:
    """Снимает management-тулы (тесты/teardown; prod-сервер живёт до выхода)."""
    for fn in MANAGEMENT_TOOLS:
        mcp._tool_manager._tools.pop(fn.__name__, None)
