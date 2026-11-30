"""Общие помощники для модулей MCP-тулов."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import appsecgate_mcp.server as server_mod
from appsecgate_mcp.multiproject.errors import ProjectSelectorError
from appsecgate_mcp.server.session import SessionState

# Лимит батч-тулов (get_fix_context_batch / verify_fix_batch).
_BATCH_LIMIT = 20


async def ensure_session(project_path: str | None = None) -> SessionState:
    """Лениво инициализирует сессию (уважает monkeypatch ``server._ensure_session``).

    Атрибут пакета читается в момент вызова, поэтому подмена в тестах
    (``monkeypatch.setattr(server, "_ensure_session", ...)``) видна тулам.
    """
    return await server_mod._ensure_session(project_path)


def broker_or_none():
    """Текущий multi-project брокер (``server._broker``) или None (single mode)."""
    return getattr(server_mod, "_broker", None)


async def resolve_session(project_id: str | None = None) -> SessionState:
    """Роутинг сессии по project_id (ADR-0027 §3.4).

    Single-project режим: поведение прежнее; явный project_id обязан совпадать
    с project_id сессии, иначе fail-closed. Multi-project режим: project_id
    обязателен, canonical (16-hex), известен и active — брокер выдаёт
    изолированную per-project сессию. Никаких alias/path/default/wildcard.
    """
    broker = broker_or_none()
    if broker is None:
        session = await ensure_session()
        if project_id is not None and project_id != session.project_id:
            raise ProjectSelectorError(
                "project_id does not match the session project "
                f"(session={session.project_id}, got={project_id})"
            )
        return session
    if project_id is None:
        raise ProjectSelectorError(
            "project_id is required in multi-project mode (no default project)"
        )
    return await broker.resolve_session(project_id)


@asynccontextmanager
async def scan_guard(state: SessionState) -> AsyncIterator[None]:
    """Один скан на проект + bounded параллелизм (только multi-project mode)."""
    broker = broker_or_none()
    if broker is None or state.project_id is None:
        yield
        return
    async with broker.scan_guard(state.project_id):
        yield
