"""ProjectBroker — маршрутизация project_id → изолированная SessionState (MP-3).

Брокер владеет реестром и лениво создаёт по одной ``SessionState`` на проект:
отдельный project_path, overrides идентичности и per-project ``data_dir``
(``record.state_path``), поэтому shown/feedback/cache базы не пересекаются.
Никакого «текущего проекта» нет: routing key — только canonical project_id
(``^[0-9a-f]{16}$``), alias/path/wildcard не принимаются.

Параллелизм: один скан на проект (дубль → ``ScanInProgressError``) и общий
семафор ``max_parallel_scans``; число открытых сессий ограничено
``max_sessions`` (fail-closed). Запуск контейнерных worker'ов (Supervisor,
MP-2) здесь не используется: in-process сессии — соответствующий бэкенд
существующей архитектуры сервера; контракт Supervisor остаётся для
контейнерных деплоев.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from typing import Any

from appsecgate_mcp.multiproject.errors import (
    ProjectSelectorError,
    ScanInProgressError,
    SessionLimitError,
)
from appsecgate_mcp.multiproject.registry import ProjectRecord, ProjectRegistry, ProjectStatus
from appsecgate_mcp.server.session import SessionState

_PROJECT_ID_RE = re.compile(r"^[0-9a-f]{16}$")
_DEFAULT_MAX_SESSIONS = 8
_DEFAULT_MAX_PARALLEL_SCANS = 4

SessionFactory = Callable[[ProjectRecord], SessionState]


class _ProjectSessionState(SessionState):
    """SessionState с per-project data_dir (record.state_path реестра)."""

    def __init__(self, state_path: str) -> None:
        super().__init__()
        self._state_path = state_path

    async def _init_storage(self, config: Any) -> None:
        config.data_dir = self._state_path
        await super()._init_storage(config)


def default_session_factory(record: ProjectRecord) -> SessionState:
    """Сессия проекта: фиксированные ID/alias реестра и канонический путь."""
    state = _ProjectSessionState(record.state_path)
    state.project_path = record.path
    state.project_id_override = record.project_id
    state.project_alias_override = record.alias
    return state


class ProjectBroker:
    """Маршрутизатор multi-project режима. Потоко-/task-безопасен."""

    def __init__(
        self,
        registry: ProjectRegistry,
        *,
        session_factory: SessionFactory | None = None,
        max_sessions: int = _DEFAULT_MAX_SESSIONS,
        max_parallel_scans: int = _DEFAULT_MAX_PARALLEL_SCANS,
    ) -> None:
        self._registry = registry
        self._session_factory = session_factory or default_session_factory
        self._max_sessions = max_sessions
        self._sessions: dict[str, SessionState] = {}
        self._session_locks: dict[str, asyncio.Lock] = {}
        self._scan_locks: dict[str, asyncio.Lock] = {}
        self._scan_semaphore = asyncio.Semaphore(max_parallel_scans)

    @property
    def registry(self) -> ProjectRegistry:
        return self._registry

    def validate_selector(self, project_id: str | None) -> ProjectRecord:
        """Fail-closed проверка селектора: canonical, известен, active."""
        if not project_id or not _PROJECT_ID_RE.match(project_id):
            raise ProjectSelectorError(
                f"project_id must be a canonical 16-hex id, got: {project_id!r}"
            )
        try:
            record = self._registry.get(project_id)
        except Exception as exc:
            raise ProjectSelectorError(str(exc)) from exc
        if record.status is not ProjectStatus.ACTIVE:
            raise ProjectSelectorError(
                f"project {project_id} is not routable (status={record.status})"
            )
        return record

    async def resolve_session(self, project_id: str | None) -> SessionState:
        """Возвращает инициализированную сессию проекта (лениво, один раз)."""
        record = self.validate_selector(project_id)
        assert project_id is not None
        lock = self._session_locks.setdefault(project_id, asyncio.Lock())
        async with lock:
            existing = self._sessions.get(project_id)
            if existing is not None and existing.initialized:
                return existing
            if project_id not in self._sessions and len(self._sessions) >= self._max_sessions:
                raise SessionLimitError(
                    f"max_sessions={self._max_sessions} reached; detach or stop projects"
                )
            state = self._session_factory(record)
            await state.initialize(record.path)
            self._sessions[project_id] = state
            return state

    async def drop_session(self, project_id: str) -> bool:
        """Закрывает и забывает сессию (path move/detach). State не удаляется."""
        lock = self._session_locks.setdefault(project_id, asyncio.Lock())
        async with lock:
            state = self._sessions.pop(project_id, None)
        if state is None:
            return False
        await state.close()
        return True

    @asynccontextmanager
    async def scan_guard(self, project_id: str) -> AsyncIterator[None]:
        """Один скан на проект + глобальный лимит параллельных сканов.

        Дубль по тому же проекту отклоняется детерминированно
        (``ScanInProgressError``), а не ставится в очередь неявно.
        """
        async with self._scan_semaphore:
            lock = self._scan_locks.setdefault(project_id, asyncio.Lock())
            if lock.locked():
                raise ScanInProgressError(f"scan already in progress for {project_id}")
            async with lock:
                yield

    async def close_all(self) -> None:
        """Portfolio stop: закрывает сессии, не удаляя state и реестр."""
        for project_id in sorted(self._sessions):
            state = self._sessions[project_id]
            try:
                await state.close()
            except Exception:
                pass
        self._sessions.clear()
