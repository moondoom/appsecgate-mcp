"""ProjectBroker: строгий селектор, изолированные сессии, bounded сканы (MP-3)."""

from __future__ import annotations

import asyncio

import pytest

from appsecgate_mcp.multiproject.broker import ProjectBroker
from appsecgate_mcp.multiproject.errors import (
    ProjectSelectorError,
    ScanInProgressError,
    SessionLimitError,
)
from appsecgate_mcp.multiproject.registry import ProjectRegistry, ProjectStatus


class FakeSession:
    """Минимальный duck-type SessionState для брокера (без SQLite/сканеров)."""

    def __init__(self, record) -> None:
        self.record = record
        self.project_id = record.project_id
        self.project_path = record.path
        self.initialized = False
        self.closed = False
        self.init_paths: list[str] = []

    async def initialize(self, project_path: str | None = None) -> None:
        self.initialized = True
        self.init_paths.append(str(project_path))

    async def close(self) -> None:
        self.closed = True
        self.initialized = False


@pytest.fixture()
def allowed_root(tmp_path):
    root = tmp_path / "approved"
    root.mkdir()
    return root


@pytest.fixture()
def registry(tmp_path, allowed_root):
    return ProjectRegistry(str(tmp_path / "registry.json"), (str(allowed_root),))


@pytest.fixture()
def broker(registry):
    return ProjectBroker(registry, session_factory=FakeSession)


def _register(registry, root, name, alias):
    path = root / name
    path.mkdir(exist_ok=True)
    return registry.register(str(path), alias=alias)


async def test_selector_rejects_malformed_alias_wildcard(broker, registry, allowed_root):
    record = _register(registry, allowed_root, "a", "alpha")
    for bad in (None, "", "alpha", record.path, "*", "ABCDEF0123456789", "0123456789abcdeg"):
        with pytest.raises(ProjectSelectorError):
            await broker.resolve_session(bad)


async def test_resolve_creates_and_caches_session(broker, registry, allowed_root):
    record = _register(registry, allowed_root, "a", "alpha")
    first = await broker.resolve_session(record.project_id)
    assert first.initialized
    assert first.project_id == record.project_id
    again = await broker.resolve_session(record.project_id)
    assert again is first


async def test_detached_and_error_projects_fail_closed(broker, registry, allowed_root):
    record = _register(registry, allowed_root, "a", "alpha")
    registry.detach(record.project_id, record.revision)
    with pytest.raises(ProjectSelectorError, match="detached"):
        await broker.resolve_session(record.project_id)
    other = _register(registry, allowed_root, "b", "beta")
    registry.mark_error(other.project_id, other.revision)
    with pytest.raises(ProjectSelectorError, match="error"):
        await broker.resolve_session(other.project_id)
    assert registry.get(other.project_id).status is ProjectStatus.ERROR


async def test_max_sessions_is_bounded(registry, allowed_root):
    broker = ProjectBroker(registry, session_factory=FakeSession, max_sessions=1)
    first = _register(registry, allowed_root, "a", "alpha")
    second = _register(registry, allowed_root, "b", "beta")
    await broker.resolve_session(first.project_id)
    with pytest.raises(SessionLimitError):
        await broker.resolve_session(second.project_id)


async def test_drop_session_closes_and_recreates(broker, registry, allowed_root):
    record = _register(registry, allowed_root, "a", "alpha")
    first = await broker.resolve_session(record.project_id)
    assert await broker.drop_session(record.project_id) is True
    assert first.closed
    assert await broker.drop_session(record.project_id) is False
    second = await broker.resolve_session(record.project_id)
    assert second is not first
    assert second.initialized


async def test_path_move_reinit_uses_new_path_same_identity(
    broker, registry, allowed_root, tmp_path
):
    import os

    record = _register(registry, allowed_root, "old", "alpha")
    await broker.resolve_session(record.project_id)
    os.rename(allowed_root / "old", allowed_root / "new")
    registry.update(record.project_id, record.revision, path=str(allowed_root / "new"))
    await broker.drop_session(record.project_id)
    session = await broker.resolve_session(record.project_id)
    assert session.record.project_id == record.project_id
    assert session.record.path == str((allowed_root / "new").resolve())
    assert session.init_paths == [session.record.path]


async def test_scan_guard_rejects_duplicate_same_project(broker):
    async with broker.scan_guard("0123456789abcdef"):
        with pytest.raises(ScanInProgressError):
            async with broker.scan_guard("0123456789abcdef"):
                pass


async def test_scan_guard_allows_different_projects_in_parallel(broker):
    entered = asyncio.Event()
    proceed = asyncio.Event()

    async def first():
        async with broker.scan_guard("0123456789abcdef"):
            entered.set()
            await proceed.wait()

    task = asyncio.create_task(first())
    await entered.wait()
    async with broker.scan_guard("fedcba9876543210"):
        pass
    proceed.set()
    await task


async def test_parallel_scans_bounded_by_semaphore(registry):
    broker = ProjectBroker(registry, session_factory=FakeSession, max_parallel_scans=1)
    order: list[str] = []
    first_entered = asyncio.Event()
    release = asyncio.Event()

    async def scan_a():
        async with broker.scan_guard("0123456789abcdef"):
            order.append("a-start")
            first_entered.set()
            await release.wait()
            order.append("a-end")

    async def scan_b():
        await first_entered.wait()
        async with broker.scan_guard("fedcba9876543210"):
            order.append("b")

    task_a = asyncio.create_task(scan_a())
    task_b = asyncio.create_task(scan_b())
    await first_entered.wait()
    await asyncio.sleep(0)
    assert order == ["a-start"]  # b ждёт семафор, параллелизм ограничен
    release.set()
    await asyncio.gather(task_a, task_b)
    assert order == ["a-start", "a-end", "b"]


async def test_close_all_keeps_registry(broker, registry, allowed_root):
    record = _register(registry, allowed_root, "a", "alpha")
    session = await broker.resolve_session(record.project_id)
    await broker.close_all()
    assert session.closed
    assert registry.get(record.project_id).status is ProjectStatus.ACTIVE
