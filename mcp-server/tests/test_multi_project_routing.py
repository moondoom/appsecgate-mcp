"""MP-3 routing: project_id-селектор, изоляция, management-тулы (прямые вызовы)."""

from __future__ import annotations

import asyncio
import os

import pytest

from appsecgate_mcp import server
from appsecgate_mcp.config.models import Config
from appsecgate_mcp.models.finding import ScanResult
from appsecgate_mcp.multiproject.broker import ProjectBroker
from appsecgate_mcp.multiproject.errors import (
    ProjectSelectorError,
    ScanInProgressError,
)
from appsecgate_mcp.multiproject.registry import ProjectRegistry
from appsecgate_mcp.server.tools import gate as gate_tool
from appsecgate_mcp.server.tools import multiproject_mgmt as mgmt
from appsecgate_mcp.server.tools import scan as scan_tool


class FakeCoordinator:
    """Детерминированный координатор: пустой ScanResult с заполненным meta."""

    def __init__(self, delay: float = 0.0) -> None:
        self.delay = delay
        self.calls: list[tuple[list[str], str]] = []

    async def scan(self, paths: list[str], mode: str) -> ScanResult:
        self.calls.append((paths, mode))
        if self.delay:
            await asyncio.sleep(self.delay)
        result = ScanResult()
        result.meta.mode = mode
        result.meta.scanned_files = paths
        return result


class FakeSession:
    """Per-project сессия без SQLite/сканеров (duck-type SessionState)."""

    def __init__(self, record, delay: float = 0.0) -> None:
        self.project_id = record.project_id
        self.project_alias = record.alias
        self.project_path = record.path
        self.initialized = False
        self.config = Config()
        self.gate_engine = None
        self.trivy_db = None
        self.shown_store = None
        self.current_scan_run_id = None
        self.findings: dict = {}
        self.last_results: dict = {}
        self.scan_revisions: dict = {}
        self.coordinator = FakeCoordinator(delay)

    async def initialize(self, project_path: str | None = None) -> None:
        self.initialized = True

    async def close(self) -> None:
        self.initialized = False

    def register(self, result: ScanResult) -> None:
        scope = "full" if result.meta.mode == "project" else result.meta.mode
        self.last_results[scope] = result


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


@pytest.fixture()
def mp_env(broker, monkeypatch):
    monkeypatch.setattr(server, "_broker", broker, raising=False)
    return broker


def _project(root, name, content="x = 1\n"):
    path = root / name
    path.mkdir(exist_ok=True)
    (path / "a.py").write_text(content, encoding="utf-8")
    return path


def _register(registry, root, name, alias):
    return registry.register(str(_project(root, name)), alias=alias)


# ----------------------------------------------------------------------
# Management-тулы
# ----------------------------------------------------------------------
async def test_management_tools_require_multi_project(monkeypatch):
    monkeypatch.delattr(server, "_broker", raising=False)
    for call in (
        lambda: mgmt.list_projects(),
        lambda: mgmt.register_project("/tmp/x", "a"),
        lambda: mgmt.update_project("0123456789abcdef", 1, alias="b"),
        lambda: mgmt.detach_project("0123456789abcdef", 1),
    ):
        out = await call()
        assert out["status"] == "error"
        assert "multi-project mode is disabled" in out["reason"]


async def test_register_list_update_detach_roundtrip(mp_env, registry, allowed_root):
    _project(allowed_root, "a")
    registered = await mgmt.register_project(str(allowed_root / "a"), "alpha")
    assert registered["status"] == "registered"
    record = registered["project"]
    assert record["revision"] == 1

    listed = await mgmt.list_projects()
    assert listed["count"] == 1
    assert listed["projects"][0]["project_id"] == record["project_id"]

    renamed = await mgmt.update_project(record["project_id"], 1, alias="beta")
    assert renamed["status"] == "updated"
    assert renamed["project"]["alias"] == "beta"
    assert renamed["project"]["revision"] == 2

    detached = await mgmt.detach_project(record["project_id"], 2)
    assert detached["status"] == "detached"
    listed_after = await mgmt.list_projects()
    assert listed_after["count"] == 0


async def test_register_rejects_outside_root_via_tool(mp_env, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    out = await mgmt.register_project(str(outside), "out")
    assert out["status"] == "error"
    assert "outside allowed_roots" in out["reason"]


async def test_update_wrong_revision_and_path_move(mp_env, registry, allowed_root):
    record = _register(registry, allowed_root, "old", "alpha")
    bad = await mgmt.update_project(record.project_id, 99, alias="x")
    assert bad["status"] == "error"
    assert "expected_revision" in bad["reason"]

    os.rename(allowed_root / "old", allowed_root / "new")
    moved = await mgmt.update_project(
        record.project_id, record.revision, path=str(allowed_root / "new")
    )
    assert moved["status"] == "updated"
    assert moved["project"]["project_id"] == record.project_id
    assert moved["project"]["path"] == str((allowed_root / "new").resolve())
    # История сохранена: state_path и registered_at не изменились.
    assert moved["project"]["state_path"] == record.state_path
    assert moved["project"]["registered_at"] == record.registered_at


# ----------------------------------------------------------------------
# Роутинг project-bound тулов
# ----------------------------------------------------------------------
async def test_project_bound_tools_require_canonical_id(mp_env, registry, allowed_root):
    record = _register(registry, allowed_root, "a", "alpha")
    with pytest.raises(ProjectSelectorError, match="required"):
        await scan_tool.scan_file("a.py")
    with pytest.raises(ProjectSelectorError):
        await scan_tool.scan_file("a.py", project_id="alpha")
    with pytest.raises(ProjectSelectorError):
        await scan_tool.scan_file("a.py", project_id=str(allowed_root / "a"))
    with pytest.raises(ProjectSelectorError):
        await scan_tool.scan_file("a.py", project_id="*")
    out = await scan_tool.scan_file("a.py", project_id=record.project_id)
    assert "error" not in out


async def test_detached_project_fails_closed(mp_env, registry, allowed_root):
    record = _register(registry, allowed_root, "a", "alpha")
    await mgmt.detach_project(record.project_id, record.revision)
    with pytest.raises(ProjectSelectorError, match="not routable"):
        await scan_tool.scan_file("a.py", project_id=record.project_id)


async def test_scan_and_gate_are_isolated_per_project(mp_env, registry, allowed_root):
    first = _register(registry, allowed_root, "a", "alpha")
    second = _register(registry, allowed_root, "b", "beta")

    out_a = await scan_tool.scan_file("a.py", project_id=first.project_id)
    assert "error" not in out_a

    gate_a = await gate_tool.check_gate(scope="file", project_id=first.project_id)
    assert gate_a["can_complete"] is True
    # Проект B не сканировался: его gate не видит скан A (нет утечки состояния).
    gate_b = await gate_tool.check_gate(scope="file", project_id=second.project_id)
    assert gate_b["can_complete"] is False
    assert gate_b["incomplete"]["type"] == "no_scan"

    sessions = mp_env._sessions
    assert sessions[first.project_id].coordinator.calls == [(["a.py"], "file")]
    assert sessions[second.project_id].coordinator.calls == []
    assert "file" not in sessions[second.project_id].last_results


async def test_duplicate_scan_rejected_parallel_projects_bounded(mp_env, registry, allowed_root):
    first = _register(registry, allowed_root, "a", "alpha")
    second = _register(registry, allowed_root, "b", "beta")
    session_a = await mp_env.resolve_session(first.project_id)
    session_a.coordinator.delay = 0.15

    async def scan(pid):
        return await scan_tool.scan_file("a.py", project_id=pid)

    slow = asyncio.create_task(scan(first.project_id))
    await asyncio.sleep(0.02)
    with pytest.raises(ScanInProgressError):
        await scan(first.project_id)
    # Другой проект сканируется параллельно — глобальный лимит не мешает.
    out_b = await scan(second.project_id)
    assert "error" not in out_b
    out_a = await slow
    assert "error" not in out_a


# ----------------------------------------------------------------------
# Single-project совместимость
# ----------------------------------------------------------------------
async def test_single_project_mode_unchanged(tmp_path, monkeypatch):
    monkeypatch.delattr(server, "_broker", raising=False)
    project = _project(tmp_path, "proj")
    state = FakeSession(
        type("R", (), {"project_id": "0123456789abcdef", "alias": "p", "path": str(project)})
    )

    async def fake_ensure(project_path=None):
        return state

    monkeypatch.setattr(server, "_ensure_session", fake_ensure)

    out = await scan_tool.scan_file("a.py")
    assert "error" not in out
    ok = await scan_tool.scan_file("a.py", project_id="0123456789abcdef")
    assert "error" not in ok
    with pytest.raises(ProjectSelectorError, match="does not match"):
        await scan_tool.scan_file("a.py", project_id="fedcba9876543210")
