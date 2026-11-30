"""Supervisor и изолированный per-project worker lifecycle: MP-2 (ADR-0027 §3.1, §4)."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from appsecgate_mcp.multiproject.errors import (
    PathOutsideAllowedRootError,
    UnknownProjectError,
    WorkerLimitError,
)
from appsecgate_mcp.multiproject.registry import ProjectRegistry, ProjectStatus
from appsecgate_mcp.multiproject.supervisor import Supervisor, WorkerSpec


class FakeHandle:
    """Dependency-free worker handle: никаких процессов/сети/Docker socket."""

    def __init__(self) -> None:
        self._alive = True
        self.stopped = False

    def alive(self) -> bool:
        return self._alive

    def stop(self, timeout_seconds: float = 5.0) -> None:
        self._alive = False
        self.stopped = True

    def crash(self) -> None:
        self._alive = False


class FakeBackend:
    """Фиксирует запрошенные spec'и, возвращает контролируемые handle'ы."""

    def __init__(self) -> None:
        self.launched: list[WorkerSpec] = []
        self.handles: list[FakeHandle] = []

    def launch(self, spec: WorkerSpec) -> FakeHandle:
        handle = FakeHandle()
        self.launched.append(spec)
        self.handles.append(handle)
        return handle


@pytest.fixture()
def allowed_root(tmp_path):
    root = tmp_path / "approved"
    root.mkdir()
    return root


@pytest.fixture()
def registry(tmp_path, allowed_root):
    return ProjectRegistry(str(tmp_path / "registry.json"), (str(allowed_root),))


@pytest.fixture()
def backend():
    return FakeBackend()


@pytest.fixture()
def supervisor(registry, backend, allowed_root):
    return Supervisor(registry, backend, allowed_roots=(str(allowed_root),))


def _register(registry, root, name, alias):
    path = root / name
    path.mkdir()
    return registry.register(str(path), alias=alias)


def _spec_kwargs(**overrides):
    base = {
        "project_id": "0123456789abcdef",
        "alias": "alpha",
        "source_path": "/srv/projects/a",
        "mount_point": "/projects/0123456789abcdef",
        "state_path": "/var/lib/appsecgate/projects/0123456789abcdef",
    }
    base.update(overrides)
    return base


def test_worker_spec_defaults_are_isolated():
    spec = WorkerSpec(**_spec_kwargs())
    assert spec.read_only is True
    assert spec.network_mode == "none"
    assert spec.user == "appsecgate"
    assert spec.cap_drop == ("ALL",)
    assert spec.no_new_privileges is True


@pytest.mark.parametrize(
    "override",
    [
        {"read_only": False},
        {"network_mode": "bridge"},
        {"user": "root"},
        {"user": "0"},
        {"cap_drop": ("NET_ADMIN",)},
        {"no_new_privileges": False},
        {"mount_point": "/workspace"},
    ],
)
def test_worker_spec_rejects_isolation_violations(override):
    with pytest.raises(ValidationError):
        WorkerSpec(**_spec_kwargs(**override))


def test_ensure_worker_launches_single_isolated_worker(supervisor, registry, allowed_root, backend):
    record = _register(registry, allowed_root, "a", "alpha")
    spec = supervisor.ensure_worker(record.project_id)
    assert spec.source_path == str((allowed_root / "a").resolve())
    assert spec.mount_point == f"/projects/{record.project_id}"
    assert spec.state_path == record.state_path
    assert len(backend.launched) == 1
    # Повторный вызов возвращает тот же worker (один на проект).
    again = supervisor.ensure_worker(record.project_id)
    assert again == spec
    assert len(backend.launched) == 1
    assert supervisor.active_workers() == [record.project_id]


def test_global_worker_limit_is_bounded(registry, backend, allowed_root):
    supervisor = Supervisor(registry, backend, allowed_roots=(str(allowed_root),), max_workers=1)
    first = _register(registry, allowed_root, "a", "alpha")
    second = _register(registry, allowed_root, "b", "beta")
    supervisor.ensure_worker(first.project_id)
    with pytest.raises(WorkerLimitError):
        supervisor.ensure_worker(second.project_id)


def test_detached_or_error_project_fails_closed(supervisor, registry, allowed_root):
    record = _register(registry, allowed_root, "a", "alpha")
    supervisor._registry.detach(record.project_id, record.revision)
    with pytest.raises(UnknownProjectError):
        supervisor.ensure_worker(record.project_id)
    with pytest.raises(UnknownProjectError):
        supervisor.ensure_worker("ffffffffffffffff")


def test_path_move_relaunches_with_new_mount_same_identity(
    supervisor, registry, allowed_root, backend
):
    import os

    record = _register(registry, allowed_root, "old", "alpha")
    supervisor.ensure_worker(record.project_id)
    supervisor.stop_worker(record.project_id)
    os.rename(allowed_root / "old", allowed_root / "new")
    registry.update(record.project_id, record.revision, path=str(allowed_root / "new"))
    spec = supervisor.ensure_worker(record.project_id)
    assert spec.project_id == record.project_id
    assert spec.source_path == str((allowed_root / "new").resolve())
    assert spec.state_path == record.state_path


def test_toctou_symlink_escape_blocks_launch(supervisor, registry, allowed_root, tmp_path):
    record = _register(registry, allowed_root, "a", "alpha")
    evil = tmp_path / "evil"
    evil.mkdir()
    (allowed_root / "a").rmdir()
    (allowed_root / "a").symlink_to(evil)
    with pytest.raises(PathOutsideAllowedRootError):
        supervisor.ensure_worker(record.project_id)


def test_crash_restart_is_bounded_then_error(supervisor, registry, allowed_root, backend):
    record = _register(registry, allowed_root, "a", "alpha")
    supervisor.ensure_worker(record.project_id)
    launches = 1
    for _ in range(supervisor._max_restarts):
        backend.handles[-1].crash()
        assert supervisor.handle_crash(record.project_id) is True
        launches += 1
    backend.handles[-1].crash()
    assert supervisor.handle_crash(record.project_id) is False
    assert len(backend.launched) == launches
    assert registry.get(record.project_id).status is ProjectStatus.ERROR
    with pytest.raises(UnknownProjectError):
        supervisor.ensure_worker(record.project_id)


def test_reconcile_restarts_dead_and_reports(supervisor, registry, allowed_root, backend):
    first = _register(registry, allowed_root, "a", "alpha")
    second = _register(registry, allowed_root, "b", "beta")
    supervisor.ensure_worker(first.project_id)
    supervisor.ensure_worker(second.project_id)
    backend.handles[0].crash()
    outcome = supervisor.reconcile()
    assert outcome[first.project_id] == "restarted"
    assert outcome[second.project_id] == "alive"


def test_stop_worker_and_stop_all_do_not_delete_state(supervisor, registry, allowed_root, backend):
    record = _register(registry, allowed_root, "a", "alpha")
    supervisor.ensure_worker(record.project_id)
    assert supervisor.stop_worker(record.project_id) is True
    assert supervisor.stop_worker(record.project_id) is False
    assert backend.handles[0].stopped
    supervisor.ensure_worker(record.project_id)
    supervisor.stop_all()
    assert supervisor.active_workers() == []
    # Реестр и source-дерево не тронуты.
    assert registry.get(record.project_id).status is ProjectStatus.ACTIVE
    assert (allowed_root / "a").is_dir()


def test_supervisor_restart_recovers_from_registry(registry, backend, allowed_root):
    first = Supervisor(registry, backend, allowed_roots=(str(allowed_root),))
    record = _register(registry, allowed_root, "a", "alpha")
    first.ensure_worker(record.project_id)
    first.stop_all()
    # Новый supervisor: in-memory состояние пусто, worker пересоздаётся лениво.
    second = Supervisor(registry, backend, allowed_roots=(str(allowed_root),))
    assert second.active_workers() == []
    spec = second.ensure_worker(record.project_id)
    assert spec.project_id == record.project_id
