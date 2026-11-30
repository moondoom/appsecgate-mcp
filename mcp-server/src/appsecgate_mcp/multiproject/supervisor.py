"""Host-side supervisor и изолированный per-project worker lifecycle (MP-2).

Supervisor не запускает контейнеры/процессы сам: lifecycle отдаётся бэкенду
(``WorkerBackend`` protocol). Продакшен-бэкенд (docker/podman, MP-3+) обязан
реализовать тот же контракт; здесь контракт фиксируется и тестируется на
in-memory fake без сети и Docker socket.

Жёсткие ограничения worker'а (ADR-0027 §3.1, инварианты #1–2):
- ровно один source mount: host path → внутренний mount point, read-only;
- ``network_mode: none``;
- non-root пользователь, drop ALL capabilities, no-new-privileges;
- per-project writable state отдельно от любого source-дерева;
- один worker на проект, глобальный лимит worker'ов;
- crash/restart recovery с ограниченным числом рестартов, затем fail-closed
  (запись помечается ``error`` через реестр).
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from pydantic import BaseModel, model_validator

from appsecgate_mcp.multiproject.errors import (
    UnknownProjectError,
    WorkerLimitError,
)
from appsecgate_mcp.multiproject.paths import validate_project_path
from appsecgate_mcp.multiproject.registry import ProjectRegistry, ProjectStatus

_DEFAULT_MAX_WORKERS = 4
_DEFAULT_MAX_RESTARTS = 3


class WorkerSpec(BaseModel, frozen=True):
    """Контракт запуска worker'а. Валидация в модели — часть границы."""

    project_id: str
    alias: str
    source_path: str
    mount_point: str
    state_path: str
    read_only: bool = True
    network_mode: str = "none"
    user: str = "appsecgate"
    cap_drop: tuple[str, ...] = ("ALL",)
    no_new_privileges: bool = True

    @model_validator(mode="after")
    def _enforce_isolation(self) -> WorkerSpec:
        if not self.read_only:
            raise ValueError("source mount must be read-only")
        if self.network_mode != "none":
            raise ValueError("worker network_mode must be none")
        if self.user in ("root", "0", ""):
            raise ValueError("worker must run as non-root user")
        if "ALL" not in self.cap_drop:
            raise ValueError("worker must drop ALL capabilities")
        if not self.no_new_privileges:
            raise ValueError("worker must set no-new-privileges")
        expected_mount = f"/projects/{self.project_id}"
        if self.mount_point != expected_mount:
            raise ValueError(f"mount_point must be {expected_mount}")
        return self


class WorkerHandle(Protocol):
    """Живой worker под управлением бэкенда."""

    def alive(self) -> bool: ...
    def stop(self, timeout_seconds: float = 5.0) -> None: ...


@runtime_checkable
class WorkerBackend(Protocol):
    """Фабрика worker'ов. Реализация обязана не давать сеть/Docker socket."""

    def launch(self, spec: WorkerSpec) -> WorkerHandle: ...


@dataclass
class _WorkerEntry:
    spec: WorkerSpec
    handle: WorkerHandle
    restarts: int = 0


class Supervisor:
    """Управляет bounded набором изолированных worker'ов поверх реестра.

    Потокобезопасен: per-project lock сериализует операции над одним
    проектом; глобальный лимит проверяется под общим lock. Рестарт supervisor'а
    безопасен: новый экземпляр стартует с пустым in-memory состоянием и
    воссоздаёт worker'ов лениво из реестра, ничего не угадывая.
    """

    def __init__(
        self,
        registry: ProjectRegistry,
        backend: WorkerBackend,
        *,
        allowed_roots: tuple[str, ...],
        max_workers: int = _DEFAULT_MAX_WORKERS,
        max_restarts: int = _DEFAULT_MAX_RESTARTS,
    ) -> None:
        self._registry = registry
        self._backend = backend
        self._allowed_roots = tuple(allowed_roots)
        self._max_workers = max_workers
        self._max_restarts = max_restarts
        self._workers: dict[str, _WorkerEntry] = {}
        self._project_locks: dict[str, threading.Lock] = {}
        self._global_lock = threading.Lock()

    def _project_lock(self, project_id: str) -> threading.Lock:
        with self._global_lock:
            return self._project_locks.setdefault(project_id, threading.Lock())

    # ------------------------------------------------------------------
    # Внутреннее
    # ------------------------------------------------------------------
    def _build_spec(self, project_id: str) -> WorkerSpec:
        record = self._registry.get(project_id)
        if record.status is not ProjectStatus.ACTIVE:
            raise UnknownProjectError(
                f"project {project_id} is not routable (status={record.status})"
            )
        # Повторная валидация пути на хосте непосредственно перед запуском
        # (TOCTOU: symlink/rename между регистрацией и стартом, ADR-0027 §3.2).
        canonical = validate_project_path(record.path, self._allowed_roots)
        return WorkerSpec(
            project_id=record.project_id,
            alias=record.alias,
            source_path=canonical,
            mount_point=f"/projects/{record.project_id}",
            state_path=record.state_path,
        )

    def _launch_locked(self, project_id: str) -> _WorkerEntry:
        spec = self._build_spec(project_id)
        handle = self._backend.launch(spec)
        entry = _WorkerEntry(spec=spec, handle=handle)
        self._workers[project_id] = entry
        return entry

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    def ensure_worker(self, project_id: str) -> WorkerSpec:
        """Возвращает spec живого worker'а, лениво запуская его.

        Один worker на проект; повторный вызов возвращает существующий.
        Глобальный лимит fail-closed.
        """
        with self._project_lock(project_id):
            existing = self._workers.get(project_id)
            if existing is not None and existing.handle.alive():
                return existing.spec
            with self._global_lock:
                if existing is None and len(self._workers) >= self._max_workers:
                    raise WorkerLimitError(f"max_workers={self._max_workers} reached")
            return self._launch_locked(project_id).spec

    def stop_worker(self, project_id: str, *, timeout_seconds: float = 5.0) -> bool:
        """Останавливает worker проекта. State/source не удаляются."""
        entry = self._workers.pop(project_id, None)
        if entry is None:
            return False
        entry.handle.stop(timeout_seconds)
        return True

    def handle_crash(self, project_id: str) -> bool:
        """Реакция на падение worker'а: ограниченный рестарт, затем error.

        True — worker перезапущен; False — лимит рестартов исчерпан, запись
        помечена ``error`` и проект больше не маршрутизируется (fail-closed).
        """
        entry = self._workers.get(project_id)
        if entry is None or entry.handle.alive():
            return False
        with self._project_lock(project_id):
            if entry.handle.alive():
                return False
            if entry.restarts >= self._max_restarts:
                record = self._registry.get(project_id)
                self._registry.mark_error(project_id, record.revision)
                self._workers.pop(project_id, None)
                return False
            entry.restarts += 1
            entry.handle = self._backend.launch(entry.spec)
            return True

    def reconcile(self) -> dict[str, str]:
        """Детерминированная сверка: мёртвые handle'ы → crash-путь."""
        outcome: dict[str, str] = {}
        for project_id in sorted(self._workers):
            entry = self._workers[project_id]
            if entry.handle.alive():
                outcome[project_id] = "alive"
            elif self.handle_crash(project_id):
                outcome[project_id] = "restarted"
            else:
                outcome[project_id] = "error"
        return outcome

    def stop_all(self, *, timeout_seconds: float = 5.0) -> None:
        """Portfolio stop: останавливает worker'ов, ничего не удаляет."""
        with self._global_lock:
            entries = list(self._workers.items())
            self._workers.clear()
        for _, entry in entries:
            entry.handle.stop(timeout_seconds)

    def active_workers(self) -> list[str]:
        """Детерминированный список project_id с живыми worker'ами."""
        return sorted(pid for pid, e in self._workers.items() if e.handle.alive())
