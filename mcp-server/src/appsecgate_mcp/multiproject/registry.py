"""Атомарный durable реестр проектов (ADR-0027 §3.2–3.3, MP-1).

Хранилище — один JSON-файл; записи атомарны (tmp + fsync + os.replace, режим
0600), кросспроцессная сериализация — flock на sidecar-локфайле плюс
in-process threading.Lock. Каждая запись несёт монотонный ``revision``;
мутации требуют ``expected_revision`` (optimistic concurrency).

Инварианты:
- project_id генерирует система (16 lowercase hex, collision-checked);
  явно заданный ID невозможен по сигнатуре register() и отклоняется
  валидацией при загрузке;
- alias уникален среди не-detached записей; alias — не граница авторизации;
- путь меняется только через update(); при неудачном update старая
  привязка (path/revision) сохраняется;
- записи, застрявшие в ``updating`` (crash во время update), при загрузке
  помечаются ``error`` и больше не маршрутизируются (fail-closed).
"""

from __future__ import annotations

import fcntl
import json
import os
import re
import secrets
import threading
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path

from pydantic import BaseModel, Field

from appsecgate_mcp.multiproject.errors import (
    ConcurrentOperationError,
    DuplicateAliasError,
    DuplicatePathError,
    InvalidProjectIdError,
    PathOverlapError,
    RegistryError,
    RevisionMismatchError,
    UnknownProjectError,
)
from appsecgate_mcp.multiproject.paths import is_within, paths_overlap, validate_project_path

_REGISTRY_SCHEMA_VERSION = 1
_PROJECT_ID_RE = re.compile(r"^[0-9a-f]{16}$")
_DEFAULT_MAX_PROJECTS = 128


class ProjectStatus(StrEnum):
    ACTIVE = "active"
    UPDATING = "updating"
    DETACHED = "detached"
    ERROR = "error"


class ProjectRecord(BaseModel):
    """Одна запись реестра (ADR-0027 §3.2). Все поля вычисляет система."""

    project_id: str
    alias: str
    path: str
    state_path: str
    revision: int = 1
    status: ProjectStatus = ProjectStatus.ACTIVE
    registered_at: str = ""
    updated_at: str = ""


class _RegistryDoc(BaseModel):
    version: int = _REGISTRY_SCHEMA_VERSION
    records: list[ProjectRecord] = Field(default_factory=list)


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


class ProjectRegistry:
    """Атомарный реестр проектов с оптимистичными ревизиями.

    ``state_root`` — корень per-project writable state; по умолчанию
    ``<registry_dir>/projects``. Все state_path лежат строго под state_root
    и никогда внутри source-деревьев.
    """

    def __init__(
        self,
        registry_path: str,
        allowed_roots: tuple[str, ...],
        *,
        state_root: str | None = None,
        max_projects: int = _DEFAULT_MAX_PROJECTS,
    ) -> None:
        self._registry_path = Path(registry_path)
        self._lock_path = self._registry_path.with_suffix(self._registry_path.suffix + ".lock")
        self._allowed_roots = tuple(allowed_roots)
        root = state_root or str(self._registry_path.parent / "projects")
        self._state_root = Path(root)
        self._max_projects = max_projects
        self._process_lock = threading.Lock()
        self._registry_path.parent.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------
    def _load_locked(self) -> _RegistryDoc:
        if not self._registry_path.exists():
            return _RegistryDoc()
        raw = self._registry_path.read_text(encoding="utf-8")
        doc = _RegistryDoc.model_validate(json.loads(raw))
        changed = False
        for record in doc.records:
            if not _PROJECT_ID_RE.match(record.project_id):
                raise InvalidProjectIdError(
                    f"stored project_id is not canonical: {record.project_id!r}"
                )
            if record.status is ProjectStatus.UPDATING:
                # Crash во время update: старая привязка сохранена, но запись
                # помечается error и не маршрутизируется (ADR-0027 §4).
                record.status = ProjectStatus.ERROR
                changed = True
        if changed:
            self._persist_locked(doc)
        return doc

    def _persist_locked(self, doc: _RegistryDoc) -> None:
        tmp = self._registry_path.with_suffix(self._registry_path.suffix + ".tmp")
        payload = doc.model_dump_json()
        with open(tmp, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, self._registry_path)
        dir_fd = os.open(self._registry_path.parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)

    def _locked(self, blocking: bool) -> tuple[object, object]:
        """Захватывает in-process + flock; возвращает (lock, fd) для release."""
        if blocking:
            self._process_lock.acquire()
            fd = os.open(self._lock_path, os.O_RDWR | os.O_CREAT, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX)
            return self._process_lock, fd
        acquired = self._process_lock.acquire(blocking=False)
        if not acquired:
            raise ConcurrentOperationError("registry is being modified by another operation")
        fd = os.open(self._lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(fd)
            self._process_lock.release()
            raise ConcurrentOperationError("registry lock is held by another process") from None
        return self._process_lock, fd

    @staticmethod
    def _release(pair: tuple[object, object]) -> None:
        lock, fd = pair
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)
        lock.release()  # type: ignore[attr-defined]

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    def _new_project_id(self, doc: _RegistryDoc) -> str:
        existing = {r.project_id for r in doc.records}
        for _ in range(1000):
            candidate = secrets.token_hex(8)
            if candidate not in existing:
                return candidate
        raise RegistryError("project_id collision exhaustion")

    def _state_path_for(self, project_id: str) -> str:
        candidate = (self._state_root / project_id).resolve()
        if not is_within(str(candidate), str(self._state_root.resolve())):
            raise PathOverlapError("state_path escapes state_root")
        return str(candidate)

    def _active_records(self, doc: _RegistryDoc, exclude_id: str | None = None) -> list:
        return [
            r
            for r in doc.records
            if r.status in (ProjectStatus.ACTIVE, ProjectStatus.UPDATING)
            and r.project_id != exclude_id
        ]

    def _check_path_constraints(
        self, canonical: str, doc: _RegistryDoc, exclude_id: str | None
    ) -> None:
        registry_abs = str(self._registry_path.resolve())
        state_root_abs = str(self._state_root.resolve())
        for record in self._active_records(doc, exclude_id=exclude_id):
            if record.path == canonical:
                raise DuplicatePathError(f"path already registered: {canonical}")
            if paths_overlap(record.path, canonical):
                raise PathOverlapError(f"path overlaps {record.project_id}: {canonical}")
            if is_within(record.state_path, canonical):
                raise PathOverlapError(f"source tree contains another project state: {canonical}")
        if is_within(registry_abs, canonical):
            raise PathOverlapError("source tree contains the registry file")
        if is_within(state_root_abs, canonical) or is_within(canonical, state_root_abs):
            raise PathOverlapError("source tree overlaps state_root")

    def _check_alias(self, alias: str, doc: _RegistryDoc, exclude_id: str | None) -> str:
        cleaned = alias.strip()
        if not cleaned:
            raise RegistryError("alias is empty")
        for record in self._active_records(doc, exclude_id=exclude_id):
            if record.alias == cleaned:
                raise DuplicateAliasError(f"alias already registered: {cleaned}")
        return cleaned

    @staticmethod
    def _find(doc: _RegistryDoc, project_id: str) -> ProjectRecord:
        for record in doc.records:
            if record.project_id == project_id:
                return record
        raise UnknownProjectError(f"unknown project_id: {project_id}")

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    def register(self, path: str, alias: str) -> ProjectRecord:
        """Регистрирует проект: система генерирует ID и state_path."""
        pair = self._locked(blocking=True)
        try:
            doc = self._load_locked()
            if len(self._active_records(doc)) >= self._max_projects:
                raise RegistryError(f"registry is full (max {self._max_projects})")
            canonical = validate_project_path(path, self._allowed_roots)
            self._check_path_constraints(canonical, doc, exclude_id=None)
            cleaned_alias = self._check_alias(alias, doc, exclude_id=None)
            project_id = self._new_project_id(doc)
            record = ProjectRecord(
                project_id=project_id,
                alias=cleaned_alias,
                path=canonical,
                state_path=self._state_path_for(project_id),
                registered_at=_now_iso(),
                updated_at=_now_iso(),
            )
            if any(
                is_within(record.state_path, r.path)
                for r in self._active_records(doc, exclude_id=None)
            ):
                raise PathOverlapError("state_path inside another source tree")
            doc.records.append(record)
            self._persist_locked(doc)
            return record
        finally:
            self._release(pair)

    def list_projects(self, *, include_detached: bool = False) -> list[ProjectRecord]:
        """Детерминированная страница: сортировка по project_id."""
        pair = self._locked(blocking=True)
        try:
            doc = self._load_locked()
            records = [
                r for r in doc.records if include_detached or r.status is not ProjectStatus.DETACHED
            ]
            return sorted(records, key=lambda r: r.project_id)
        finally:
            self._release(pair)

    def get(self, project_id: str) -> ProjectRecord:
        pair = self._locked(blocking=True)
        try:
            return self._find(self._load_locked(), project_id)
        finally:
            self._release(pair)

    def update(
        self,
        project_id: str,
        expected_revision: int,
        *,
        path: str | None = None,
        alias: str | None = None,
    ) -> ProjectRecord:
        """Меняет path/alias с bump ревизии; при неудаче старая привязка цела."""
        pair = self._locked(blocking=True)
        try:
            doc = self._load_locked()
            record = self._find(doc, project_id)
            if record.revision != expected_revision:
                raise RevisionMismatchError(
                    f"expected_revision={expected_revision} != {record.revision}"
                )
            if record.status is ProjectStatus.DETACHED:
                raise UnknownProjectError(f"project is detached: {project_id}")
            if path is None and alias is None:
                raise RegistryError("update requires path or alias")
            # Промежуточный маркер: crash здесь → error при следующей загрузке.
            record.status = ProjectStatus.UPDATING
            record.updated_at = _now_iso()
            self._persist_locked(doc)
            try:
                new_path = (
                    validate_project_path(path, self._allowed_roots)
                    if path is not None
                    else record.path
                )
                new_alias = (
                    self._check_alias(alias, doc, exclude_id=project_id)
                    if alias is not None
                    else record.alias
                )
                if path is not None and new_path != record.path:
                    self._check_path_constraints(new_path, doc, exclude_id=project_id)
            except Exception:
                # Неудачный update: прежняя валидная привязка остаётся usable.
                record.status = ProjectStatus.ACTIVE
                record.updated_at = _now_iso()
                self._persist_locked(doc)
                raise
            record.path = new_path
            record.alias = new_alias
            record.revision += 1
            record.status = ProjectStatus.ACTIVE
            record.updated_at = _now_iso()
            self._persist_locked(doc)
            return record
        finally:
            self._release(pair)

    def detach(self, project_id: str, expected_revision: int) -> ProjectRecord:
        """Останавливает маршрутизацию; source/state/history не удаляются."""
        pair = self._locked(blocking=True)
        try:
            doc = self._load_locked()
            record = self._find(doc, project_id)
            if record.revision != expected_revision:
                raise RevisionMismatchError(
                    f"expected_revision={expected_revision} != {record.revision}"
                )
            record.status = ProjectStatus.DETACHED
            record.revision += 1
            record.updated_at = _now_iso()
            self._persist_locked(doc)
            return record
        finally:
            self._release(pair)

    def mark_error(self, project_id: str, expected_revision: int) -> ProjectRecord:
        """Помечает запись error (supervisor: исчерпаны рестарты worker'а)."""
        pair = self._locked(blocking=True)
        try:
            doc = self._load_locked()
            record = self._find(doc, project_id)
            if record.revision != expected_revision:
                raise RevisionMismatchError(
                    f"expected_revision={expected_revision} != {record.revision}"
                )
            record.status = ProjectStatus.ERROR
            record.revision += 1
            record.updated_at = _now_iso()
            self._persist_locked(doc)
            return record
        finally:
            self._release(pair)
