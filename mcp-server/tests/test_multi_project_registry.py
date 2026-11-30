"""Атомарный durable реестр проектов: MP-1 (ADR-0027 §3.2–3.3)."""

from __future__ import annotations

import json
import os
import re
import threading

import pytest

from appsecgate_mcp.multiproject.errors import (
    DuplicateAliasError,
    DuplicatePathError,
    InvalidProjectIdError,
    PathOutsideAllowedRootError,
    PathOverlapError,
    PathValidationError,
    RevisionMismatchError,
    UnknownProjectError,
)
from appsecgate_mcp.multiproject.registry import ProjectRegistry, ProjectStatus

_ID_RE = re.compile(r"^[0-9a-f]{16}$")


@pytest.fixture()
def allowed_root(tmp_path):
    root = tmp_path / "approved"
    root.mkdir()
    return root


@pytest.fixture()
def registry(tmp_path, allowed_root):
    return ProjectRegistry(str(tmp_path / "registry.json"), (str(allowed_root),))


def _project(root, name):
    path = root / name
    path.mkdir(exist_ok=True)
    return str(path)


def test_register_generates_system_id_and_state_path(registry, allowed_root):
    record = registry.register(_project(allowed_root, "a"), alias="alpha")
    assert _ID_RE.match(record.project_id)
    assert record.alias == "alpha"
    assert record.revision == 1
    assert record.status is ProjectStatus.ACTIVE
    assert record.path == str((allowed_root / "a").resolve())
    assert record.state_path.endswith(record.project_id)
    assert not record.state_path.startswith(record.path)


def test_register_persists_and_reloads(registry, allowed_root):
    record = registry.register(_project(allowed_root, "a"), alias="alpha")
    reloaded = ProjectRegistry(str(registry._registry_path), (str(allowed_root),))
    again = reloaded.get(record.project_id)
    assert again.project_id == record.project_id
    assert again.path == record.path


def test_register_rejects_duplicate_alias_and_path(registry, allowed_root):
    registry.register(_project(allowed_root, "a"), alias="alpha")
    with pytest.raises(DuplicateAliasError):
        registry.register(_project(allowed_root, "b"), alias="alpha")
    with pytest.raises(DuplicatePathError):
        registry.register(_project(allowed_root, "a"), alias="beta")


def test_register_rejects_overlap_both_directions(registry, allowed_root):
    registry.register(_project(allowed_root, "parent"), alias="alpha")
    nested = allowed_root / "parent" / "child"
    nested.mkdir()
    with pytest.raises(PathOverlapError):
        registry.register(str(nested), alias="nested")
    registry.register(_project(allowed_root, "sibling"), alias="beta")
    with pytest.raises(PathOverlapError):
        registry.register(str(allowed_root), alias="root")


def test_register_rejects_outside_missing_and_symlink(registry, allowed_root, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    with pytest.raises(PathOutsideAllowedRootError):
        registry.register(str(outside), alias="out")
    with pytest.raises(PathValidationError):
        registry.register(str(allowed_root / "missing"), alias="gone")
    link = allowed_root / "link"
    link.symlink_to(outside)
    with pytest.raises(PathOutsideAllowedRootError):
        registry.register(str(link), alias="escape")


def test_register_rejects_source_containing_registry(tmp_path, allowed_root):
    registry = ProjectRegistry(str(allowed_root / "sub" / "registry.json"), (str(allowed_root),))
    with pytest.raises(PathOverlapError, match="registry file"):
        registry.register(str(allowed_root), alias="root")


def test_registry_file_is_atomic_and_restricted(registry, allowed_root):
    registry.register(_project(allowed_root, "a"), alias="alpha")
    mode = os.stat(registry._registry_path).st_mode & 0o777
    assert mode == 0o600
    assert not (registry._registry_path.parent / "registry.json.tmp").exists()


def test_list_is_deterministic_and_hides_detached(registry, allowed_root):
    first = registry.register(_project(allowed_root, "a"), alias="alpha")
    second = registry.register(_project(allowed_root, "b"), alias="beta")
    listed = registry.list_projects()
    assert [r.project_id for r in listed] == sorted([first.project_id, second.project_id])
    registry.detach(first.project_id, first.revision)
    visible = registry.list_projects()
    assert [r.project_id for r in visible] == [second.project_id]
    everything = registry.list_projects(include_detached=True)
    assert len(everything) == 2


def test_path_move_retains_identity(registry, allowed_root):
    record = registry.register(_project(allowed_root, "old"), alias="alpha")
    os.rename(allowed_root / "old", allowed_root / "new")
    updated = registry.update(record.project_id, record.revision, path=str(allowed_root / "new"))
    assert updated.project_id == record.project_id
    assert updated.state_path == record.state_path
    assert updated.path == str((allowed_root / "new").resolve())
    assert updated.revision == record.revision + 1
    assert updated.registered_at == record.registered_at


def test_alias_update_only(registry, allowed_root):
    record = registry.register(_project(allowed_root, "a"), alias="alpha")
    registry.register(_project(allowed_root, "b"), alias="beta")
    updated = registry.update(record.project_id, record.revision, alias="gamma")
    assert updated.alias == "gamma"
    assert updated.path == record.path
    with pytest.raises(DuplicateAliasError):
        registry.update(record.project_id, updated.revision, alias="beta")
    still = registry.get(record.project_id)
    assert still.alias == "gamma"


def test_update_requires_matching_revision(registry, allowed_root):
    record = registry.register(_project(allowed_root, "a"), alias="alpha")
    with pytest.raises(RevisionMismatchError):
        registry.update(record.project_id, record.revision + 99, alias="x")
    with pytest.raises(RevisionMismatchError):
        registry.detach(record.project_id, record.revision + 99)


def test_failed_update_preserves_old_binding(registry, allowed_root):
    record = registry.register(_project(allowed_root, "a"), alias="alpha")
    original_path = record.path
    with pytest.raises(PathOutsideAllowedRootError):
        registry.update(record.project_id, record.revision, path="/etc")
    kept = registry.get(record.project_id)
    assert kept.path == original_path
    assert kept.revision == record.revision
    assert kept.status is ProjectStatus.ACTIVE


def test_detach_keeps_history_and_stops_routing(registry, allowed_root):
    record = registry.register(_project(allowed_root, "a"), alias="alpha")
    detached = registry.detach(record.project_id, record.revision)
    assert detached.status is ProjectStatus.DETACHED
    assert detached.revision == record.revision + 1
    assert registry.get(record.project_id).status is ProjectStatus.DETACHED
    with pytest.raises(UnknownProjectError):
        registry.update(record.project_id, detached.revision, alias="x")
    # После detach путь и alias освобождаются для новой регистрации.
    fresh = registry.register(_project(allowed_root, "b"), alias="alpha")
    assert fresh.project_id != record.project_id


def test_unknown_project_fails_closed(registry):
    with pytest.raises(UnknownProjectError):
        registry.get("0123456789abcdef")
    with pytest.raises(UnknownProjectError):
        registry.update("0123456789abcdef", 1, alias="x")
    with pytest.raises(UnknownProjectError):
        registry.detach("0123456789abcdef", 1)


def test_interrupted_update_recovers_as_error(registry, allowed_root, tmp_path):
    record = registry.register(_project(allowed_root, "a"), alias="alpha")
    raw = json.loads(registry._registry_path.read_text())
    raw["records"][0]["status"] = "updating"
    registry._registry_path.write_text(json.dumps(raw))
    recovered = ProjectRegistry(str(registry._registry_path), (str(allowed_root),))
    loaded = recovered.get(record.project_id)
    assert loaded.status is ProjectStatus.ERROR
    assert loaded.path == record.path


def test_invalid_stored_id_rejected(registry, allowed_root):
    registry.register(_project(allowed_root, "a"), alias="alpha")
    raw = json.loads(registry._registry_path.read_text())
    raw["records"][0]["project_id"] = "NotHex!!"
    registry._registry_path.write_text(json.dumps(raw))
    with pytest.raises(InvalidProjectIdError):
        registry.list_projects()


def test_concurrent_operations_serialize(registry, allowed_root):
    for name in ("a", "b"):
        _project(allowed_root, name)
    errors: list[BaseException] = []
    results: list[str] = []

    def worker(name: str) -> None:
        try:
            results.append(registry.register(str(allowed_root / name), alias=name).project_id)
        except BaseException as exc:  # noqa: BLE001 — собираем для проверки
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(n,)) for n in ("a", "b")]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert not errors
    assert len(set(results)) == 2
