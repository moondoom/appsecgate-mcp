"""Детерминированная ревизия содержимого scan scope (ADR-0022 §13, AP-0).

Каждый scan-инструмент после прогона фиксирует системно вычисленную ревизию:
хэш содержимого покрытых файлов + релевантного git-состояния. Модель в
вычислениях не участвует. ``check_gate`` пересчитывает ревизию и сравнивает:
нет записи о скане → ``no_scan``, ревизия изменилась → ``stale_scan``.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path

from appsecgate_mcp.git import GitError, git_changed_files, git_current_branch, git_current_commit

#: Scope-ы, для которых фиксируется ревизия.
FRESHNESS_SCOPES = ("file", "diff", "full")


@dataclass(frozen=True)
class ScopeRevision:
    """Снимок содержимого scope на момент скана."""

    scope: str
    content_hash: str
    git_hash: str | None
    covered_files: tuple[str, ...] = field(default_factory=tuple)

    def matches(self, other: ScopeRevision) -> bool:
        return self.content_hash == other.content_hash and self.git_hash == other.git_hash


def _hash_file(path: Path) -> str:
    """SHA-256 содержимого; отсутствующий/нечитаемый файл — маркер ``missing``."""
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return "missing"


def _content_hash(project_path: str, files: tuple[str, ...]) -> str:
    root = Path(project_path)
    digest = hashlib.sha256()
    for rel in files:
        digest.update(rel.encode("utf-8"))
        digest.update(b"\x00")
        digest.update(_hash_file(root / rel).encode("ascii"))
        digest.update(b"\x00")
    return digest.hexdigest()


async def _git_hash(project_path: str) -> str | None:
    """Хэш branch + commit + списка изменённых файлов; None вне git-репозитория.

    Список изменённых файлов включается, чтобы новый untracked/удалённый файл
    после diff/full-скана делал ревизию устаревшей.
    """
    try:
        branch = await git_current_branch(project_path)
        commit = await git_current_commit(project_path)
        changed = await git_changed_files(project_path)
    except GitError:
        return None
    digest = hashlib.sha256()
    digest.update(branch.encode("utf-8"))
    digest.update(b"\x00")
    digest.update(commit.encode("utf-8"))
    for path in changed:
        digest.update(b"\x00")
        digest.update(path.encode("utf-8"))
    return digest.hexdigest()


async def compute_scope_revision(
    project_path: str, scope: str, scanned_files: list[str]
) -> ScopeRevision:
    """Вычисляет ревизию scope: содержимое покрытых файлов + git-состояние.

    ``file``-scope не зависит от git (scan_file работает и вне репозитория).
    """
    covered = tuple(sorted(set(scanned_files)))
    git_hash = None if scope == "file" else await _git_hash(project_path)
    return ScopeRevision(
        scope=scope,
        content_hash=_content_hash(project_path, covered),
        git_hash=git_hash,
        covered_files=covered,
    )
