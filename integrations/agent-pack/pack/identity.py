"""Canonical project identity derivation (16 lowercase hex project_id).

Port of the server's ``appsecgate_mcp.server.project_identity`` algorithm
(ADR, T9) so the generated MCP entry passes the same explicit
``APPSECGATE_PROJECT_ID`` the server would derive itself — the container sees
the project at ``/project``, so the host pack must compute the identity, and
both sides must agree byte-for-byte. Priority:

1. explicit ``project_id`` — must be canonical ``[0-9a-f]{16}``;
2. explicit alias — ``sha256('alias:' + alias)[:16]``;
3. git repo name (``origin`` URL basename or the directory containing
   ``.git``) — ``sha256('git:' + name)[:16]``;
4. fallback — ``sha256(realpath(project_root))[:16]``.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

CANONICAL_ID_RE = re.compile(r"^[0-9a-f]{16}$")


def is_canonical_id(value: str) -> bool:
    return bool(CANONICAL_ID_RE.fullmatch(value.strip()))


def _compute_project_id(project_root: Path) -> str:
    """sha256(realpath(project_root))[:16] — same as the server fallback."""
    return hashlib.sha256(str(project_root.resolve()).encode()).hexdigest()[:16]


def _find_git_dir(start: Path) -> Path | None:
    current = start
    while True:
        candidate = current / ".git"
        if candidate.exists():
            return candidate
        if current.parent == current:
            return None
        current = current.parent


def _repo_name_from_git_url(url: str) -> str:
    cleaned = url.strip().rstrip("/")
    if cleaned.endswith(".git"):
        cleaned = cleaned[:-4]
    name = cleaned.split("/")[-1] if "/" in cleaned else cleaned
    if ":" in name:
        # scp-style: git@host:org/repo → name after the last ':'
        name = name.split(":")[-1]
    return name


def _git_identity(project_root: Path) -> str | None:
    root = project_root.resolve()
    git_dir = _find_git_dir(root)
    if git_dir is None:
        return None
    if git_dir.is_file():
        # linked worktree: .git is a file; identity is the work directory name
        return git_dir.parent.name
    config_file = git_dir / "config"
    if config_file.is_file():
        for line in config_file.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if line.lower().startswith("url ="):
                name = _repo_name_from_git_url(line.split("=", 1)[1])
                if name:
                    return name
    return git_dir.parent.name


def derive_project_identity(
    project_root: Path,
    *,
    explicit_id: str | None = None,
    explicit_alias: str | None = None,
) -> tuple[str, str]:
    """Return ``(project_id, project_alias)`` with the server's priority.

    Raises ValueError for a non-canonical explicit id — callers translate
    that into a refusal with a remediation plan."""
    resolved = Path(project_root).resolve()
    if explicit_id and explicit_id.strip():
        pid = explicit_id.strip()
        if not is_canonical_id(pid):
            raise ValueError(
                f"explicit project_id {pid!r} is not canonical: the server "
                "accepts only 16 lowercase hex chars ([0-9a-f]{{16}}, e.g. "
                "sha256-hexdigest[:16]); re-run setup without --project-id to "
                "derive the canonical identity automatically"
            )
        return pid, (explicit_alias or resolved.name).strip()
    if explicit_alias and explicit_alias.strip():
        alias = explicit_alias.strip()
        return hashlib.sha256(f"alias:{alias}".encode()).hexdigest()[:16], alias
    git_name = _git_identity(resolved)
    if git_name:
        return hashlib.sha256(f"git:{git_name}".encode()).hexdigest()[:16], git_name
    return _compute_project_id(resolved), resolved.name
