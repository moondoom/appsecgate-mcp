"""Isolated per-project Agent Pack state directory.

Default location: ``~/.cache/appsecgate/agent-pack/projects/<name>-<hash>`` —
outside the scanned project tree. The same directory is mounted into the
container at ``/data`` (``APPSECGATE_MCP_HOME``), so server state
(``scan_cache.db``, ``shown_findings.db``) must never land inside the project:
the project is mounted read-only and ``scan_diff`` treats any new untracked
file under the project as a freshness-invalidating change. Keeping state
outside the project is what stops scans from self-invalidating. Pending plans
and transaction backups live here too, so no global state is shared between
projects (deterministic per-project key derived from the resolved root path).
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

STATE_ENV = "APPSECGATE_PACK_STATE_DIR"


def _home() -> Path:
    return Path(os.environ.get("HOME") or os.path.expanduser("~"))


def project_key(project_root: Path) -> str:
    """Deterministic per-project key: basename + short hash of the resolved root."""
    root = Path(project_root).resolve()
    digest = hashlib.sha256(str(root).encode("utf-8")).hexdigest()[:12]
    return f"{root.name or 'project'}-{digest}"


def state_dir(project_root: Path) -> Path:
    """Resolve the state dir; APPSECGATE_PACK_STATE_DIR overrides (tests, custom hosts)."""
    override = os.environ.get(STATE_ENV)
    if override:
        return Path(override).expanduser().resolve()
    return (
        _home() / ".cache" / "appsecgate" / "agent-pack" / "projects" / project_key(project_root)
    ).resolve()


def is_project_scoped(project_root: Path, candidate: Path) -> bool:
    """True when candidate lies inside this project root. State dirs must NOT
    be project-scoped: anything mounted at /data is written by the server and
    must stay outside the scanned tree."""
    try:
        candidate.resolve().relative_to(Path(project_root).resolve())
        return True
    except ValueError:
        return False


def plans_dir(state: Path) -> Path:
    return state / "plans"


def backups_dir(state: Path) -> Path:
    return state / "backups"


def write_pending_plan(state: Path, digest: str, payload: dict) -> Path:
    path = plans_dir(state) / f"{digest}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


def read_pending_plan(state: Path, digest: str) -> dict | None:
    path = plans_dir(state) / f"{digest}.json"
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def consume_pending_plan(state: Path, digest: str) -> None:
    """One-time semantics: an approved plan is deleted so replay is refused."""
    path = plans_dir(state) / f"{digest}.json"
    try:
        path.unlink()
    except FileNotFoundError:
        pass
