"""Тулы scan_run observability: emit_scan_started / emit_scan_completed / get_project_counters.

ADR-0011 §8. Ключевая защита (§3): ``emit_scan_completed`` НЕ принимает
verdict от агента — вердикт вычисляется внутри из shown_findings + GateEngine;
переданный ``verdict`` игнорируется с warning. Все тулы — только локальная
запись (edge SQLite), сети нет (инвариант №2).
"""

from __future__ import annotations

import logging
import re
import shutil
import uuid
from importlib import metadata
from typing import Any

from appsecgate_mcp.git import git_current_branch, git_current_commit
from appsecgate_mcp.orchestration.project_counters import collect_project_counters
from appsecgate_mcp.orchestration.repo_verdict import VERDICT_UNKNOWN, compute_repo_verdict
from appsecgate_mcp.scanners.runner import run_subprocess
from appsecgate_mcp.server.app import mcp
from appsecgate_mcp.server.logging_utils import _log_tool
from appsecgate_mcp.server.tools.common import resolve_session as ensure_session

logger = logging.getLogger(__name__)

_SCOPES = ("full", "diff", "file")

# Команды версий бинарников сканеров (для scanner_versions_json, ADR-0011 §4.1).
_VERSION_CMDS: dict[str, list[str]] = {
    "semgrep": ["semgrep", "--version"],
    "gitleaks": ["gitleaks", "version"],
    "trufflehog": ["trufflehog", "--version"],
    "trivy": ["trivy", "--version"],
}
_VERSION_RE = re.compile(r"\d+\.\d+[\w.\-]*")


def _mcp_version() -> str:
    try:
        return metadata.version("appsecgate-mcp")
    except metadata.PackageNotFoundError:
        return "unknown"


async def _probe_scanner_versions() -> dict[str, str]:
    """Версии доступных сканеров (best-effort; недоступные пропускаются)."""
    versions: dict[str, str] = {}
    for name, cmd in _VERSION_CMDS.items():
        if shutil.which(cmd[0]) is None:
            continue
        try:
            result = await run_subprocess(cmd, timeout=5)
        except Exception:
            continue
        if result.returncode != 0:
            continue
        match = _VERSION_RE.search(result.stdout or "")
        if match:
            versions[name] = match.group(0)
    return versions


@mcp.tool()
@_log_tool
async def emit_scan_started(
    scope: str = "full",
    commit_sha: str | None = None,
    llm_model: str | None = None,
    llm_backend: str | None = None,
    agent_version: str = "",
    project_id: str | None = None,
) -> dict[str, Any]:
    """Start a scan run: returns scan_run_id (ADR-0011 §8).

    branch/commit вычисляются сервером из git (детерминированные значения не
    доверяются агенту); commit_sha используется как fallback вне git.
    """
    state = await (ensure_session() if project_id is None else ensure_session(project_id))
    if state.scan_runs_store is None:
        return {"status": "error", "reason": "session not initialized"}
    normalized = scope.strip().lower()
    if normalized not in _SCOPES:
        return {"status": "error", "reason": f"invalid scope '{scope}': expected full|diff|file"}
    try:
        branch = await git_current_branch(state.project_path)
    except Exception:
        branch = "<unknown>"
    try:
        commit = await git_current_commit(state.project_path)
    except Exception:
        commit = None
    commit = commit or (commit_sha or "").strip() or "<unknown>"

    scan_run_id = str(uuid.uuid4())
    await state.scan_runs_store.create_run(
        scan_run_id,
        branch=branch,
        commit_sha=commit,
        scope=normalized,
        llm_model=llm_model,
        llm_backend=llm_backend,
        agent_version=agent_version,
        mcp_version=_mcp_version(),
    )
    state.current_scan_run_id = scan_run_id
    return {"status": "ok", "scan_run_id": scan_run_id, "branch": branch, "commit": commit}


@mcp.tool()
@_log_tool
async def emit_scan_completed(
    scan_run_id: str,
    counters: dict[str, Any] | None = None,
    warnings: list[str] | None = None,
    status: str = "completed",
    verdict: str | None = None,
    project_id: str | None = None,
) -> dict[str, Any]:
    """Complete a scan run with a deterministic verdict (ADR-0011 §3/§8).

    verdict НЕ принимается от агента: вычисляется внутри из shown_findings +
    GateEngine. Переданный verdict игнорируется с warning (защита от подделки
    safe mark). counters: из get_project_counters() или собранные агентом;
    если не переданы — считаются сервером детерминированно.
    """
    state = await (ensure_session() if project_id is None else ensure_session(project_id))
    if state.scan_runs_store is None or state.shown_store is None or state.config is None:
        return {"status": "error", "reason": "session not initialized"}
    if verdict is not None:
        logger.warning(
            "emit_scan_completed: verdict from agent ignored (ADR-0011 §3), scan_run_id=%s",
            scan_run_id,
        )
    run = await state.scan_runs_store.get(scan_run_id)
    if run is None:
        return {"status": "error", "reason": f"unknown scan_run_id: {scan_run_id}"}
    if run["completed_at"] is not None:
        return {"status": "error", "reason": f"scan_run already completed: {scan_run_id}"}
    if status not in ("completed", "partial", "failed"):
        return {"status": "error", "reason": f"invalid status '{status}'"}

    if counters is None:
        counters = collect_project_counters(state.project_path)
    if run["status"] == "running" and status == "failed":
        repo_verdict, reason = VERDICT_UNKNOWN, {"cause": "scan failed"}
    else:
        repo_verdict, reason = await compute_repo_verdict(
            state.config, state.shown_store, branch=run["branch"]
        )
    resolved = state.config.resolved_rules
    ruleset_hash = getattr(resolved, "ruleset_hash", "") if resolved is not None else ""
    await state.scan_runs_store.complete_run(
        scan_run_id,
        status=status,
        scanner_versions=await _probe_scanner_versions(),
        ruleset_hash=ruleset_hash or "",
        counters=counters,
        verdict=repo_verdict,
        verdict_reason=reason,
        warnings=warnings or [],
    )
    if state.current_scan_run_id == scan_run_id:
        state.current_scan_run_id = None
    return {
        "status": "ok",
        "scan_run_id": scan_run_id,
        "verdict": repo_verdict,
        "verdict_reason": reason,
    }


@mcp.tool()
@_log_tool
async def get_project_counters(project_id: str | None = None) -> dict[str, Any]:
    """Deterministic passive project counters (read-only walk, ADR-0011 §5)."""
    state = await (ensure_session() if project_id is None else ensure_session(project_id))
    return {"status": "ok", "counters": collect_project_counters(state.project_path)}
