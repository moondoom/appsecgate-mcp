"""Тулы сканирования: scan_file, scan_diff, scan_project."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from appsecgate_mcp.git import GitError, git_changed_files
from appsecgate_mcp.models.finding import ScanResult
from appsecgate_mcp.server.app import mcp
from appsecgate_mcp.server.freshness import FRESHNESS_SCOPES, compute_scope_revision
from appsecgate_mcp.server.logging_utils import _log_tool
from appsecgate_mcp.server.output import (
    _build_diff_output,
    _build_project_report,
    _build_scan_output,
)
from appsecgate_mcp.server.session import SessionState, _resolve_inside_project
from appsecgate_mcp.server.tools.common import (
    resolve_session as ensure_session,
)
from appsecgate_mcp.server.tools.common import (
    scan_guard,
)

logger = logging.getLogger(__name__)


async def _mark_shown(state: SessionState, fingerprints: list[str]) -> None:
    """K3: находки реально показаны агенту (ADR-0005 §2.3); журнал не критичен."""
    if not fingerprints or state.shown_store is None:
        return
    try:
        await state.shown_store.mark_shown(fingerprints)
    except Exception:
        logger.warning("mark_shown failed for %s fingerprint(s)", len(fingerprints))


async def _mark_scan_seen(state: SessionState, result: ScanResult) -> None:
    """ADR-0011 §4.2: first/last_seen_scan_id находкам текущего прогона.

    Связка журнальная (как mark_shown): её сбой не ломает выдачу результата.
    """
    scan_run_id = state.current_scan_run_id
    if not scan_run_id or state.shown_store is None or not result.findings:
        return
    try:
        await state.shown_store.mark_scan_seen(
            [f.fingerprint for f in result.findings], scan_run_id
        )
    except Exception:
        logger.warning("mark_scan_seen failed for scan_run_id=%s", scan_run_id)


async def _register_scan(state: SessionState, result: ScanResult) -> None:
    """Регистрирует результат + системную ревизию содержимого scope (AP-0)."""
    state.register(result)
    scope = "full" if result.meta.mode == "project" else result.meta.mode
    if scope in FRESHNESS_SCOPES:
        state.scan_revisions[scope] = await compute_scope_revision(
            state.project_path, scope, result.meta.scanned_files
        )


@mcp.tool()
@_log_tool
async def scan_file(path: str, project_id: str | None = None) -> dict[str, Any]:
    """Scan a single file and return normalized findings.

    path — path to the file (absolute or relative to the project root).
    project_id — canonical 16-hex project selector; required in multi-project
    mode, must match the session project otherwise.
    """
    state = await (ensure_session() if project_id is None else ensure_session(project_id))
    async with scan_guard(state):
        return await _scan_file(state, path)


async def _scan_file(state: SessionState, path: str) -> dict[str, Any]:
    try:
        resolved = _resolve_inside_project(path, state.project_path)
    except ValueError as exc:
        return {"error": str(exc), "findings": [], "summary": {"total": 0}}
    if not resolved.is_file():
        return {"error": f"file not found: {path}", "findings": [], "summary": {"total": 0}}
    rel = str(resolved.relative_to(Path(state.project_path).resolve()))
    result = await state.coordinator.scan([rel], mode="file")
    await _register_scan(state, result)
    await _mark_scan_seen(state, result)
    output = await _build_scan_output(state, result)
    # K3: весь ответ scan_file попадает агенту → mark_shown.
    await _mark_shown(state, [f.fingerprint for f in result.findings])
    return output


@mcp.tool()
@_log_tool
async def scan_diff(project_id: str | None = None) -> dict[str, Any]:
    """Scan staged + unstaged + untracked changes in the current git repository.

    project_id — canonical 16-hex project selector (multi-project mode).
    """
    state = await (ensure_session() if project_id is None else ensure_session(project_id))
    async with scan_guard(state):
        return await _scan_diff(state)


async def _scan_diff(state: SessionState) -> dict[str, Any]:
    try:
        files = await git_changed_files(state.project_path)
    except GitError as exc:
        return {"error": f"git error: {exc}", "findings": [], "summary": {"total": 0}}
    if not files:
        empty = ScanResult()
        empty.meta.mode = "diff"
        empty.meta.scanned_files = []
        # Пустой валидный diff — тоже завершённый скан: регистрируем ревизию,
        # чтобы check_gate(scope="diff") отличал его от отсутствия скана (AP-0).
        await _register_scan(state, empty)
        return await _build_diff_output(state, empty)
    result = await state.coordinator.scan(files, mode="diff")
    await _register_scan(state, result)
    await _mark_scan_seen(state, result)
    output = await _build_diff_output(state, result)
    # K3: в ответ scan_diff вошли top-20 → mark_shown по ним.
    await _mark_shown(state, [item["finding_id"] for item in output["top_findings"]])
    return output


@mcp.tool()
@_log_tool
async def scan_project(project_id: str | None = None) -> dict[str, Any]:
    """Full reconciliation: scan the whole project and return the §2.5 report.

    Scans the entire project, persists all findings (positive + global
    negative-merge by current branch) and returns counts + TOP-10 +
    requires_confirmation + suggested_action. project_id — canonical 16-hex
    project selector (required in multi-project mode).
    """
    state = await (ensure_session() if project_id is None else ensure_session(project_id))
    async with scan_guard(state):
        return await _scan_project(state)


async def _scan_project(state: SessionState) -> dict[str, Any]:
    result = await state.coordinator.scan(["."], mode="project")
    await _register_scan(state, result)
    await _mark_scan_seen(state, result)
    report = await _build_project_report(state, result)
    # K3: в ответ scan_project вошли TOP-10 → mark_shown по ним.
    await _mark_shown(state, [item["finding_id"] for item in report["top_findings"]])
    return report
