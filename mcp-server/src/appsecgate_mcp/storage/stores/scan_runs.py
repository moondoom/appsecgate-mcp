"""ScanRunsStore — scan_run как first-class сущность на edge (ADR-0011 §4.1).

`scan_run_id` генерируется тулом `emit_scan_started`; тот же id связывает все
события прогона. `verdict` — только детерминированный (считается внутри
`emit_scan_completed` из GateEngine, ADR-0011 §3); LLM-выходы живут в
advisory-таблицах (`scan_advisories.py`) и сюда не попадают.
"""

from __future__ import annotations

import json
from typing import Any

from appsecgate_mcp.storage.db import Database
from appsecgate_mcp.storage.stores._time import _now

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scan_runs (
    scan_run_id           TEXT PRIMARY KEY,
    project_id            TEXT NOT NULL,
    branch                TEXT NOT NULL,
    commit_sha            TEXT NOT NULL,
    scope                 TEXT NOT NULL,             -- full|diff|file
    started_at            TIMESTAMP NOT NULL,
    completed_at          TIMESTAMP,
    status                TEXT NOT NULL,             -- running|completed|partial|failed
    llm_model             TEXT,
    llm_backend           TEXT,
    agent_version         TEXT NOT NULL DEFAULT '',
    mcp_version           TEXT NOT NULL DEFAULT '',
    scanner_versions_json TEXT NOT NULL DEFAULT '{}',
    ruleset_hash          TEXT NOT NULL DEFAULT '',
    counters_json         TEXT NOT NULL DEFAULT '{}',
    verdict               TEXT,                      -- clean|issues|blocked|unknown
    verdict_reason_json   TEXT,
    warnings_json         TEXT,
    synced_at             TIMESTAMP
);
"""

_INDEX = "CREATE INDEX IF NOT EXISTS idx_scan_runs_pb ON scan_runs(project_id, branch, completed_at)"


class ScanRunsStore:
    """Журнал прогонов сканирования (edge, shown_findings.db)."""

    def __init__(self, db: Database, project_id: str) -> None:
        self.db = db
        self.project_id = project_id

    def init_schema(self) -> None:
        columns = {r["name"] for r in self.db._fetchall("PRAGMA table_info(scan_runs)")}
        if columns and "synced_at" not in columns:
            # Схема изменилась — пересоздаём (No-migration, AGENTS.md).
            self.db._execute_ddl("DROP TABLE scan_runs")
        self.db._execute_ddl(_SCHEMA)
        self.db._execute_ddl(_INDEX)

    async def create_run(
        self,
        scan_run_id: str,
        *,
        branch: str,
        commit_sha: str,
        scope: str,
        llm_model: str | None = None,
        llm_backend: str | None = None,
        agent_version: str = "",
        mcp_version: str = "",
    ) -> None:
        """Фиксирует старт прогона (status=running)."""
        await self.db.execute(
            """
            INSERT INTO scan_runs (scan_run_id, project_id, branch, commit_sha, scope,
                                   started_at, status, llm_model, llm_backend,
                                   agent_version, mcp_version)
            VALUES (?, ?, ?, ?, ?, ?, 'running', ?, ?, ?, ?)
            """,
            (
                scan_run_id,
                self.project_id,
                branch,
                commit_sha,
                scope,
                _now(),
                llm_model,
                llm_backend,
                agent_version,
                mcp_version,
            ),
        )

    async def complete_run(
        self,
        scan_run_id: str,
        *,
        status: str,
        scanner_versions: dict[str, str],
        ruleset_hash: str,
        counters: dict[str, Any],
        verdict: str,
        verdict_reason: dict[str, Any],
        warnings: list[str],
    ) -> None:
        """Фиксирует завершение прогона с детерминированным verdict (ADR-0011 §3)."""
        await self.db.execute(
            """
            UPDATE scan_runs SET completed_at = ?, status = ?, scanner_versions_json = ?,
                   ruleset_hash = ?, counters_json = ?, verdict = ?, verdict_reason_json = ?,
                   warnings_json = ?
            WHERE scan_run_id = ? AND project_id = ?
            """,
            (
                _now(),
                status,
                json.dumps(scanner_versions, ensure_ascii=False, sort_keys=True),
                ruleset_hash,
                json.dumps(counters, ensure_ascii=False, sort_keys=True),
                verdict,
                json.dumps(verdict_reason, ensure_ascii=False, sort_keys=True),
                json.dumps(warnings, ensure_ascii=False),
                scan_run_id,
                self.project_id,
            ),
        )

    async def get(self, scan_run_id: str) -> dict[str, Any] | None:
        row = await self.db.fetchone(
            "SELECT * FROM scan_runs WHERE scan_run_id = ? AND project_id = ?",
            (scan_run_id, self.project_id),
        )
        return dict(row) if row else None

    async def list_completed(self, *, since: str | None = None) -> list[dict[str, Any]]:
        """Завершённые прогоны проекта (для sync export, RSS-6)."""
        sql = "SELECT * FROM scan_runs WHERE project_id = ? AND completed_at IS NOT NULL"
        params: list[Any] = [self.project_id]
        if since:
            sql += " AND completed_at > ?"
            params.append(since)
        sql += " ORDER BY completed_at"
        rows = await self.db.fetchall(sql, params)
        return [dict(r) for r in rows]

    async def latest_completed(self, *, branch: str | None = None) -> dict[str, Any] | None:
        """Последний завершённый прогон (для repo-status на edge/тестов)."""
        sql = "SELECT * FROM scan_runs WHERE project_id = ? AND completed_at IS NOT NULL"
        params: list[Any] = [self.project_id]
        if branch:
            sql += " AND branch = ?"
            params.append(branch)
        sql += " ORDER BY completed_at DESC LIMIT 1"
        row = await self.db.fetchone(sql, params)
        return dict(row) if row else None
