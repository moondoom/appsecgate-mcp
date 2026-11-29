"""AuditLogStore — append-only журнал приёма событий (ADR-0004 §5.4).

Строгая модель: только INSERT. UPDATE/DELETE запрещены и на уровне API
(методы не существуют), и на уровне БД (BEFORE UPDATE/DELETE-триггеры).
Строки: client_event_id, project_key, fp, event_type, outcome
(accepted | duplicate | rejected:<reason>), received_at.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from appsecgate_master.contracts.events import MasterEvent
from appsecgate_master.storage.db import Database

_AUDIT_DDL = """
CREATE TABLE IF NOT EXISTS audit_log (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    client_event_id TEXT NOT NULL,
    project_key     TEXT NOT NULL,
    fp              TEXT,
    event_type      TEXT NOT NULL,
    outcome         TEXT NOT NULL,   -- accepted|duplicate|rejected:<reason>
    received_at     TEXT NOT NULL    -- UTC ISO-8601
);
CREATE INDEX IF NOT EXISTS idx_audit_project_at ON audit_log (project_key, received_at);
CREATE TRIGGER IF NOT EXISTS trg_audit_append_only_update
BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS trg_audit_append_only_delete
BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
"""


class AuditLogStore:
    """Append-only ``audit_log``: запись каждого факта приёма события."""

    def __init__(self, db: Database) -> None:
        self.db = db

    async def init_schema(self) -> None:
        await self.db.execute_script(_AUDIT_DDL)

    async def record(self, event: MasterEvent, outcome: str, received_at: str) -> None:
        """Записать факт приёма (единственный способ записи в audit_log)."""
        await self.db.execute(
            "INSERT INTO audit_log (client_event_id, project_key, fp, event_type, outcome,"
            " received_at) VALUES (?, ?, ?, ?, ?, ?)",
            (
                event.client_event_id,
                event.project_key,
                event.fp,
                event.event_type.value,
                outcome,
                received_at,
            ),
        )

    async def record_tool(
        self, *, project_key: str, tool: str, sql_hash: str, result_count: int
    ) -> None:
        received_at = datetime.now(UTC).isoformat()
        await self.db.execute(
            "INSERT INTO audit_log (client_event_id, project_key, fp, event_type, outcome,"
            " received_at) VALUES (?, ?, ?, ?, ?, ?)",
            (
                str(uuid.uuid4()),
                project_key,
                tool,
                "mcp_tool_call",
                f"accepted:{sql_hash}:{result_count}",
                received_at,
            ),
        )

    async def has_event(self, client_event_id: str) -> bool:
        """Дедуп push-повторов agent action log (AG-9)."""
        row = await self.db.fetchone(
            "SELECT 1 FROM audit_log WHERE client_event_id = ? LIMIT 1", (client_event_id,)
        )
        return row is not None

    async def record_agent_action(
        self,
        *,
        project_key: str,
        client_event_id: str,
        tool: str,
        status: str,
        at: str,
    ) -> None:
        """Запись действия server-agent (AG-9, ADR-0009 §13): event_type=agent_action."""
        await self.db.execute(
            "INSERT INTO audit_log (client_event_id, project_key, fp, event_type, outcome,"
            " received_at) VALUES (?, ?, ?, ?, ?, ?)",
            (client_event_id, project_key, tool, "agent_action", status, at),
        )

    async def record_auth_event(
        self,
        *,
        project_key: str,
        key_id: str,
        event_type: str,
        outcome: str,
        at: str | None = None,
    ) -> None:
        """Аудит идентичностей (ADR-0012 §6.9.5, ADR-0025 §2.5, RBAC-2).

        ``event_type``: auth_key_issued | auth_key_revoked | auth_revoked |
        auth_expired. ``fp``-колонка несёт ``key_id`` (атрибуция actor'а).
        """
        received_at = at or datetime.now(UTC).isoformat()
        await self.db.execute(
            "INSERT INTO audit_log (client_event_id, project_key, fp, event_type, outcome,"
            " received_at) VALUES (?, ?, ?, ?, ?, ?)",
            (str(uuid.uuid4()), project_key, key_id, event_type, outcome, received_at),
        )

    async def list(
        self,
        *,
        project_key: str | None = None,
        since: str | None = None,
        limit: int = 1000,
    ) -> list[dict[str, str | int | None]]:
        """Строки журнала (новые первыми) с необязательными фильтрами."""
        clauses: list[str] = []
        params: list[object] = []
        if project_key is not None:
            clauses.append("project_key = ?")
            params.append(project_key)
        if since is not None:
            clauses.append("received_at >= ?")
            params.append(since)
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = await self.db.fetchall(
            f"SELECT id, client_event_id, project_key, fp, event_type, outcome, received_at"
            f" FROM audit_log{where} ORDER BY id DESC LIMIT ?",
            [*params, str(limit)],
        )
        return [dict(row) for row in rows]

    async def count(self) -> int:
        row = await self.db.fetchone("SELECT COUNT(*) AS n FROM audit_log")
        return int(row["n"]) if row else 0
