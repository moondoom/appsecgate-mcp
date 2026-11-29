"""ApprovalStore — материализованные approval_requests (ADR-0025 §4.1, RBAC-4).

Read-model поверх append-only ``events``: upsert при записи workflow-событий,
пересчёт детерминированным ``fold_approval`` (как aggregates для находок,
ADR-0006 §3.3 шаг 4). Не append-only — производный кэш, источник истины
остаётся events.
"""

from __future__ import annotations

import json
import sqlite3

from appsecgate_master.aggregate.approvals import ApprovalState, fold_approval
from appsecgate_master.contracts.events import EventType, MasterEvent
from appsecgate_master.storage.db import Database

_APPROVALS_DDL = """
CREATE TABLE IF NOT EXISTS approval_requests (
    request_id    TEXT PRIMARY KEY,
    project_key   TEXT NOT NULL,
    kind          TEXT NOT NULL,
    state         TEXT NOT NULL,
    chain         TEXT NOT NULL DEFAULT '[]',
    step_index    INTEGER NOT NULL DEFAULT 0,
    fp            TEXT,
    scope         TEXT,
    branch        TEXT,
    diff_commit   TEXT,
    reason        TEXT,
    expires_at    TEXT,
    requester     TEXT,
    created_at    TEXT,
    resolver      TEXT,
    resolver_role TEXT,
    resolved_at   TEXT,
    comment       TEXT
);
CREATE INDEX IF NOT EXISTS idx_approval_requests_project ON approval_requests (project_key, state);
"""

_UPSERT_SQL = """
INSERT OR REPLACE INTO approval_requests (
    request_id, project_key, kind, state, chain, step_index, fp, scope,
    branch, diff_commit, reason, expires_at, requester, created_at,
    resolver, resolver_role, resolved_at, comment
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
"""

_APPROVAL_TYPES = tuple(t.value for t in EventType.approval_types())


class ApprovalStore:
    """Read-model approval_requests; источник истины — таблица ``events``."""

    def __init__(self, db: Database) -> None:
        self.db = db

    async def init_schema(self) -> None:
        await self.db.execute_script(_APPROVALS_DDL)

    async def rebuild_request(self, project_key: str, request_id: str) -> ApprovalState | None:
        """Пересчитать один запрос из events и upsert-нуть read-model."""
        events = await self._events_for_request(project_key, request_id)
        state = fold_approval(events, project_key=project_key, request_id=request_id)
        if state is None:
            return None
        await self.db.execute(_UPSERT_SQL, _state_to_params(state))
        return state

    async def get(self, project_key: str, request_id: str) -> ApprovalState | None:
        row = await self.db.fetchone(
            "SELECT * FROM approval_requests WHERE project_key = ? AND request_id = ?",
            (project_key, request_id),
        )
        return _row_to_state(row) if row is not None else None

    async def list(
        self,
        project_key: str,
        *,
        state: str | None = None,
        kind: str | None = None,
    ) -> list[ApprovalState]:
        rows = await self.db.fetchall(
            "SELECT * FROM approval_requests WHERE project_key = ?"
            " AND (? IS NULL OR state = ?)"
            " AND (? IS NULL OR kind = ?)"
            " ORDER BY created_at DESC, request_id",
            (project_key, state, state, kind, kind),
        )
        return [_row_to_state(row) for row in rows]

    async def _events_for_request(self, project_key: str, request_id: str) -> list[MasterEvent]:
        rows = await self.db.fetchall(
            "SELECT client_event_id, event_id, payload FROM events"
            " WHERE project_key = ? AND request_id = ?"
            " AND event_type IN (?, ?, ?, ?)",
            (project_key, request_id, *_APPROVAL_TYPES),
        )
        return [_parse_event(row) for row in rows]


def _state_to_params(state: ApprovalState) -> tuple[object, ...]:
    return (
        state.request_id,
        state.project_key,
        state.kind,
        state.state,
        json.dumps(state.chain),
        state.step_index,
        state.fp,
        state.scope,
        state.branch,
        state.commit,
        state.reason,
        state.expires_at,
        state.requester,
        state.created_at,
        state.resolver,
        state.resolver_role,
        state.resolved_at,
        state.comment,
    )


def _row_to_state(row: sqlite3.Row) -> ApprovalState:
    return ApprovalState(
        project_key=str(row["project_key"]),
        request_id=str(row["request_id"]),
        kind=str(row["kind"]),
        state=str(row["state"]),
        chain=list(json.loads(str(row["chain"]))),
        step_index=int(row["step_index"]),
        fp=row["fp"],
        scope=row["scope"],
        branch=row["branch"],
        commit=row["diff_commit"],
        reason=row["reason"],
        expires_at=row["expires_at"],
        requester=row["requester"],
        created_at=row["created_at"],
        resolver=row["resolver"],
        resolver_role=row["resolver_role"],
        resolved_at=row["resolved_at"],
        comment=row["comment"],
    )


def _parse_event(row: sqlite3.Row) -> MasterEvent:
    """Собрать MasterEvent из payload + event_id из таблицы (если есть)."""
    event = MasterEvent.model_validate_json(str(row["payload"]))
    stored_id = row["event_id"]
    if stored_id is not None and event.event_id != stored_id:
        event = event.model_copy(update={"event_id": stored_id})
    return event
