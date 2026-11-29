"""AuthStore — api_keys, users, roles, project_memberships (ADR-0025 §2, RBAC-2).

Единственное место, где хранятся идентичности master: сервисные ключи
(project-bound, legacy scope reader/writer/admin), user-bound ключи
(workstation agents, §2.5b) и членства пользователей в проектах.

``api_keys`` — НЕ append-only (revocation — осознанный UPDATE ``revoked_at``,
в отличие от events/audit_log). Raw-ключи не хранятся: только sha256.
"""

from __future__ import annotations

import hashlib
import secrets
import uuid
from datetime import UTC, datetime

from appsecgate_master.storage.db import Database

_AUTH_DDL = """
CREATE TABLE IF NOT EXISTS users (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    username   TEXT UNIQUE NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS roles (
    name TEXT PRIMARY KEY
);
CREATE TABLE IF NOT EXISTS project_memberships (
    user_id      INTEGER NOT NULL,
    project_key  TEXT NOT NULL,
    role_name    TEXT NOT NULL,
    UNIQUE (user_id, project_key)
);
CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT
);
CREATE TABLE IF NOT EXISTS api_keys (
    key_id      TEXT PRIMARY KEY,
    key_hash    TEXT UNIQUE NOT NULL,
    project_key TEXT,                -- NULL для user-bound ключей (§2.5b)
    user_id     INTEGER,             -- NULL для service ключей
    scope       TEXT,                -- NULL → legacy default (ADR-0025 §2.4)
    label       TEXT NOT NULL,
    created_by  TEXT NOT NULL,       -- actor создателя (атрибуция, §2.5)
    created_at  TEXT NOT NULL,
    expires_at  TEXT,
    revoked_at  TEXT,
    scan_run_id TEXT                 -- optional per-run attribution (§2.5a)
);
CREATE INDEX IF NOT EXISTS idx_api_keys_hash ON api_keys (key_hash);
CREATE INDEX IF NOT EXISTS idx_api_keys_project ON api_keys (project_key)
    WHERE revoked_at IS NULL;
"""

_ROLE_NAMES = ("developer", "maintainer", "appsec", "auditor", "admin")


def hash_key(raw_key: str) -> str:
    """sha256(raw_key) — lookup как в ADR-0012 §6.9.2."""
    return hashlib.sha256(raw_key.encode()).hexdigest()


def new_key_id() -> str:
    return f"key_{uuid.uuid4().hex[:12]}"


def generate_raw_key() -> str:
    """Случайный ключ, возвращается клиенту один раз при создании."""
    return secrets.token_urlsafe(32)


def utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


class AuthStore:
    """Идентичности master: ключи, пользователи, членства (RBAC-2)."""

    def __init__(self, db: Database) -> None:
        self.db = db

    async def init_schema(self) -> None:
        await self.db.execute_script(_AUTH_DDL)
        await self.db.execute_many(
            "INSERT OR REPLACE INTO roles (name) VALUES (?)",
            [(name,) for name in _ROLE_NAMES],
        )

    # ------------------------------------------------------------------
    # users / memberships
    # ------------------------------------------------------------------
    async def create_user(self, username: str) -> int:
        """Создать пользователя; возвращает id. Дубликат username → ValueError."""
        await self.db.execute(
            "INSERT INTO users (username, created_at) VALUES (?, ?)",
            (username, utc_now_iso()),
        )
        row = await self.db.fetchone("SELECT id FROM users WHERE username = ?", (username,))
        assert row is not None
        return int(row["id"])

    async def get_user(self, user_id: int) -> dict[str, object] | None:
        row = await self.db.fetchone(
            "SELECT id, username, created_at FROM users WHERE id = ?", (user_id,)
        )
        return dict(row) if row is not None else None

    async def set_membership(self, user_id: int, project_key: str, role_name: str) -> None:
        """Upsert гранта (project, role) пользователю (ADR-0025 §2.2)."""
        await self.db.execute(
            "INSERT OR REPLACE INTO project_memberships (user_id, project_key, role_name)"
            " VALUES (?, ?, ?)",
            (user_id, project_key, role_name),
        )

    async def memberships_for_user(self, user_id: int) -> dict[str, str]:
        """Членства пользователя: project_key → role_name."""
        rows = await self.db.fetchall(
            "SELECT project_key, role_name FROM project_memberships WHERE user_id = ?"
            " ORDER BY project_key",
            (user_id,),
        )
        return {str(row["project_key"]): str(row["role_name"]) for row in rows}

    async def can_access(self, principal_type: str, principal_id: str, project_key: str) -> bool:
        """RLS-эквивалент для SQLite (ADR-0025 §6, RBAC-3).

        Логика совпадает с ``app.current_can_access_project()`` на PostgreSQL:
        api_key — жёсткая привязка проекта к ключу; user — членство.
        Отсутствующий контекст → False (fail-closed).
        """
        if principal_type == "api_key":
            row = await self.db.fetchone(
                "SELECT project_key FROM api_keys WHERE key_id = ? AND revoked_at IS NULL",
                (principal_id,),
            )
            return row is not None and str(row["project_key"]) == project_key
        if principal_type == "user":
            try:
                user_id = int(principal_id)
            except ValueError:
                return False
            row = await self.db.fetchone(
                "SELECT 1 FROM project_memberships WHERE user_id = ? AND project_key = ? LIMIT 1",
                (user_id, project_key),
            )
            return row is not None
        return False

    # ------------------------------------------------------------------
    # api_keys
    # ------------------------------------------------------------------
    async def create_key(
        self,
        *,
        key_id: str,
        raw_key: str,
        project_key: str | None,
        user_id: int | None,
        scope: str | None,
        label: str,
        created_by: str,
        expires_at: str | None = None,
        scan_run_id: str | None = None,
    ) -> None:
        await self.db.execute(
            "INSERT INTO api_keys (key_id, key_hash, project_key, user_id, scope, label,"
            " created_by, created_at, expires_at, scan_run_id)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                key_id,
                hash_key(raw_key),
                project_key,
                user_id,
                scope,
                label,
                created_by,
                utc_now_iso(),
                expires_at,
                scan_run_id,
            ),
        )

    async def get_key(self, key_id: str) -> dict[str, object] | None:
        row = await self.db.fetchone("SELECT * FROM api_keys WHERE key_id = ?", (key_id,))
        return dict(row) if row is not None else None

    async def authenticate_key(self, raw_key: str) -> dict[str, object] | None:
        """Запись ключа по raw-ключу; None если не найден/revoked/expired.

        Fail-closed 401 на unknown/revoked/expired (ADR-0025 §2.5). Поле
        ``denial`` маркирует причину отказа для аудита (ADR-0012 §6.9.5).
        """
        row = await self.db.fetchone(
            "SELECT * FROM api_keys WHERE key_hash = ?", (hash_key(raw_key),)
        )
        if row is None:
            return None
        record = dict(row)
        if record["revoked_at"] is not None:
            return {**record, "denial": "revoked"}
        expires_at = record["expires_at"]
        if expires_at is not None and _parse_utc(str(expires_at)) <= datetime.now(UTC):
            return {**record, "denial": "expired"}
        return record

    async def revoke_key(self, key_id: str, revoked_at: str) -> bool:
        """Проставить revoked_at (осознанный UPDATE; api_keys не append-only)."""
        count = await self.db.execute_rowcount(
            "UPDATE api_keys SET revoked_at = ? WHERE key_id = ? AND revoked_at IS NULL",
            (revoked_at, key_id),
        )
        return count > 0

    async def list_keys(
        self,
        *,
        project_key: str | None = None,
        user_id: int | None = None,
    ) -> list[dict[str, object]]:
        """Редактированный список ключей (без key_hash), новые первыми."""
        clauses: list[str] = []
        params: list[object] = []
        if project_key is not None:
            clauses.append("project_key = ?")
            params.append(project_key)
        if user_id is not None:
            clauses.append("user_id = ?")
            params.append(user_id)
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = await self.db.fetchall(
            "SELECT key_id, project_key, user_id, scope, label, created_by, created_at,"
            f" expires_at, revoked_at, scan_run_id FROM api_keys{where}"
            " ORDER BY created_at DESC, key_id DESC",
            params,
        )
        return [dict(row) for row in rows]


def _parse_utc(value: str) -> datetime:
    normalized = f"{value[:-1]}+00:00" if value.endswith("Z") else value
    parsed = datetime.fromisoformat(normalized)
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed
