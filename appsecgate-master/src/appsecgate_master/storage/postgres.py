from __future__ import annotations

import asyncio
import hashlib
import re
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from contextvars import ContextVar
from typing import Any

import psycopg
from psycopg.rows import dict_row

_PROJECT: ContextVar[str] = ContextVar("appsecgate_master_project", default="")
_PRINCIPAL_TYPE: ContextVar[str] = ContextVar("appsecgate_master_principal_type", default="")
_PRINCIPAL_ID: ContextVar[str] = ContextVar("appsecgate_master_principal_id", default="")
_TX_CONNECTION: ContextVar[Any] = ContextVar("appsecgate_master_pg_connection", default=None)


def set_project(project_key: str) -> None:
    """Сервисный контекст (api_key): проект жёстко привязан к ключу."""
    set_principal("api_key", "", project_key)


def set_principal(principal_type: str, principal_id: str, project_key: str) -> None:
    """Principal-контекст для RLS (ADR-0012 §6.9.3, ADR-0025 §6, RBAC-3).

    Выставляется на запрос: ``api_key`` (project-bound ключ) или ``user``
    (user-bound ключ, user_id из memberships). RLS-функция
    ``app.current_can_access_project()`` резолвит ветку по типу.
    """
    _PRINCIPAL_TYPE.set(principal_type)
    _PRINCIPAL_ID.set(principal_id)
    _PROJECT.set(project_key)


def _sql(statement: str) -> str:
    statement = statement.replace("?", "%s").replace("%s IS NULL", "%s::text IS NULL")
    if re.search(r"INSERT INTO events \(", statement):
        return statement + " ON CONFLICT (client_event_id) DO NOTHING"
    match = re.search(r"INSERT OR REPLACE INTO (\w+) \(([^)]+)\)(.*)", statement, re.DOTALL)
    if match:
        table, raw_columns, suffix = match.groups()
        columns = [item.strip() for item in raw_columns.split(",")]
        conflicts = {
            "schema_meta": "key",
            "cve_records": "cve_id",
            "cve_affected_ranges": "cve_id, ecosystem, package",
            # ADR-0011 (RSS-4): scan_run observability + pattern library.
            "scan_runs": "scan_run_id",
            "triage_summaries": "scan_run_id",
            "project_summaries": "scan_run_id",
            "assessment_summaries": "scan_run_id, pattern_id",
            "pattern_library": "pattern_id",
            "pattern_promotion_candidates": "candidate_id",
            # ADR-0025 (RBAC-2): identity tables.
            "roles": "name",
            "project_memberships": "user_id, project_key",
            # ADR-0025 (RBAC-4): approval read-model.
            "approval_requests": "request_id",
        }
        conflict = conflicts.get(table, "project_key, fp")
        assignments = ", ".join(f"{column}=EXCLUDED.{column}" for column in columns)
        return (
            f"INSERT INTO {table} ({raw_columns}){suffix} "
            f"ON CONFLICT ({conflict}) DO UPDATE SET {assignments}"
        )
    return statement


def _ddl(statement: str) -> str:
    statement = re.sub(r"CREATE TRIGGER.*?END;", "", statement, flags=re.DOTALL)
    return statement.replace(
        "INTEGER PRIMARY KEY AUTOINCREMENT",
        "BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY",
    )


class PostgresDatabase:
    def __init__(self, dsn: str, *, app_role: str | None = None) -> None:
        if app_role is not None and not re.fullmatch(r"[a-z_][a-z0-9_]*", app_role):
            raise ValueError(f"invalid app role name: {app_role!r}")
        self.dsn = dsn
        # Непривилегированная роль для project-scoped запросов: под ней
        # реально применяется RLS (владелец/суперпользователь RLS обходят —
        # найдено PG-валидацией 2026-11-28). Пусто — SET ROLE не выполняется.
        self.app_role = app_role
        self.is_postgres = True

    def _connect(self) -> Any:
        connection = psycopg.connect(self.dsn, row_factory=dict_row)
        project = _PROJECT.get()
        connection.execute("SELECT set_config('app.current_project', %s, false)", (project,))
        connection.execute(
            "SELECT set_config('app.principal_type', %s, false)", (_PRINCIPAL_TYPE.get(),)
        )
        connection.execute(
            "SELECT set_config('app.principal_id', %s, false)", (_PRINCIPAL_ID.get(),)
        )
        if self.app_role and project:
            # Только project-scoped запросы: init/auth/admin идут под владельцем.
            connection.execute(f"SET ROLE {self.app_role}")
        return connection

    def close(self) -> None:
        return

    def _write(self, statement: str, params: Sequence[Any]) -> int:
        query = _sql(statement)
        transaction = _TX_CONNECTION.get()
        if transaction is not None:
            cursor = transaction.execute(query, params)
            return cursor.rowcount
        with self._connect() as connection:
            cursor = connection.execute(query, params)
            return cursor.rowcount

    def _fetchone(self, statement: str, params: Sequence[Any]) -> dict[str, Any] | None:
        connection = _TX_CONNECTION.get()
        if connection is not None:
            return connection.execute(_sql(statement), params).fetchone()
        with self._connect() as connection:
            return connection.execute(_sql(statement), params).fetchone()

    def _fetchall(self, statement: str, params: Sequence[Any]) -> list[dict[str, Any]]:
        connection = _TX_CONNECTION.get()
        if connection is not None:
            return list(connection.execute(_sql(statement), params).fetchall())
        with self._connect() as connection:
            return list(connection.execute(_sql(statement), params).fetchall())

    def _execute_script(self, statement: str) -> None:
        with self._connect() as connection:
            connection.execute(_ddl(statement))

    async def execute(self, statement: str, params: Sequence[Any] = ()) -> None:
        await asyncio.to_thread(self._write, statement, params)

    async def execute_rowcount(self, statement: str, params: Sequence[Any] = ()) -> int:
        return await asyncio.to_thread(self._write, statement, params)

    async def execute_many(self, statement: str, params_list: Sequence[Sequence[Any]]) -> None:
        query = _sql(statement)

        def run() -> None:
            connection = _TX_CONNECTION.get()
            if connection is not None:
                connection.cursor().executemany(query, params_list)
                return
            with self._connect() as owned:
                owned.cursor().executemany(query, params_list)

        await asyncio.to_thread(run)

    async def execute_script(self, statement: str) -> None:
        await asyncio.to_thread(self._execute_script, statement)

    async def fetchone(self, statement: str, params: Sequence[Any] = ()) -> dict[str, Any] | None:
        return await asyncio.to_thread(self._fetchone, statement, params)

    async def fetchall(self, statement: str, params: Sequence[Any] = ()) -> list[dict[str, Any]]:
        return await asyncio.to_thread(self._fetchall, statement, params)

    @asynccontextmanager
    async def transaction(self) -> AsyncIterator[None]:
        if _TX_CONNECTION.get() is not None:
            yield
            return
        connection = await asyncio.to_thread(self._connect)
        token = _TX_CONNECTION.set(connection)
        try:
            yield
        except BaseException:
            await asyncio.to_thread(connection.rollback)
            raise
        else:
            await asyncio.to_thread(connection.commit)
        finally:
            _TX_CONNECTION.reset(token)
            await asyncio.to_thread(connection.close)

    async def authenticate_key(self, api_key: str) -> str | None:
        """Legacy-lookup (project_key); полная запись — через AuthStore (RBAC-2)."""
        digest = hashlib.sha256(api_key.encode()).hexdigest()
        row = await self.fetchone(
            "SELECT project_key FROM api_keys WHERE key_hash = %s AND revoked_at IS NULL",
            (digest,),
        )
        return str(row["project_key"]) if row else None

    async def init_security(self, api_keys: dict[str, str]) -> None:
        await self.execute_script(
            """
            CREATE TABLE IF NOT EXISTS schema_meta (
                key TEXT PRIMARY KEY, value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS api_keys (
                key_id TEXT PRIMARY KEY,
                key_hash TEXT UNIQUE NOT NULL,
                project_key TEXT,
                user_id BIGINT,
                scope TEXT,
                label TEXT NOT NULL,
                created_by TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT,
                revoked_at TEXT,
                scan_run_id TEXT
            );
            CREATE TABLE IF NOT EXISTS users (
                id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS roles (name TEXT PRIMARY KEY);
            CREATE TABLE IF NOT EXISTS project_memberships (
                user_id BIGINT, project_key TEXT, role_name TEXT,
                UNIQUE (user_id, project_key)
            );
            CREATE TABLE IF NOT EXISTS sessions (
                id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY
            );
            """
        )
        from appsecgate_master.storage.stores.auth import hash_key

        for project, api_key in api_keys.items():
            # Legacy config-ключи Phase 2: scope отсутствует → LEGACY_DEFAULT_SCOPE
            # (ADR-0025 §2.4, goal G4 — поведение не меняется).
            await self.execute(
                "INSERT INTO api_keys (key_id, key_hash, project_key, label, created_by,"
                " created_at) VALUES (%s, %s, %s, %s, %s, %s)"
                " ON CONFLICT (key_id) DO NOTHING",
                (
                    f"legacy:{project}",
                    hash_key(api_key),
                    project,
                    "legacy-config",
                    "system",
                    "1970-01-01T00:00:00Z",
                ),
            )
        await self.execute_script(
            """
            CREATE OR REPLACE FUNCTION reject_mutation() RETURNS trigger AS $$
            BEGIN RAISE EXCEPTION 'append-only table'; END;
            $$ LANGUAGE plpgsql;
            """
        )
        for table in ("events", "audit_log"):
            await self.execute_script(
                f"""
                DROP TRIGGER IF EXISTS {table}_append_update ON {table};
                CREATE TRIGGER {table}_append_update BEFORE UPDATE ON {table}
                FOR EACH ROW EXECUTE FUNCTION reject_mutation();
                DROP TRIGGER IF EXISTS {table}_append_delete ON {table};
                CREATE TRIGGER {table}_append_delete BEFORE DELETE ON {table}
                FOR EACH ROW EXECUTE FUNCTION reject_mutation();
                """
            )
        # RLS project-isolation (ADR-0012 §6.9.3). Principal-агностичная
        # функция: ветка api_key — жёсткая привязка проекта; ветка user —
        # membership (активируется в Phase 3, ADR-0025 §6, RBAC-3).
        # Fail-closed: без контекста — 0 строк. Политики не меняются.
        await self.execute_script(
            """
            CREATE SCHEMA IF NOT EXISTS app;
            CREATE OR REPLACE FUNCTION app.current_can_access_project(p_project_key TEXT)
            RETURNS BOOLEAN
            LANGUAGE plpgsql STABLE
            AS $func$
            DECLARE
                v_type TEXT := current_setting('app.principal_type', true);
                v_id   TEXT := current_setting('app.principal_id', true);
                v_proj TEXT := current_setting('app.current_project', true);
            BEGIN
                IF v_type = 'api_key' THEN
                    RETURN p_project_key = v_proj AND v_proj IS NOT NULL;
                END IF;
                IF v_type = 'user' AND v_id IS NOT NULL THEN
                    RETURN EXISTS (
                        SELECT 1 FROM project_memberships
                        WHERE user_id = v_id::bigint AND project_key = p_project_key
                    );
                END IF;
                RETURN FALSE;
            EXCEPTION WHEN OTHERS THEN
                RETURN FALSE;  -- fail-closed: невалидный principal_id
            END;
            $func$;
            """
        )
        # Глобальные справочные таблицы (pattern_library,
        # pattern_promotion_candidates, cve_*) — без RLS: project_key у них
        # нет, записи — только через admin API (ADR-0011 §10).
        for table in (
            "events",
            "audit_log",
            "aggregates",
            "approval_requests",
            "scan_runs",
            "triage_summaries",
            "project_summaries",
            "assessment_summaries",
        ):
            await self.execute_script(
                f"""
                ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;
                ALTER TABLE {table} FORCE ROW LEVEL SECURITY;
                DROP POLICY IF EXISTS project_isolation ON {table};
                CREATE POLICY project_isolation ON {table}
                USING (app.current_can_access_project(project_key))
                WITH CHECK (app.current_can_access_project(project_key));
                """
            )
        if self.app_role:
            # Роль без логина для SET ROLE на project-scoped соединениях:
            # под владельцем/суперпользователем RLS не применяется.
            await self.execute_script(
                f"""
                DO $$
                BEGIN
                    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{self.app_role}') THEN
                        CREATE ROLE {self.app_role} NOLOGIN;
                    END IF;
                END
                $$;
                GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public
                    TO {self.app_role};
                ALTER DEFAULT PRIVILEGES IN SCHEMA public
                    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {self.app_role};
                """
            )


async def init_postgres(dsn: str) -> PostgresDatabase:
    import os

    # Роль для SET ROLE на project-scoped запросах (RLS enforcement);
    # пустая строка в env отключает (например, для отладки).
    app_role = os.environ.get("APPSECGATE_MASTER_DB_APP_ROLE", "appsecgate_app") or None
    return PostgresDatabase(dsn, app_role=app_role)
