"""RBAC-3 (ADR-0025 §6): RLS user-ветка на PostgreSQL и parity с SQLite.

SQLite — application-layer enforcement через ``AuthStore.can_access``
(логика совпадает с ``app.current_can_access_project()``). PostgreSQL —
сама RLS-функция (user-ветка по project_memberships) + row-level проверки
под непривилегированной ролью. Fail-closed parity: без контекста → отказ /
0 строк на обоих backend'ах (ADR-0025 §6).
"""

from __future__ import annotations

import os

import psycopg
import pytest

from appsecgate_master.storage.stores.auth import AuthStore

# ---------------------------------------------------------------------------
# SQLite parity (application-layer enforcement, ADR-0025 §6)
# ---------------------------------------------------------------------------


async def test_sqlite_can_access_api_key_branch(master_db):
    """api_key-ветка: жёсткая привязка проекта; revoked → отказ."""
    auth = AuthStore(master_db)
    await auth.create_key(
        key_id="key_p1",
        raw_key="raw-p1",
        project_key="proj",
        user_id=None,
        scope="reader",
        label="ci:test",
        created_by="test",
    )
    assert await auth.can_access("api_key", "key_p1", "proj") is True
    assert await auth.can_access("api_key", "key_p1", "other") is False
    assert await auth.can_access("api_key", "key_unknown", "proj") is False
    await auth.revoke_key("key_p1", "2026-11-29T00:00:00Z")
    assert await auth.can_access("api_key", "key_p1", "proj") is False


async def test_sqlite_can_access_user_branch(master_db):
    """user-ветка: membership даёт доступ, без гранта — отказ (не 403)."""
    auth = AuthStore(master_db)
    user_id = await auth.create_user("par-dev")
    await auth.set_membership(user_id, "proj", "developer")
    assert await auth.can_access("user", str(user_id), "proj") is True
    assert await auth.can_access("user", str(user_id), "other") is False


async def test_sqlite_can_access_fail_closed(master_db):
    """Отсутствующий/битый контекст → False на обоих ветках (fail-closed)."""
    auth = AuthStore(master_db)
    assert await auth.can_access("", "", "proj") is False
    assert await auth.can_access("unknown", "x", "proj") is False
    assert await auth.can_access("user", "not-an-int", "proj") is False
    assert await auth.can_access("user", "999999", "proj") is False


# ---------------------------------------------------------------------------
# PostgreSQL RLS (skip без DSN; row-level + function-level)
# ---------------------------------------------------------------------------

DSN = os.environ.get("APPSECGATE_TEST_POSTGRES_URL")

pytestmark_pg = pytest.mark.skipif(not DSN, reason="APPSECGATE_TEST_POSTGRES_URL is not set")


@pytest.fixture()
def pg_client(tmp_path):
    if not DSN:
        pytest.skip("APPSECGATE_TEST_POSTGRES_URL is not set")
    with psycopg.connect(DSN) as connection:
        connection.execute("DROP SCHEMA IF EXISTS app CASCADE")
        for table in ("aggregates", "events", "audit_log", "api_keys"):
            connection.execute(f"DROP TABLE IF EXISTS {table} CASCADE")
    from appsecgate_master.api import MasterSettings, create_app

    settings = MasterSettings(
        db_path=tmp_path / "unused.db",
        api_keys={"proj": "proj-key", "other": "other-key"},
        database_url=DSN,
    )
    from fastapi.testclient import TestClient

    with TestClient(create_app(settings)) as client:
        yield client


def _can_access(otype: str, oid: str, current: str, project: str) -> bool:
    with psycopg.connect(DSN) as connection:
        connection.execute("SELECT set_config('app.principal_type', %s, false)", (otype,))
        connection.execute("SELECT set_config('app.principal_id', %s, false)", (oid,))
        connection.execute("SELECT set_config('app.current_project', %s, false)", (current,))
        row = connection.execute(
            "SELECT app.current_can_access_project(%s) AS ok", (project,)
        ).fetchone()
        return bool(row[0])


@pytestmark_pg
def test_pg_function_api_key_branch(pg_client):
    assert _can_access("api_key", "", "proj", "proj") is True
    assert _can_access("api_key", "", "proj", "other") is False


@pytestmark_pg
async def test_pg_function_user_branch(pg_client):
    auth = pg_client.app.state.auth
    user_id = await auth.create_user("rls-dev")
    await auth.set_membership(user_id, "proj", "developer")
    assert _can_access("user", str(user_id), "proj", "proj") is True
    assert _can_access("user", str(user_id), "proj", "other") is False
    assert _can_access("user", "999999", "proj", "proj") is False


@pytestmark_pg
def test_pg_function_fail_closed_without_context(pg_client):
    assert _can_access("", "", "", "proj") is False
    assert _can_access("user", "not-a-number", "proj", "proj") is False


@pytestmark_pg
async def test_pg_rows_user_without_membership_empty_not_error(pg_client):
    """User без membership → 0 строк (RLS), не ошибка (ADR-0025 §8 RBAC-3)."""
    from api_helpers import PROJ_HEADERS, push
    from helpers import make_event

    assert push(pg_client, [make_event("discovered")], headers=PROJ_HEADERS).status_code == 200
    auth = pg_client.app.state.auth
    user_id = await auth.create_user("rls-dev2")
    await auth.set_membership(user_id, "other", "developer")
    db = pg_client.app.state.db
    from appsecgate_master.storage.postgres import set_principal

    set_principal("user", str(user_id), "other")
    rows = await db.fetchall("SELECT fp, project_key FROM events")
    assert [row["project_key"] for row in rows] == []
    # api_key-контекст proj видит строку — изоляция не сломана.
    set_principal("api_key", "", "proj")
    rows = await db.fetchall("SELECT project_key FROM events")
    assert [row["project_key"] for row in rows] == ["proj"]
