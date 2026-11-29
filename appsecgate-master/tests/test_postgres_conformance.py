"""PostgreSQL release conformance (MASTER-PG-01, ADR-0012/ADR-0025).

Сквозные RBAC/approval сценарии на реальном PostgreSQL 16 backend:
legacy vs user-bound ключи, membership isolation (RLS), revocation/expiry,
approval flow end-to-end, deny-by-default, concurrent idempotency, audit.
Запуск: make -C appsecgate-master test-postgres-conformance.
"""

from __future__ import annotations

import concurrent.futures
import os
from datetime import UTC, datetime, timedelta

import psycopg
import pytest
from api_helpers import OTHER_HEADERS, PROJ_HEADERS, push
from fastapi.testclient import TestClient
from helpers import make_event

from appsecgate_master.api import MasterSettings, create_app

DSN = os.environ.get("APPSECGATE_TEST_POSTGRES_URL")

pytestmark = pytest.mark.skipif(not DSN, reason="APPSECGATE_TEST_POSTGRES_URL is not set")

_FUTURE = (datetime.now(UTC) + timedelta(days=7)).isoformat()
_PAST = (datetime.now(UTC) - timedelta(days=1)).isoformat()


@pytest.fixture()
def pg_client(tmp_path):
    with psycopg.connect(DSN) as connection:
        connection.execute("DROP SCHEMA IF EXISTS app CASCADE")
        for table in ("aggregates", "events", "audit_log", "api_keys"):
            connection.execute(f"DROP TABLE IF EXISTS {table} CASCADE")
    settings = MasterSettings(
        db_path=tmp_path / "unused.db",
        api_keys={"proj": "proj-key", "other": "other-key"},
        admin_keys=("admin-key",),
        database_url=DSN,
    )
    with TestClient(create_app(settings)) as client:
        yield client


async def _user_headers(client, username: str, memberships: dict[str, str]) -> dict[str, str]:
    auth = client.app.state.auth
    user_id = await auth.create_user(username)
    for project, role in memberships.items():
        await auth.set_membership(user_id, project, role)
    raw = client.post(
        "/v1/keys", headers=PROJ_HEADERS, json={"label": username, "user_id": user_id}
    )
    assert raw.status_code == 200
    return {"Authorization": f"Bearer {raw.json()['key']}"}


async def _audit_rows(client, event_type: str) -> list[dict]:
    rows = await client.app.state.db.fetchall(
        "SELECT event_type, outcome, fp FROM audit_log WHERE event_type = ?", (event_type,)
    )
    return [dict(row) for row in rows]


# ---------------------------------------------------------------------------
# Legacy vs user-bound ключи + deny-by-default (RBAC-1/2 на PG)
# ---------------------------------------------------------------------------


async def test_pg_legacy_key_full_access_user_bound_denied_by_default(pg_client):
    """Legacy admin-ключ работает; user-bound без membership → 403 на PG."""
    assert push(pg_client, [make_event("discovered")]).status_code == 200
    findings = pg_client.get("/v1/findings", params={"project": "proj"}, headers=PROJ_HEADERS)
    assert findings.status_code == 200

    outsider = await _user_headers(pg_client, "pg-outsider", {"other": "developer"})
    denied = pg_client.get("/v1/findings", params={"project": "proj"}, headers=outsider)
    assert denied.status_code == 403

    member = await _user_headers(pg_client, "pg-member", {"proj": "developer"})
    assert (
        pg_client.get("/v1/findings", params={"project": "proj"}, headers=member).status_code == 200
    )
    # developer: metrics:view:team отсутствует (deny-by-default по permission).
    assert (
        pg_client.get(
            "/v1/projects/proj/trends", params={"metric": "total"}, headers=member
        ).status_code
        == 403
    )
    # Сервисное право event:ingest у user-bound ключа отсутствует.
    assert push(pg_client, [make_event("discovered")], headers=member).status_code == 403


async def test_pg_service_reader_scope_enforced(pg_client):
    """Записанный scope reader на PG: читает, но не инжестит (§2.4)."""
    created = pg_client.post(
        "/v1/keys",
        headers=PROJ_HEADERS,
        json={
            "label": "ci:reader",
            "project_key": "proj",
            "scope": "reader",
            "expires_at": _FUTURE,
        },
    )
    assert created.status_code == 200
    headers = {"Authorization": f"Bearer {created.json()['key']}"}
    assert (
        pg_client.get("/v1/findings", params={"project": "proj"}, headers=headers).status_code
        == 200
    )
    denied = push(pg_client, [make_event("discovered")], headers=headers)
    assert denied.status_code == 403
    assert denied.json()["detail"] == "permission denied: event:ingest"


# ---------------------------------------------------------------------------
# Membership isolation на уровне строк (RLS, RBAC-3)
# ---------------------------------------------------------------------------


async def test_pg_membership_isolation_row_level(pg_client):
    """User с membership только в other не видит строки proj (RLS, не 500)."""
    assert push(pg_client, [make_event("discovered")]).status_code == 200
    auth = pg_client.app.state.auth
    user_id = await auth.create_user("pg-rls-user")
    await auth.set_membership(user_id, "other", "developer")

    from appsecgate_master.storage.postgres import set_principal

    set_principal("user", str(user_id), "other")
    rows = await pg_client.app.state.db.fetchall("SELECT project_key FROM events")
    assert rows == []
    set_principal("api_key", "", "proj")
    rows = await pg_client.app.state.db.fetchall("SELECT project_key FROM events")
    assert [row["project_key"] for row in rows] == ["proj"]

    # HTTP-уровень: cross-project чтение запрещено.
    headers = {"Authorization": f"Bearer {PROJ_HEADERS['Authorization'].removeprefix('Bearer ')}"}
    assert (
        pg_client.get("/v1/findings", params={"project": "other"}, headers=headers).status_code
        == 403
    )
    assert (
        pg_client.get("/v1/findings", params={"project": "other"}, headers=OTHER_HEADERS).json()[
            "findings"
        ]
        == []
    )


# ---------------------------------------------------------------------------
# Revocation / expiry + audit (RBAC-2 на PG)
# ---------------------------------------------------------------------------


async def test_pg_revoke_and_expire_keys_fail_closed_with_audit(pg_client):
    """Revoked/expired ключи → 401 + audit на PostgreSQL (§2.5)."""
    created = pg_client.post(
        "/v1/keys",
        headers=PROJ_HEADERS,
        json={
            "label": "ci:revoke-me",
            "project_key": "proj",
            "scope": "reader",
            "expires_at": _FUTURE,
        },
    ).json()
    key_id, raw_key = created["record"]["key_id"], created["key"]
    revoked = pg_client.post(f"/v1/keys/{key_id}/revoke", headers=PROJ_HEADERS)
    assert revoked.status_code == 200
    assert pg_client.post(f"/v1/keys/{key_id}/revoke", headers=PROJ_HEADERS).status_code == 409
    headers = {"Authorization": f"Bearer {raw_key}"}
    assert (
        pg_client.get("/v1/findings", params={"project": "proj"}, headers=headers).status_code
        == 401
    )

    auth = pg_client.app.state.auth
    await auth.create_key(
        key_id="pg_key_expired",
        raw_key="pg-expired-raw",
        project_key="proj",
        user_id=None,
        scope="reader",
        label="ci:expired",
        created_by="test",
        expires_at=_PAST,
    )
    expired_headers = {"Authorization": "Bearer pg-expired-raw"}
    assert (
        pg_client.get(
            "/v1/findings", params={"project": "proj"}, headers=expired_headers
        ).status_code
        == 401
    )

    assert await _audit_rows(pg_client, "auth_revoked")
    assert await _audit_rows(pg_client, "auth_expired")
    issued = await _audit_rows(pg_client, "auth_key_issued")
    assert any(row["fp"] == key_id for row in issued)


# ---------------------------------------------------------------------------
# Approval flow end-to-end (RBAC-4 на PG)
# ---------------------------------------------------------------------------


async def test_pg_approval_flow_single_and_two_step(pg_client):
    """PENDING→APPROVED + двухшаговая цепочка + lifecycle-эффект на PG."""
    developer = await _user_headers(pg_client, "pg-dev", {"proj": "developer"})
    maintainer = await _user_headers(pg_client, "pg-maint", {"proj": "maintainer"})
    appsec = await _user_headers(pg_client, "pg-sec", {"proj": "appsec"})

    created = pg_client.post(
        "/v1/approvals",
        params={"project": "proj"},
        headers=developer,
        json={"kind": "suppression", "fp": "pg-fp1", "scope": "ci"},
    )
    assert created.status_code == 200
    request_id = created.json()["request"]["request_id"]
    approved = pg_client.post(
        f"/v1/approvals/{request_id}/approve", headers=maintainer, json={"comment": "ok"}
    )
    assert approved.json()["request"]["state"] == "APPROVED"
    state = await pg_client.app.state.aggregates.get_state("proj", "pg-fp1")
    assert state.status == "SUPPRESSED"

    # Двухшаговая global-цепочка: appsec не перепрыгивает maintainer.
    two = pg_client.post(
        "/v1/approvals",
        params={"project": "proj"},
        headers=developer,
        json={"kind": "suppression", "fp": "pg-fp2", "scope": "global"},
    ).json()["request"]["request_id"]
    assert (
        pg_client.post(f"/v1/approvals/{two}/approve", headers=appsec, json={}).status_code == 403
    )
    first = pg_client.post(f"/v1/approvals/{two}/approve", headers=maintainer, json={})
    assert first.json()["request"]["current_step"] == "appsec"
    final = pg_client.post(f"/v1/approvals/{two}/approve", headers=appsec, json={})
    assert final.json()["request"]["state"] == "APPROVED"
    state = await pg_client.app.state.aggregates.get_state("proj", "pg-fp2")
    assert state.status == "SUPPRESSED"


async def test_pg_approval_deny_by_default_and_service_key(pg_client):
    """auditor не создаёт suppression; service-ключ никогда не аппрувит (§2.4)."""
    developer = await _user_headers(pg_client, "pg-dev2", {"proj": "developer"})
    maintainer = await _user_headers(pg_client, "pg-maint2", {"proj": "maintainer"})
    auditor = await _user_headers(pg_client, "pg-aud", {"proj": "auditor"})

    denied = pg_client.post(
        "/v1/approvals",
        params={"project": "proj"},
        headers=auditor,
        json={"kind": "risk_accept", "fp": "pg-fp3"},
    )
    assert denied.status_code == 403

    writer = pg_client.post(
        "/v1/keys",
        headers=PROJ_HEADERS,
        json={
            "label": "ci:writer",
            "project_key": "proj",
            "scope": "writer",
            "expires_at": _FUTURE,
        },
    ).json()["key"]
    request_id = pg_client.post(
        "/v1/approvals",
        params={"project": "proj"},
        headers=developer,
        json={"kind": "suppression", "fp": "pg-fp4", "scope": "ci"},
    ).json()["request"]["request_id"]
    service = {"Authorization": f"Bearer {writer}"}
    assert (
        pg_client.post(f"/v1/approvals/{request_id}/approve", headers=service, json={}).status_code
        == 403
    )
    approved = pg_client.post(f"/v1/approvals/{request_id}/approve", headers=maintainer, json={})
    assert approved.json()["request"]["state"] == "APPROVED"
    # Terminal state: повторный аппрув → 409.
    assert (
        pg_client.post(
            f"/v1/approvals/{request_id}/approve", headers=maintainer, json={}
        ).status_code
        == 409
    )


async def test_pg_approval_concurrent_create_idempotency(pg_client):
    """Concurrent create с одним client_event_id: ровно один accepted на PG."""
    developer = await _user_headers(pg_client, "pg-dev3", {"proj": "developer"})
    payload = {
        "kind": "suppression",
        "fp": "pg-fp5",
        "scope": "ci",
        "client_event_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
    }

    def _create(_):
        return pg_client.post(
            "/v1/approvals", params={"project": "proj"}, headers=developer, json=payload
        )

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        responses = list(pool.map(_create, range(8)))
    outcomes = [response.json()["outcome"] for response in responses]
    assert outcomes.count("accepted") == 1
    assert outcomes.count("duplicate") == 7
    request_ids = {response.json()["request"]["request_id"] for response in responses}
    assert len(request_ids) == 1


# ---------------------------------------------------------------------------
# Audit читается через API на PG
# ---------------------------------------------------------------------------


async def test_pg_audit_endpoint_returns_entries(pg_client):
    """Audit-лог PG доступен через /v1/audit с admin-ключом."""
    assert push(pg_client, [make_event("discovered")]).status_code == 200
    pg_client.post(
        "/v1/audit",
        headers=PROJ_HEADERS,
        json={
            "entries": [
                {
                    "client_event_id": "pg-audit-e1",
                    "tool": "scan_file",
                    "status": "ok",
                    "at": "2026-11-29T00:00:00Z",
                }
            ]
        },
    )
    response = pg_client.get("/v1/audit", params={"project": "proj"}, headers=PROJ_HEADERS)
    assert response.status_code == 200
    actions = [row for row in response.json()["audit"] if row["event_type"] == "agent_action"]
    assert any(row["fp"] == "scan_file" and row["outcome"] == "ok" for row in actions)
