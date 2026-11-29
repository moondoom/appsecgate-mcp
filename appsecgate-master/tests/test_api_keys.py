"""RBAC-2 (ADR-0025 §2.2/§2.4/§2.5): идентичности и управление ключами.

Legacy scope→role mapping для записанных scope; user-bound ключи с
membership-грантами; admin-only key management (deny-by-default); scope
ceiling, ≤90-дневный cap, revocation; audit auth_key_issued/auth_key_revoked/
auth_revoked/auth_expired.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from api_helpers import PROJ_HEADERS, push
from helpers import make_event

from appsecgate_master.security import policy
from appsecgate_master.security.policy import Permission, Role

_FUTURE = (datetime.now(UTC) + timedelta(days=7)).isoformat()
_OVER_90_DAYS = (datetime.now(UTC) + timedelta(days=91)).isoformat()
_PAST = (datetime.now(UTC) - timedelta(days=1)).isoformat()


def _create_service_key(client, *, scope: str = "reader", project: str = "proj", **extra):
    payload = {
        "label": extra.pop("label", "ci:triage:test"),
        "project_key": project,
        "scope": scope,
        "expires_at": _FUTURE,
        **extra,
    }
    return client.post("/v1/keys", headers=PROJ_HEADERS, json=payload)


async def _create_user(client, username: str, memberships: dict[str, str]) -> int:
    auth = client.app.state.auth
    user_id = await auth.create_user(username)
    for project, role in memberships.items():
        await auth.set_membership(user_id, project, role)
    return user_id


async def _audit_rows(client, event_type: str) -> list[dict]:
    rows = await client.app.state.db.fetchall(
        "SELECT event_type, outcome, fp FROM audit_log WHERE event_type = ?", (event_type,)
    )
    return [dict(row) for row in rows]


# ---------------------------------------------------------------------------
# Key management endpoints (§2.5)
# ---------------------------------------------------------------------------


def test_create_service_key_and_authenticate_with_scope(master_client):
    """Записанный scope действует: reader читает, но не инжестит (§2.4)."""
    response = _create_service_key(master_client, scope="reader")
    assert response.status_code == 200
    body = response.json()
    raw_key = body["key"]
    record = body["record"]
    assert record["scope"] == "reader"
    assert record["project_key"] == "proj"
    assert record["user_id"] is None
    headers = {"Authorization": f"Bearer {raw_key}"}
    findings = master_client.get("/v1/findings", params={"project": "proj"}, headers=headers)
    assert findings.status_code == 200
    denied = push(master_client, [make_event("discovered")], headers=headers)
    assert denied.status_code == 403
    assert denied.json()["detail"] == "permission denied: event:ingest"


def test_writer_scope_can_ingest_events(master_client):
    """writer → developer + event:ingest (§2.4)."""
    raw_key = _create_service_key(master_client, scope="writer").json()["key"]
    headers = {"Authorization": f"Bearer {raw_key}"}
    assert push(master_client, [make_event("discovered")], headers=headers).status_code == 200


def test_admin_scope_keeps_key_management(master_client):
    """Записанный scope admin сохраняет key:manage (escape hatch §2.4)."""
    raw_key = _create_service_key(master_client, scope="admin").json()["key"]
    headers = {"Authorization": f"Bearer {raw_key}"}
    assert master_client.get("/v1/keys", headers=headers).status_code == 200


def test_service_key_requires_expires_at(master_client):
    response = master_client.post(
        "/v1/keys",
        headers=PROJ_HEADERS,
        json={"label": "ci:x", "project_key": "proj", "scope": "reader"},
    )
    assert response.status_code == 422


def test_service_key_lifetime_capped_at_90_days(master_client):
    response = _create_service_key(master_client, expires_at=_OVER_90_DAYS)
    assert response.status_code == 422
    assert "90" in response.json()["detail"]


def test_expires_at_must_be_in_the_future(master_client):
    response = _create_service_key(master_client, expires_at=_PAST)
    assert response.status_code == 422


def test_exactly_one_of_project_key_or_user_id(master_client):
    response = _create_service_key(master_client, user_id=1)
    assert response.status_code == 422
    response = master_client.post(
        "/v1/keys", headers=PROJ_HEADERS, json={"label": "x", "expires_at": _FUTURE}
    )
    assert response.status_code == 422


def test_label_is_mandatory(master_client):
    response = master_client.post(
        "/v1/keys",
        headers=PROJ_HEADERS,
        json={"project_key": "proj", "scope": "reader", "expires_at": _FUTURE},
    )
    assert response.status_code == 422


async def test_unknown_user_id_is_404(master_client):
    response = master_client.post(
        "/v1/keys", headers=PROJ_HEADERS, json={"label": "agent", "user_id": 999}
    )
    assert response.status_code == 404


def test_key_management_is_denied_for_non_admin(master_client):
    """Deny-by-default: reader-ключ не управляет ключами (403)."""
    raw_key = _create_service_key(master_client, scope="reader").json()["key"]
    headers = {"Authorization": f"Bearer {raw_key}"}
    assert master_client.get("/v1/keys", headers=headers).status_code == 403
    response = master_client.post(
        "/v1/keys",
        headers=headers,
        json={
            "label": "ci:evil",
            "project_key": "proj",
            "scope": "reader",
            "expires_at": _FUTURE,
        },
    )
    assert response.status_code == 403


def test_scope_ceiling_blocks_widening(master_client, monkeypatch):
    """Ключ никогда не получает прав больше, чем у создателя (§2.5)."""
    monkeypatch.setitem(policy.ROLE_PERMISSIONS, Role.ADMIN, frozenset({Permission.KEY_MANAGE}))
    response = _create_service_key(master_client, scope="reader")
    assert response.status_code == 403
    assert response.json()["detail"] == "scope ceiling exceeded"


def test_list_and_get_keys_redact_hash(master_client):
    key_id = _create_service_key(master_client).json()["record"]["key_id"]
    listing = master_client.get("/v1/keys", headers=PROJ_HEADERS)
    assert listing.status_code == 200
    keys = listing.json()["keys"]
    assert any(item["key_id"] == key_id for item in keys)
    assert all("key_hash" not in item and "key" not in item for item in keys)
    fetched = master_client.get(f"/v1/keys/{key_id}", headers=PROJ_HEADERS)
    assert fetched.status_code == 200
    assert master_client.get("/v1/keys/nope", headers=PROJ_HEADERS).status_code == 404


def test_revoke_key_and_reject_second_revoke(master_client):
    record = _create_service_key(master_client).json()
    key_id, raw_key = record["record"]["key_id"], record["key"]
    revoked = master_client.post(f"/v1/keys/{key_id}/revoke", headers=PROJ_HEADERS)
    assert revoked.status_code == 200
    assert master_client.post(f"/v1/keys/{key_id}/revoke", headers=PROJ_HEADERS).status_code == 409
    headers = {"Authorization": f"Bearer {raw_key}"}
    response = master_client.get("/v1/findings", params={"project": "proj"}, headers=headers)
    assert response.status_code == 401


async def test_expired_key_is_401_with_audit(master_client):
    """Expired ключ → fail-closed 401 + audit auth_expired (§2.5)."""
    auth = master_client.app.state.auth
    await auth.create_key(
        key_id="key_expired1",
        raw_key="expired-raw-key",
        project_key="proj",
        user_id=None,
        scope="reader",
        label="ci:expired",
        created_by="test",
        expires_at=_PAST,
    )
    headers = {"Authorization": "Bearer expired-raw-key"}
    response = master_client.get("/v1/findings", params={"project": "proj"}, headers=headers)
    assert response.status_code == 401
    assert await _audit_rows(master_client, "auth_expired")


async def test_revoked_key_use_is_audited(master_client):
    record = _create_service_key(master_client).json()
    key_id, raw_key = record["record"]["key_id"], record["key"]
    master_client.post(f"/v1/keys/{key_id}/revoke", headers=PROJ_HEADERS)
    master_client.get(
        "/v1/findings",
        params={"project": "proj"},
        headers={"Authorization": f"Bearer {raw_key}"},
    )
    assert await _audit_rows(master_client, "auth_revoked")


async def test_audit_rows_for_issuance_and_revocation(master_client):
    """Выпуск и отзыв попадают в audit_log с атрибуцией (§2.5, §6.9.5)."""
    key_id = _create_service_key(master_client).json()["record"]["key_id"]
    issued = await _audit_rows(master_client, "auth_key_issued")
    assert any(row["fp"] == key_id and "api-key:" in row["outcome"] for row in issued)
    master_client.post(f"/v1/keys/{key_id}/revoke", headers=PROJ_HEADERS)
    revoked = await _audit_rows(master_client, "auth_key_revoked")
    assert any(row["fp"] == key_id for row in revoked)


# ---------------------------------------------------------------------------
# User-bound keys and memberships (§2.2/§2.5b)
# ---------------------------------------------------------------------------


async def test_user_key_resolves_membership_grants_per_project(master_client):
    """User-bound ключ: разные роли в двух проектах из memberships (§2.2)."""
    user_id = await _create_user(master_client, "dev1", {"proj": "developer", "other": "appsec"})
    raw_key = master_client.post(
        "/v1/keys", headers=PROJ_HEADERS, json={"label": "ws:agent:dev1", "user_id": user_id}
    ).json()["key"]
    headers = {"Authorization": f"Bearer {raw_key}"}
    findings = master_client.get("/v1/findings", params={"project": "proj"}, headers=headers)
    assert findings.status_code == 200
    other = master_client.get("/v1/findings", params={"project": "other"}, headers=headers)
    assert other.status_code == 200
    # developer в proj: metrics:view:team отсутствует; appsec в other: есть.
    assert (
        master_client.get(
            "/v1/projects/proj/trends", params={"metric": "total"}, headers=headers
        ).status_code
        == 403
    )
    assert (
        master_client.get(
            "/v1/projects/other/trends", params={"metric": "total"}, headers=headers
        ).status_code
        == 200
    )
    # Сервисное право event:ingest у user-bound ключа отсутствует.
    assert push(master_client, [make_event("discovered")], headers=headers).status_code == 403


async def test_user_key_without_membership_is_denied(master_client):
    """Гранта на проект нет → 403 (authorize_project, §2.3)."""
    user_id = await _create_user(master_client, "dev2", {"other": "developer"})
    raw_key = master_client.post(
        "/v1/keys", headers=PROJ_HEADERS, json={"label": "ws:agent:dev2", "user_id": user_id}
    ).json()["key"]
    headers = {"Authorization": f"Bearer {raw_key}"}
    response = master_client.get("/v1/findings", params={"project": "proj"}, headers=headers)
    assert response.status_code == 403


async def test_user_key_cannot_manage_keys_without_admin_grant(master_client):
    """User без admin-гранта не управляет ключами (deny-by-default)."""
    user_id = await _create_user(master_client, "dev3", {"proj": "developer"})
    raw_key = master_client.post(
        "/v1/keys", headers=PROJ_HEADERS, json={"label": "ws:agent:dev3", "user_id": user_id}
    ).json()["key"]
    headers = {"Authorization": f"Bearer {raw_key}"}
    assert master_client.get("/v1/keys", headers=headers).status_code == 403


async def test_user_key_audit_actor_is_user_id(master_client):
    """Audit actor user-bound ключа — user:<id> (§2.5b)."""
    user_id = await _create_user(master_client, "dev4", {"proj": "admin"})
    response = master_client.post(
        "/v1/keys", headers=PROJ_HEADERS, json={"label": "ws:agent:dev4", "user_id": user_id}
    )
    key_id = response.json()["record"]["key_id"]
    raw_key = response.json()["key"]
    created = master_client.post(
        f"/v1/keys/{key_id}/revoke", headers={"Authorization": f"Bearer {raw_key}"}
    )
    assert created.status_code == 200
    rows = await _audit_rows(master_client, "auth_key_revoked")
    assert any(f"user:{user_id}" in row["outcome"] for row in rows)
