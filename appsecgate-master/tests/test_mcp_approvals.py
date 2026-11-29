"""RBAC-7 (ADR-0025 §7/§8): master MCP read-тулы approvals/policy.

Read-only инвариант ADR-0013 сохранён: write-тулы аппрувов OUT of scope
(provisional owner ruling 2026-11-29). Tool-level allow/deny per role:
finding:view:team для очереди, policy:view для матрицы; неизвестная роль
→ forbidden; user-bound ключ с несколькими memberships → 401 (single-
project read model); revoked ключ → 401.
"""

from __future__ import annotations

import httpx2
from api_helpers import PROJ_HEADERS
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from appsecgate_master.security import policy

PROJ = "proj"


async def _mcp_session(client, headers):
    transport = httpx2.ASGITransport(app=client.app)
    http = httpx2.AsyncClient(transport=transport, base_url="http://test", headers=headers)
    try:
        async with streamable_http_client("http://test/mcp", http_client=http) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                yield session
    finally:
        await http.aclose()


async def _user_headers(client, username: str, role: str, project: str = PROJ) -> dict[str, str]:
    auth = client.app.state.auth
    user_id = await auth.create_user(username)
    await auth.set_membership(user_id, project, role)
    raw = client.post(
        "/v1/keys", headers=PROJ_HEADERS, json={"label": username, "user_id": user_id}
    )
    return {"Authorization": f"Bearer {raw.json()['key']}"}


async def _seed_approval(client) -> None:
    developer = await _user_headers(client, "mcp-dev", "developer")
    response = client.post(
        "/v1/approvals",
        params={"project": PROJ},
        headers=developer,
        json={"kind": "suppression", "fp": "fp-mcp", "scope": "ci"},
    )
    assert response.status_code == 200


async def test_list_approvals_tool_returns_queue(master_client):
    await _seed_approval(master_client)
    async for session in _mcp_session(master_client, PROJ_HEADERS):
        result = await session.call_tool("list_approvals", {})
        payload = result.structuredContent
        assert payload["status"] == "ok"
        assert payload["project_key"] == PROJ
        assert len(payload["approvals"]) == 1
        item = payload["approvals"][0]
        assert item["state"] == "PENDING"
        assert item["kind"] == "suppression"
        assert item["current_step"] == "maintainer"
        # Фильтры state/kind работают.
        filtered = await session.call_tool("list_approvals", {"state": "APPROVED"})
        assert filtered.structuredContent["approvals"] == []
        by_kind = await session.call_tool("list_approvals", {"kind": "diff"})
        assert by_kind.structuredContent["approvals"] == []


async def test_get_policy_tool_returns_versioned_matrix(master_client):
    async for session in _mcp_session(master_client, PROJ_HEADERS):
        result = await session.call_tool("get_policy", {})
        payload = result.structuredContent
        assert payload["status"] == "ok"
        assert payload["policy_version"] == policy.POLICY_VERSION
        assert payload["matrix"]["finding:view:team"] == [
            "admin",
            "appsec",
            "auditor",
            "developer",
            "maintainer",
        ]
        assert payload["matrix"]["key:manage"] == ["admin"]


async def test_tools_allow_all_five_roles_per_matrix(master_client):
    """Allow per role: все пять ролей имеют finding:view:team и policy:view."""
    for role in ("developer", "maintainer", "appsec", "auditor", "admin"):
        headers = await _user_headers(master_client, f"mcp-{role}", role)
        async for session in _mcp_session(master_client, headers):
            approvals = await session.call_tool("list_approvals", {})
            assert approvals.structuredContent["status"] == "ok", role
            policy_tool = await session.call_tool("get_policy", {})
            assert policy_tool.structuredContent["status"] == "ok", role


async def test_tools_deny_unknown_role(master_client, monkeypatch):
    """Неизвестная роль → forbidden error dict (deny-by-default, §2.3)."""
    monkeypatch.delitem(policy.LEGACY_SCOPE_GRANTS, "admin")
    async for session in _mcp_session(master_client, PROJ_HEADERS):
        approvals = await session.call_tool("list_approvals", {})
        assert approvals.structuredContent["status"] == "error"
        assert approvals.structuredContent["reason"] == "forbidden"
        policy_tool = await session.call_tool("get_policy", {})
        assert policy_tool.structuredContent["status"] == "error"
        assert policy_tool.structuredContent["permission"] == "policy:view"


async def test_user_key_with_multiple_memberships_denied_401(master_client):
    """User-bound ключ с несколькими грантами → 401 (single-project read)."""
    auth = master_client.app.state.auth
    user_id = await auth.create_user("mcp-multi")
    await auth.set_membership(user_id, "proj", "developer")
    await auth.set_membership(user_id, "other", "developer")
    raw = master_client.post(
        "/v1/keys", headers=PROJ_HEADERS, json={"label": "multi", "user_id": user_id}
    ).json()["key"]
    transport = httpx2.ASGITransport(app=master_client.app)
    async with httpx2.AsyncClient(
        transport=transport,
        base_url="http://test",
        headers={"Authorization": f"Bearer {raw}"},
    ) as http:
        response = await http.post(
            "/mcp/", json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
        )
        assert response.status_code == 401


async def test_revoked_key_denied_401(master_client):
    record = master_client.post(
        "/v1/keys",
        headers=PROJ_HEADERS,
        json={
            "label": "ci:mcp",
            "project_key": "proj",
            "scope": "reader",
            "expires_at": "2027-01-01T00:00:00Z",
        },
    ).json()
    master_client.post(f"/v1/keys/{record['record']['key_id']}/revoke", headers=PROJ_HEADERS)
    transport = httpx2.ASGITransport(app=master_client.app)
    async with httpx2.AsyncClient(
        transport=transport,
        base_url="http://test",
        headers={"Authorization": f"Bearer {record['key']}"},
    ) as http:
        response = await http.post(
            "/mcp/", json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
        )
        assert response.status_code == 401
