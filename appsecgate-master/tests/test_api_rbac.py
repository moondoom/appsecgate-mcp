"""RBAC-1 (ADR-0025 §8): deny-by-default проводка на REST-маршрутах master.

Проводка аддитивна: контракты эндпоинтов не меняются, существующие ключи
(legacy scope по умолчанию → admin, ADR-0025 §2.4) проходят как раньше.
"""

from __future__ import annotations

import httpx2
from api_helpers import ADMIN_HEADERS, PROJ_HEADERS, push
from helpers import make_event
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from appsecgate_master.security import policy
from appsecgate_master.security.policy import Permission, Role

_DEVELOPER_GRANT = (Role.DEVELOPER, frozenset())


def _downgrade_admin_scope(monkeypatch, grant=_DEVELOPER_GRANT):
    """Переопределить legacy scope по умолчанию для HTTP-слоя теста."""
    monkeypatch.setitem(policy.LEGACY_SCOPE_GRANTS, "admin", grant)


def test_existing_project_keys_keep_full_access(master_client):
    """Регрессия goal G4: ключи Phase 2 (scope по умолчанию → admin) работают."""
    assert push(master_client, [make_event("discovered")]).status_code == 200
    for path, params in (
        ("/v1/findings", {"project": "proj"}),
        ("/v1/suppressions", {"project": "proj"}),
        ("/v1/config", {"project": "proj"}),
        ("/v1/audit", {"project": "proj"}),
        ("/v1/repo-status", {"project": "proj"}),
        ("/v1/scans", {"project": "proj"}),
        ("/v1/projects/proj/trends", {"metric": "total"}),
        ("/v1/pattern-library", {}),
        ("/v1/pattern-promotion/candidates", {}),
    ):
        response = master_client.get(path, params=params, headers=PROJ_HEADERS)
        assert response.status_code == 200, path


def test_unknown_role_is_403_deny_by_default(master_client, monkeypatch):
    """Неизвестный scope/роль → 403 (fail-closed, ADR-0025 §2.3)."""
    monkeypatch.delitem(policy.LEGACY_SCOPE_GRANTS, "admin")
    response = master_client.get("/v1/findings", params={"project": "proj"}, headers=PROJ_HEADERS)
    assert response.status_code == 403
    assert response.json()["detail"] == "permission denied: finding:view:team"


def test_reader_role_cannot_ingest_events(master_client, monkeypatch):
    _downgrade_admin_scope(monkeypatch)
    response = push(master_client, [make_event("discovered")])
    assert response.status_code == 403
    assert response.json()["detail"] == "permission denied: event:ingest"


def test_reader_role_cannot_push_audit(master_client, monkeypatch):
    _downgrade_admin_scope(monkeypatch)
    payload = {
        "entries": [
            {
                "client_event_id": "e1",
                "tool": "scan_file",
                "status": "ok",
                "at": "2026-11-28T00:00:00Z",
            }
        ]
    }
    response = master_client.post("/v1/audit", headers=PROJ_HEADERS, json=payload)
    assert response.status_code == 403


def test_reader_role_cannot_read_audit_log(master_client, monkeypatch):
    _downgrade_admin_scope(monkeypatch)
    response = master_client.get("/v1/audit", params={"project": "proj"}, headers=PROJ_HEADERS)
    assert response.status_code == 403
    assert response.json()["detail"] == "permission denied: audit:view"


def test_reader_role_keeps_read_and_policy_view(master_client, monkeypatch):
    _downgrade_admin_scope(monkeypatch)
    for path, params in (
        ("/v1/findings", {"project": "proj"}),
        ("/v1/suppressions", {"project": "proj"}),
        ("/v1/config", {"project": "proj"}),
        ("/v1/repo-status", {"project": "proj"}),
        ("/v1/scans", {"project": "proj"}),
        ("/v1/pattern-library", {}),
    ):
        response = master_client.get(path, params=params, headers=PROJ_HEADERS)
        assert response.status_code == 200, path


def test_reader_role_cannot_view_metrics_trends(master_client, monkeypatch):
    _downgrade_admin_scope(monkeypatch)
    response = master_client.get(
        "/v1/projects/proj/trends", params={"metric": "total"}, headers=PROJ_HEADERS
    )
    assert response.status_code == 403
    assert response.json()["detail"] == "permission denied: metrics:view:team"


def test_admin_key_keeps_policy_edit_and_approve(master_client):
    """Admin-ключи (ADR-0011 §10) проходят policy:edit/policy:approve."""
    payload = {"description": "pattern", "status": "active"}
    response = master_client.patch("/v1/pattern-library/p1", headers=ADMIN_HEADERS, json=payload)
    assert response.status_code == 200
    response = master_client.get("/v1/pattern-promotion/candidates", headers=PROJ_HEADERS)
    assert response.status_code == 200


def test_project_key_is_not_admin_key(master_client):
    """Проектный Bearer не подходит для admin-маршрутов (уже было), 403."""
    response = master_client.patch(
        "/v1/pattern-library/p1",
        headers=PROJ_HEADERS,
        json={"description": "pattern", "status": "active"},
    )
    assert response.status_code == 403


async def test_mcp_tools_deny_without_finding_view(master_client, monkeypatch):
    """Master MCP: unknown role → forbidden error dict (deny-by-default)."""
    monkeypatch.delitem(policy.LEGACY_SCOPE_GRANTS, "admin")
    transport = httpx2.ASGITransport(app=master_client.app)
    async with httpx2.AsyncClient(
        transport=transport, base_url="http://test", headers=PROJ_HEADERS
    ) as http:
        async with streamable_http_client("http://test/mcp", http_client=http) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                schema = await session.call_tool("describe_schema", {})
                assert schema.structuredContent["status"] == "error"
                assert schema.structuredContent["reason"] == "forbidden"
                result = await session.call_tool(
                    "query_findings_db", {"sql": "SELECT fp FROM v_triage_verdicts"}
                )
                assert result.structuredContent["status"] == "error"
                assert result.structuredContent["permission"] == Permission.FINDING_VIEW_TEAM.value
