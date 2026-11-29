"""PostgreSQL behavior tests для operational views + публичного MCP query path.

Зеркалирует test_mcp_operational_views.py на реальном PostgreSQL 16 backend:
DDL view'ов (security_invoker + RLS) проверен в DDL-тестах, здесь — поведение:
статусы включая RISK_ACCEPTED, latest-only gate policy, scan runs, cross-project
изоляция через RLS (не SQLite-предикат), read-only транзакция и whitelist на PG,
SQL-паттерны всех 7 BI-skills исполняются на PG без изменений.
Запуск: make -C appsecgate-master test-postgres-conformance.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

import httpx2
import psycopg
import pytest
from api_helpers import OTHER_HEADERS, PROJ_HEADERS, push
from fastapi.testclient import TestClient
from helpers import BASE_AT, make_event, shift_at, uid
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from appsecgate_master.api import MasterSettings, create_app
from appsecgate_master.mcp import server as mcp_server

DSN = os.environ.get("APPSECGATE_TEST_POSTGRES_URL")

pytestmark = pytest.mark.skipif(not DSN, reason="APPSECGATE_TEST_POSTGRES_URL is not set")

SKILLS_DIR = Path(__file__).resolve().parent.parent / "bi" / "skills"

_POLICY = {"gates": {"ci": {"block_on": ["critical", "high"]}}, "rules": {}}
_POLICY_NEW = {"gates": {"ci": {"block_on": ["critical"]}}, "rules": {}}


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


@pytest.fixture(autouse=True)
def _reset_rate_limit():
    mcp_server._CALLS.clear()
    yield
    mcp_server._CALLS.clear()


@pytest.fixture()
def seeded_client(pg_client):
    """Сид через prod REST push (ingest + rebuild): proj — SHOWN/SUPPRESSED(ci)/
    RISK_ACCEPTED находки, две политики, completed + hung прогон; other — одна
    находка (для cross-check)."""
    run_done, run_hung = uid(), uid()
    proj_events = [
        make_event("discovered", fp="fp-shown", severity="high", at=BASE_AT),
        make_event(
            "suppressed",
            fp="fp-supp",
            severity="medium",
            scope="ci",
            reason="example only: accepted tooling noise",
            expires_at="2027-01-01T00:00:00Z",
            at=BASE_AT,
        ),
        make_event("discovered", fp="fp-risk", severity="critical", at=BASE_AT),
        make_event(
            "risk_accepted",
            fp="fp-risk",
            at=shift_at(BASE_AT, 1),
            request_id="req-approved-1",
        ),
        make_event("config_policy", fp=None, policy=_POLICY, at=BASE_AT),
        make_event("config_policy", fp=None, policy=_POLICY_NEW, at=shift_at(BASE_AT, 2)),
        make_event(
            "scan_started",
            fp=None,
            scan_run_id=run_done,
            branch="main",
            commit="c1",
            scan_scope="full",
            started_at=BASE_AT,
            at=BASE_AT,
        ),
        make_event(
            "scan_completed",
            fp=None,
            scan_run_id=run_done,
            branch="main",
            commit="c1",
            scan_scope="full",
            completed_at=shift_at(BASE_AT, 3),
            scan_status="completed",
            repo_verdict="blocked",
            counters={"loc_estimate": 10},
            at=shift_at(BASE_AT, 3),
        ),
        make_event(
            "scan_started",
            fp=None,
            scan_run_id=run_hung,
            branch="main",
            commit="c2",
            scan_scope="diff",
            started_at=shift_at(BASE_AT, 4),
            at=shift_at(BASE_AT, 4),
        ),
    ]
    assert push(pg_client, proj_events).status_code == 200
    assert (
        push(
            pg_client,
            [make_event("discovered", fp="fp-other", project_key="other")],
            headers=OTHER_HEADERS,
        ).status_code
        == 200
    )
    yield pg_client, run_done, run_hung


async def _call(client, headers, tool: str, args: dict) -> dict:
    transport = httpx2.ASGITransport(app=client.app)
    async with httpx2.AsyncClient(
        transport=transport, base_url="http://test", headers=headers
    ) as http:
        async with streamable_http_client("http://test/mcp", http_client=http) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                result = await session.call_tool(tool, args)
                return result.structuredContent


async def _query(client, sql: str, params: list | None = None, headers=PROJ_HEADERS) -> dict:
    mcp_server._CALLS.clear()
    return await _call(client, headers, "query_findings_db", {"sql": sql, "params": params or []})


# ---------------------------------------------------------------------------
# Discoverability + behavior каждого view на PG
# ---------------------------------------------------------------------------


async def test_pg_operational_views_discoverable(seeded_client):
    client, _, _ = seeded_client
    schema = await _call(client, PROJ_HEADERS, "describe_schema", {})
    assert schema["status"] == "ok"
    assert schema["schema_version"] == mcp_server._SCHEMA_VERSION
    for view in ("v_findings", "v_suppressions", "v_scan_runs", "v_gate_policy"):
        assert view in schema["views"], view
        assert schema["views"][view], view


async def test_pg_v_findings_statuses_including_risk_accepted(seeded_client):
    client, _, _ = seeded_client
    result = await _query(client, "SELECT fp, status, severity, status_updated_at FROM v_findings")
    assert result["status"] == "ok"
    by_fp = {row["fp"]: row for row in result["rows"]}
    assert by_fp["fp-shown"]["status"] == "SHOWN"
    assert by_fp["fp-supp"]["status"] == "SUPPRESSED"
    assert by_fp["fp-risk"]["status"] == "RISK_ACCEPTED"
    assert by_fp["fp-risk"]["severity"] == "critical"
    assert "fp-other" not in by_fp


async def test_pg_v_findings_excludes_free_text(seeded_client):
    client, _, _ = seeded_client
    result = await _query(client, "SELECT * FROM v_findings")
    assert result["rows"], "expected seeded rows"
    assert "suppress_reason" not in result["rows"][0]
    assert "wont_fix_reason" not in result["rows"][0]


async def test_pg_v_suppressions_rows(seeded_client):
    client, _, _ = seeded_client
    result = await _query(
        client,
        "SELECT fp, suppression_scope, suppression_expires_at, suppress_reason FROM v_suppressions",
    )
    assert result["status"] == "ok"
    assert result["row_count"] == 1
    row = result["rows"][0]
    assert row["fp"] == "fp-supp"
    assert row["suppression_scope"] == "ci"
    assert row["suppression_expires_at"] == "2027-01-01T00:00:00Z"


async def test_pg_v_scan_runs_completed_and_hung(seeded_client):
    client, run_done, run_hung = seeded_client
    result = await _query(
        client,
        "SELECT scan_run_id, status, verdict, branch, started_at, completed_at FROM v_scan_runs",
    )
    assert result["status"] == "ok"
    by_id = {row["scan_run_id"]: row for row in result["rows"]}
    assert by_id[run_done]["status"] == "completed"
    assert by_id[run_done]["verdict"] == "blocked"
    assert by_id[run_hung]["status"] == "running"
    assert by_id[run_hung]["completed_at"] is None


async def test_pg_v_gate_policy_returns_latest_only(seeded_client):
    """jsonb payload ->> 'policy' на PG возвращает ту же политику, что SQLite."""
    client, _, _ = seeded_client
    result = await _query(client, "SELECT policy, at FROM v_gate_policy")
    assert result["status"] == "ok"
    assert result["row_count"] == 1
    assert json.loads(result["rows"][0]["policy"]) == _POLICY_NEW
    assert result["rows"][0]["at"] == shift_at(BASE_AT, 2)


# ---------------------------------------------------------------------------
# RLS-изоляция / отказы на PG (security_invoker views + read-only tx)
# ---------------------------------------------------------------------------


async def test_pg_cross_project_isolation_via_rls(seeded_client):
    """PG изолирует через RLS базовых таблиц под security_invoker view'ами
    (не предикат-инъекция как на SQLite): чужой ключ видит только свой проект."""
    client, _, _ = seeded_client
    proj_fps = {"fp-shown", "fp-supp", "fp-risk"}
    for view in ("v_findings", "v_suppressions", "v_scan_runs", "v_gate_policy"):
        result = await _query(client, f"SELECT * FROM {view}", headers=OTHER_HEADERS)
        assert result["status"] == "ok", view
        for row in result["rows"]:
            assert row.get("project_key") == "other", (view, row)
            assert row.get("fp") not in proj_fps, (view, row)
        if view == "v_findings":
            assert {row["fp"] for row in result["rows"]} == {"fp-other"}
        else:
            assert result["row_count"] == 0, view


async def test_pg_unknown_view_and_raw_table_denied(seeded_client):
    client, _, _ = seeded_client
    for sql in (
        "SELECT * FROM aggregates",
        "SELECT * FROM v_events",
        "SELECT * FROM scan_runs",
        "SELECT * FROM v_findings JOIN events ON 1 = 1",
    ):
        result = await _query(client, sql)
        assert result["status"] == "error", sql


async def test_pg_mutation_denied(seeded_client):
    """Mutation отклонена на PG: whitelist keyword + SET TRANSACTION READ ONLY."""
    client, _, _ = seeded_client
    for sql in (
        "DELETE FROM v_findings",
        "UPDATE v_findings SET status = 'FIXED'",
        "INSERT INTO v_scan_runs (scan_run_id) VALUES ('x')",
        "DROP VIEW v_findings",
    ):
        result = await _query(client, sql)
        assert result["status"] == "error", sql
    # Данные после попыток мутаций не изменились.
    result = await _query(client, "SELECT fp, status FROM v_findings")
    assert {row["fp"] for row in result["rows"]} == {"fp-shown", "fp-supp", "fp-risk"}


# ---------------------------------------------------------------------------
# SQL-паттерны всех 7 skills исполняются на PG как есть (паритет с SQLite)
# ---------------------------------------------------------------------------


def _skill_sql_blocks() -> list[tuple[str, dict]]:
    blocks: list[tuple[str, dict]] = []
    for skill in sorted(SKILLS_DIR.glob("*/SKILL.md")):
        text = skill.read_text(encoding="utf-8")
        for match in re.finditer(r"```json\n(.*?)```", text, re.DOTALL):
            payload = json.loads(match.group(1))
            if "sql" in payload:
                blocks.append((skill.parent.name, payload))
    return blocks


async def test_pg_all_skill_sql_patterns_execute(seeded_client):
    client, _, _ = seeded_client
    blocks = _skill_sql_blocks()
    skills = {name for name, _ in blocks}
    assert len(skills) == 7, skills
    for name, payload in blocks:
        result = await _query(client, payload["sql"], payload.get("params") or [])
        assert result["status"] == "ok", (name, payload["sql"], result)
