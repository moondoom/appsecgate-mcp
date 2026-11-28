"""AuditLogStore: append-only журнал, фильтры, запрет UPDATE/DELETE."""

from __future__ import annotations

import sqlite3

import pytest
from helpers import make_event

from appsecgate_master.storage import AuditLogStore, MasterEventStore


async def test_audit_recorded_for_accepted(events_store: MasterEventStore):
    event = make_event("discovered")
    await events_store.ingest([event])
    rows = await events_store.audit.list()
    assert len(rows) == 1
    assert rows[0]["outcome"] == "accepted"
    assert rows[0]["client_event_id"] == event.client_event_id
    assert rows[0]["event_type"] == "discovered"
    assert rows[0]["fp"] == event.fp
    assert rows[0]["project_key"] == "proj"


async def test_audit_recorded_for_rejected(events_store: MasterEventStore):
    event = make_event("suppressed", scope="local", reason="api_key=abc1234567890xyz")
    await events_store.ingest([event])
    rows = await events_store.audit.list()
    assert len(rows) == 1
    assert rows[0]["outcome"] == "rejected:redaction"


async def test_audit_list_filters(events_store: MasterEventStore):
    a = make_event("discovered", project_key="p1")
    b = make_event("reaffirmed", project_key="p2")
    await events_store.ingest([a, b])
    rows = await events_store.audit.list(project_key="p1")
    assert len(rows) == 1
    assert rows[0]["project_key"] == "p1"
    assert len(await events_store.audit.list(limit=1)) == 1


async def test_audit_record_direct(events_store: MasterEventStore):
    event = make_event("discovered")
    await events_store.audit.record(event, "accepted", "2026-10-31T12:00:00Z")
    assert await events_store.audit.count() == 1


async def test_audit_append_only_enforced(master_db, events_store: MasterEventStore):
    event = make_event("discovered")
    await events_store.ingest([event])
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        await master_db.execute("UPDATE audit_log SET outcome = 'accepted'")
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        await master_db.execute("DELETE FROM audit_log")


def test_audit_store_has_no_mutation_api():
    """API append-only: методов UPDATE/DELETE не существует."""
    methods = {name for name in dir(AuditLogStore) if not name.startswith("_")}
    assert not ({"update", "delete", "remove", "update_one", "delete_many"} & methods)


# ---------------------------------------------------------------------------
# AG-9: POST /v1/audit — приём action log server-agent
# ---------------------------------------------------------------------------
def _action_entry(tool: str = "scan_project", status: str = "ok") -> dict:
    from helpers import uid

    return {
        "client_event_id": uid(),
        "tool": tool,
        "status": status,
        "at": "2026-11-28T12:00:00Z",
        "duration_sec": 0.5,
    }


def test_audit_push_records_agent_actions(master_client):
    from api_helpers import PROJ_HEADERS

    entries = [_action_entry("scan_project"), _action_entry("check_gate")]
    response = master_client.post("/v1/audit", headers=PROJ_HEADERS, json={"entries": entries})
    assert response.status_code == 200
    assert response.json() == {"project": "proj", "recorded": 2, "duplicates": 0}

    # Идемпотентность: повторный push тех же client_event_id — дедуп.
    again = master_client.post("/v1/audit", headers=PROJ_HEADERS, json={"entries": entries})
    assert again.json() == {"project": "proj", "recorded": 0, "duplicates": 2}

    audit = master_client.get(
        "/v1/audit", headers=PROJ_HEADERS, params={"project": "proj"}
    )
    actions = [row for row in audit.json()["audit"] if row["event_type"] == "agent_action"]
    assert len(actions) == 2
    assert {row["fp"] for row in actions} == {"scan_project", "check_gate"}
    assert all(row["outcome"] == "ok" for row in actions)


def test_audit_push_requires_auth_and_valid_body(master_client):
    from api_helpers import PROJ_HEADERS

    assert master_client.post("/v1/audit", json={"entries": [_action_entry()]}).status_code == 401
    bad = master_client.post("/v1/audit", headers=PROJ_HEADERS, json={"entries": [{"tool": "x"}]})
    assert bad.status_code == 422
    bad_at = master_client.post(
        "/v1/audit",
        headers=PROJ_HEADERS,
        json={"entries": [{**_action_entry(), "at": "2026-11-28T12:00:00"}]},
    )
    assert bad_at.status_code == 422  # at без UTC
