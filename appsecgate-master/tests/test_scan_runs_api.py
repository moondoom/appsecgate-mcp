"""Тесты RSS-4/5 (ADR-0011): scan-level события, материализация, API.

Покрывает: контракт scan-событий, ingest → scan_runs/advisory, repo-status,
scans/counters/trends, pattern-library (admin), review кандидатов,
last_seen_scan_id в finding_aggregates.
"""

from __future__ import annotations

import pytest
from api_helpers import ADMIN_HEADERS, PROJ_HEADERS, push
from fastapi.testclient import TestClient
from helpers import BASE_AT, make_event, shift_at, uid
from pydantic import ValidationError

from appsecgate_master.contracts.events import EventType, MasterEvent
from appsecgate_master.storage.stores.patterns import PatternStore


def scan_started(run_id: str, *, at: str = BASE_AT, **kwargs) -> MasterEvent:
    return make_event(
        "scan_started",
        fp=None,
        at=at,
        scan_run_id=run_id,
        branch="main",
        commit="c1",
        scan_scope="full",
        started_at=at,
        model="qwen-test",
        agent_version="agent-1",
        **kwargs,
    )


def scan_completed(
    run_id: str, *, at: str, verdict: str = "clean", counters: dict | None = None, **kwargs
) -> MasterEvent:
    return make_event(
        "scan_completed",
        fp=None,
        at=at,
        scan_run_id=run_id,
        branch="main",
        commit="c1",
        scan_scope="full",
        completed_at=at,
        scan_status="completed",
        repo_verdict=verdict,
        counters=counters if counters is not None else {"loc_estimate": 10},
        scanner_versions={"semgrep": "1.187.0"},
        ruleset_hash="sha256:abc",
        mcp_version="0.1.0",
        **kwargs,
    )


# ---------------------------------------------------------------------------
# Контракт scan-level событий (ADR-0011 §9)
# ---------------------------------------------------------------------------
def test_scan_event_contract_validation():
    run_id = uid()
    with pytest.raises(ValidationError):
        make_event("scan_started", fp=None, scan_run_id=run_id)  # нет branch/scope/started_at
    with pytest.raises(ValidationError):
        make_event(
            "scan_completed", fp=None, scan_run_id=run_id, completed_at=BASE_AT
        )  # нет scan_status/repo_verdict/counters
    with pytest.raises(ValidationError):
        make_event("triage_summary", fp=None, scan_run_id=run_id, fp_count=1)  # нет advisory=true
    with pytest.raises(ValidationError):
        make_event(
            "assessment_summary", fp=None, scan_run_id=run_id, advisory=True
        )  # нет pattern_id/pattern_status/source
    # scan-типы не участвуют в finding-fold.
    assert EventType.SCAN_COMPLETED not in EventType.finding_types()
    assert EventType.DISCOVERED in EventType.finding_types()


# ---------------------------------------------------------------------------
# Ingest → материализация scan_runs + advisory (RSS-4)
# ---------------------------------------------------------------------------
def test_ingest_scan_events_materializes_run(master_client: TestClient):
    run_id = uid()
    done_at = shift_at(BASE_AT, 5)
    events = [
        scan_started(run_id),
        scan_completed(
            run_id,
            at=done_at,
            verdict="blocked",
            counters={"loc_estimate": 42, "files_by_language": {"python": 3}},
        ),
        make_event(
            "triage_summary",
            fp=None,
            at=done_at,
            scan_run_id=run_id,
            advisory=True,
            model="qwen-test",
            findings_triaged=3,
            fp_count=1,
            tp_count=2,
            verdict_llm="issues",
        ),
        make_event(
            "project_summary",
            fp=None,
            at=done_at,
            scan_run_id=run_id,
            advisory=True,
            summary="FastAPI service",
            languages_detected=["python"],
            frameworks=["FastAPI"],
            confidence_score=0.8,
        ),
        make_event(
            "assessment_summary",
            fp=None,
            at=done_at,
            scan_run_id=run_id,
            advisory=True,
            pattern_id="auth-rate-limiting",
            pattern_status="fail",
            source="llm",
            evidence_refs=[{"file": "src/auth.py", "line": 42}],
            confidence_score=0.7,
        ),
    ]
    response = push(master_client, events)
    assert response.status_code == 200, response.text
    assert all(o["outcome"] == "accepted" for o in response.json()["outcomes"])

    scans = master_client.get("/v1/scans", headers=PROJ_HEADERS, params={"project": "proj"})
    assert scans.status_code == 200
    (scan,) = scans.json()["scans"]
    assert scan["scan_run_id"] == run_id
    assert scan["verdict"] == "blocked"
    assert scan["status"] == "completed"
    assert scan["llm_model"] == "qwen-test"
    assert scan["scanner_versions"] == {"semgrep": "1.187.0"}

    detail = master_client.get(
        f"/v1/scans/{run_id}", headers=PROJ_HEADERS, params={"project": "proj"}
    )
    assert detail.status_code == 200
    body = detail.json()
    assert body["triage_summary"]["fp_count"] == 1
    assert body["triage_summary"]["advisory"] is True
    assert body["project_summary"]["summary"] == "FastAPI service"
    assert body["project_summary"]["advisory"] is True
    (assessment,) = body["assessments"]
    assert assessment["pattern_id"] == "auth-rate-limiting"
    assert assessment["advisory"] is True

    counters = master_client.get(
        f"/v1/scans/{run_id}/counters", headers=PROJ_HEADERS, params={"project": "proj"}
    )
    assert counters.json()["counters"]["loc_estimate"] == 42

    # Идемпотентность: повторный push не дублирует прогон.
    again = push(master_client, events)
    assert all(o["outcome"] == "duplicate" for o in again.json()["outcomes"])
    scans2 = master_client.get("/v1/scans", headers=PROJ_HEADERS, params={"project": "proj"})
    assert len(scans2.json()["scans"]) == 1


def test_scan_started_without_completed_is_hung(master_client: TestClient):
    run_id = uid()
    assert push(master_client, [scan_started(run_id)]).status_code == 200
    detail = master_client.get(
        f"/v1/scans/{run_id}", headers=PROJ_HEADERS, params={"project": "proj"}
    )
    assert detail.status_code == 200
    assert detail.json()["scan"]["status"] == "running"
    assert detail.json()["scan"]["completed_at"] is None


def test_last_seen_scan_id_propagates_to_findings(master_client: TestClient):
    run_id = uid()
    discovered = make_event("discovered", at=BASE_AT, severity="high", scan_run_id=run_id)
    assert push(master_client, [discovered]).status_code == 200
    findings = master_client.get("/v1/findings", headers=PROJ_HEADERS, params={"project": "proj"})
    (finding,) = findings.json()["findings"]
    assert finding["last_seen_scan_id"] == run_id


# ---------------------------------------------------------------------------
# repo-status и trends (RSS-5)
# ---------------------------------------------------------------------------
def test_repo_status_verdicts_and_changed_at(master_client: TestClient):
    empty = master_client.get("/v1/repo-status", headers=PROJ_HEADERS, params={"project": "proj"})
    assert empty.json()["verdict"] == "unknown"

    run1, run2, run3 = uid(), uid(), uid()
    t1, t2, t3 = shift_at(BASE_AT, 10), shift_at(BASE_AT, 20), shift_at(BASE_AT, 30)
    push(master_client, [scan_started(run1), scan_completed(run1, at=t1, verdict="issues")])
    push(master_client, [scan_started(run2), scan_completed(run2, at=t2, verdict="blocked")])
    push(master_client, [scan_started(run3), scan_completed(run3, at=t3, verdict="blocked")])

    status = master_client.get(
        "/v1/repo-status", headers=PROJ_HEADERS, params={"project": "proj", "branch": "main"}
    )
    body = status.json()
    assert body["verdict"] == "blocked"
    assert body["prev_verdict"] == "blocked"  # предыдущий completed — run2
    assert body["scan_run_id"] == run3
    assert body["changed_at"] == t2  # серия blocked началась с run2
    assert body["commit"] == "c1"


def test_trends_counters_and_assessments(master_client: TestClient):
    run1, run2 = uid(), uid()
    t1, t2 = shift_at(BASE_AT, 10), shift_at(BASE_AT, 20)
    push(
        master_client,
        [
            scan_started(run1),
            scan_completed(run1, at=t1, counters={"loc_estimate": 10}),
            make_event(
                "assessment_summary",
                fp=None,
                at=t1,
                scan_run_id=run1,
                advisory=True,
                pattern_id="p1",
                pattern_status="fail",
                source="llm",
            ),
        ],
    )
    push(
        master_client,
        [
            scan_started(run2),
            scan_completed(run2, at=t2, counters={"loc_estimate": 20}),
            make_event(
                "assessment_summary",
                fp=None,
                at=t2,
                scan_run_id=run2,
                advisory=True,
                pattern_id="p1",
                pattern_status="pass",
                source="deterministic",
            ),
        ],
    )
    trends = master_client.get(
        "/v1/projects/proj/trends",
        headers=PROJ_HEADERS,
        params={"metric": "loc_estimate"},
    )
    body = trends.json()
    assert [p["value"] for p in body["points"]] == [10, 20]
    assert body["points"][0]["scan_run_id"] == run1
    assert body["assessments"] == {"p1": {"fail": 1, "pass": 1}}


# ---------------------------------------------------------------------------
# pattern-library + promotion review (RSS-5, admin)
# ---------------------------------------------------------------------------
def test_pattern_library_admin_flow(master_client: TestClient):
    empty = master_client.get("/v1/pattern-library", headers=PROJ_HEADERS)
    assert empty.json()["patterns"] == []

    # Без admin-scope: project key → 403, без токена → 401.
    denied = master_client.patch(
        "/v1/pattern-library/auth-rate-limiting",
        headers=PROJ_HEADERS,
        json={"description": "Rate limiting on auth endpoints"},
    )
    assert denied.status_code == 403
    assert (
        master_client.patch("/v1/pattern-library/x", json={"description": "d"}).status_code == 401
    )

    created = master_client.patch(
        "/v1/pattern-library/auth-rate-limiting",
        headers=ADMIN_HEADERS,
        json={
            "description": "Rate limiting on auth endpoints",
            "detection_hint": "look for throttling middleware",
        },
    )
    assert created.status_code == 200
    assert created.json()["status"] == "active"

    promoted = master_client.patch(
        "/v1/pattern-library/auth-rate-limiting",
        headers=ADMIN_HEADERS,
        json={"deterministic_rule_id": "semgrep.custom.rate-limit", "status": "promoted"},
    )
    assert promoted.json()["deterministic_rule_id"] == "semgrep.custom.rate-limit"
    assert promoted.json()["promoted_at"] is not None

    library = master_client.get("/v1/pattern-library", headers=PROJ_HEADERS)
    (pattern,) = library.json()["patterns"]
    assert pattern["pattern_id"] == "auth-rate-limiting"


def test_promotion_review_flow(master_client: TestClient):
    candidate_id = uid()

    async def _seed() -> None:
        patterns = master_client.app.state.patterns
        await patterns.upsert_pattern("p1", description="d", created_at=BASE_AT)
        await master_client.app.state.db.execute(
            "INSERT INTO pattern_promotion_candidates (candidate_id, pattern_id,"
            " occurrence_count, distinct_projects, status, created_at)"
            " VALUES (?, 'p1', 7, 5, 'pending', ?)",
            (candidate_id, BASE_AT),
        )

    import asyncio

    asyncio.run(_seed())

    listed = master_client.get(
        "/v1/pattern-promotion/candidates",
        headers=PROJ_HEADERS,
        params={"status": "pending"},
    )
    (candidate,) = listed.json()["candidates"]
    assert candidate["candidate_id"] == candidate_id
    assert candidate["distinct_projects"] == 5

    denied = master_client.post(
        f"/v1/pattern-promotion/{candidate_id}/review",
        headers=PROJ_HEADERS,
        json={"decision": "approve", "reviewed_by": "sec-lead"},
    )
    assert denied.status_code == 403

    approved = master_client.post(
        f"/v1/pattern-promotion/{candidate_id}/review",
        headers=ADMIN_HEADERS,
        json={"decision": "approve", "reviewed_by": "sec-lead"},
    )
    assert approved.status_code == 200
    assert approved.json()["status"] == "approved"

    # Повторный review — кандидат уже не pending → 404.
    again = master_client.post(
        f"/v1/pattern-promotion/{candidate_id}/review",
        headers=ADMIN_HEADERS,
        json={"decision": "reject", "reviewed_by": "sec-lead"},
    )
    assert again.status_code == 404


@pytest.mark.asyncio
async def test_pattern_store_review_guard(master_db):
    store = PatternStore(master_db)
    await store.upsert_pattern("p1", description="d", created_at=BASE_AT)
    await master_db.execute(
        "INSERT INTO pattern_promotion_candidates (candidate_id, pattern_id,"
        " occurrence_count, distinct_projects, status, created_at)"
        " VALUES ('c1', 'p1', 5, 5, 'pending', ?)",
        (BASE_AT,),
    )
    assert await store.review_candidate(
        "c1", decision="approved", reviewed_at=BASE_AT, reviewed_by="a"
    )
    assert not await store.review_candidate(
        "c1", decision="rejected", reviewed_at=BASE_AT, reviewed_by="a"
    )
    assert (
        await store.review_candidate(
            "missing", decision="approved", reviewed_at=BASE_AT, reviewed_by="a"
        )
        is False
    )
