"""REST-маршруты master API (ADR-0004 §5.2)."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse

from appsecgate_master.aggregate.state import STATUSES, FindingState
from appsecgate_master.api.auth import authenticate, authenticate_admin, authorize_project
from appsecgate_master.api.schemas import (
    AuditResponse,
    ConfigResponse,
    EventsRequest,
    EventsResponse,
    FindingResponse,
    FindingsResponse,
    HealthResponse,
    IngestOutcomeResponse,
    PatternLibraryResponse,
    PatternPatchRequest,
    PatternResponse,
    PromotionCandidateResponse,
    PromotionCandidatesResponse,
    RepoStatusResponse,
    ReviewRequest,
    ReviewResponse,
    ScanCountersResponse,
    ScanDetailResponse,
    ScanRunResponse,
    ScansResponse,
    SuppressionResponse,
    SuppressionsResponse,
    TrendPoint,
    TrendsResponse,
)
from appsecgate_master.contracts.events import EventType

router = APIRouter()
Authenticated = Annotated[str, Depends(authenticate)]
Admin = Annotated[str, Depends(authenticate_admin)]
Project = Annotated[str, Query(min_length=1)]


def _utc_datetime(value: str) -> datetime:
    normalized = f"{value[:-1]}+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="since must be UTC ISO-8601") from exc
    if parsed.tzinfo is None or parsed.utcoffset() != UTC.utcoffset(None):
        raise HTTPException(status_code=422, detail="since must be UTC ISO-8601")
    return parsed


def _is_expired(state: FindingState) -> bool:
    if state.suppression_expires_at is None:
        return False
    return _utc_datetime(state.suppression_expires_at) <= datetime.now(UTC)


@router.post("/v1/events", response_model=EventsResponse)
async def push_events(
    payload: EventsRequest,
    request: Request,
    authenticated: Authenticated,
) -> JSONResponse:
    if any(event.project_key != authenticated for event in payload.events):
        authorize_project(authenticated, "another-project")

    async with request.app.state.db.transaction():
        outcomes = await request.app.state.events.ingest(payload.events)
        keys = {
            (event.project_key, event.fp)
            for event, outcome in zip(payload.events, outcomes, strict=True)
            if outcome.outcome in {"accepted", "duplicate"} and event.fp is not None
        }
        if keys:
            await request.app.state.aggregates.rebuild_keys(keys)
        # ADR-0011: scan-level события материализуются в scan_runs/advisory.
        scan_run_ids = {
            event.scan_run_id
            for event, outcome in zip(payload.events, outcomes, strict=True)
            if outcome.outcome in {"accepted", "duplicate"} and event.scan_run_id is not None
        }
        if scan_run_ids:
            project = payload.events[0].project_key  # один проект — проверено выше
            await request.app.state.scan_runs.rebuild_runs(project, scan_run_ids)

    response = EventsResponse(
        outcomes=[
            IngestOutcomeResponse(
                client_event_id=outcome.client_event_id,
                outcome=outcome.outcome,
            )
            for outcome in outcomes
        ]
    )
    rejected = any(outcome.outcome.startswith("rejected:") for outcome in outcomes)
    return JSONResponse(
        status_code=status.HTTP_400_BAD_REQUEST if rejected else status.HTTP_200_OK,
        content=response.model_dump(mode="json"),
    )


@router.get("/v1/findings", response_model=FindingsResponse)
async def list_findings(
    request: Request,
    authenticated: Authenticated,
    project: Project = ...,
    state: str | None = Query(default=None),
    branch: str | None = Query(default=None, min_length=1),
    commit: str | None = Query(default=None, min_length=1),
) -> FindingsResponse:
    authorize_project(authenticated, project)
    if state is not None and state not in STATUSES:
        raise HTTPException(status_code=422, detail=f"unknown finding state: {state}")
    states = await request.app.state.aggregates.list_states(
        project, status=state, branch=branch, commit=commit
    )
    return FindingsResponse(
        project=project,
        findings=[FindingResponse.model_validate(item) for item in states],
    )


@router.get("/v1/suppressions", response_model=SuppressionsResponse)
async def list_suppressions(
    request: Request,
    authenticated: Authenticated,
    project: Project = ...,
) -> SuppressionsResponse:
    authorize_project(authenticated, project)
    states = await request.app.state.aggregates.list_states(project, status="SUPPRESSED")
    suppressions = [
        SuppressionResponse(
            fp=item.fp,
            scope=item.suppression_scope,
            reason=item.suppress_reason,
            expires_at=item.suppression_expires_at,
            suppressed_at=item.suppressed_at,
        )
        for item in states
        if item.suppression_scope in {"ci", "global"} and not _is_expired(item)
    ]
    return SuppressionsResponse(project=project, suppressions=suppressions)


@router.get("/v1/config", response_model=ConfigResponse)
async def get_config(
    request: Request,
    authenticated: Authenticated,
    project: Project = ...,
) -> ConfigResponse:
    authorize_project(authenticated, project)
    events = await request.app.state.events.list_events(project_key=project)
    policies = [event for event in events if event.event_type is EventType.CONFIG_POLICY]
    latest = policies[-1] if policies else None
    return ConfigResponse(
        project=project,
        policy=latest.policy if latest else None,
        at=latest.at if latest else None,
    )


@router.get("/v1/audit", response_model=AuditResponse)
async def get_audit(
    request: Request,
    authenticated: Authenticated,
    project: Project = ...,
    since: str | None = Query(default=None),
    limit: int = Query(default=1000, ge=1, le=10000),
) -> AuditResponse:
    authorize_project(authenticated, project)
    if since is not None:
        _utc_datetime(since)
    rows = await request.app.state.audit.list(project_key=project, since=since, limit=limit)
    return AuditResponse(project=project, audit=rows)


@router.get("/healthz", response_model=HealthResponse)
async def health() -> HealthResponse:
    return HealthResponse(status="ok")


# --- ADR-0011 §10: scan_run observability API ------------------------------


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _scan_response(row: dict[str, Any]) -> ScanRunResponse:
    return ScanRunResponse(
        scan_run_id=row["scan_run_id"],
        project_key=row["project_key"],
        branch=row["branch"],
        commit_sha=row["commit_sha"],
        scope=row["scope"],
        started_at=row["started_at"],
        completed_at=row["completed_at"],
        status=row["status"],
        llm_model=row["llm_model"],
        llm_backend=row["llm_backend"],
        agent_version=row["agent_version"],
        mcp_version=row["mcp_version"],
        scanner_versions=json.loads(row["scanner_versions_json"] or "{}"),
        ruleset_hash=row["ruleset_hash"],
        verdict=row["verdict"],
        verdict_reason=(
            json.loads(row["verdict_reason_json"]) if row["verdict_reason_json"] else None
        ),
        warnings=json.loads(row["warnings_json"]) if row["warnings_json"] else None,
    )


@router.get("/v1/repo-status", response_model=RepoStatusResponse)
async def repo_status(
    request: Request,
    authenticated: Authenticated,
    project: Project = ...,
    branch: str | None = Query(default=None, min_length=1),
) -> RepoStatusResponse:
    """Последний детерминированный verdict репозитория (ADR-0011 G2)."""
    authorize_project(authenticated, project)
    store = request.app.state.scan_runs
    latest = await store.latest_completed(project, branch=branch)
    if latest is None:
        return RepoStatusResponse(
            project=project,
            branch=branch,
            verdict="unknown",
            scan_run_id=None,
            completed_at=None,
            commit=None,
            prev_verdict=None,
            changed_at=None,
        )
    prev = await store.previous_completed(project, branch=branch, before=latest["completed_at"])
    # changed_at — начало текущей серии verdict (последняя смена), шаг ≤ 100.
    changed_at = latest["completed_at"]
    cursor = prev
    steps = 0
    while cursor is not None and cursor["verdict"] == latest["verdict"] and steps < 100:
        changed_at = cursor["completed_at"]
        cursor = await store.previous_completed(
            project, branch=branch, before=cursor["completed_at"]
        )
        steps += 1
    return RepoStatusResponse(
        project=project,
        branch=branch,
        verdict=latest["verdict"] or "unknown",
        scan_run_id=latest["scan_run_id"],
        completed_at=latest["completed_at"],
        commit=latest["commit_sha"],
        prev_verdict=prev["verdict"] if prev else None,
        changed_at=changed_at,
    )


@router.get("/v1/scans", response_model=ScansResponse)
async def list_scans(
    request: Request,
    authenticated: Authenticated,
    project: Project = ...,
    branch: str | None = Query(default=None, min_length=1),
    since: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=1000),
) -> ScansResponse:
    authorize_project(authenticated, project)
    if since is not None:
        _utc_datetime(since)
    rows = await request.app.state.scan_runs.list_scans(
        project, branch=branch, since=since, limit=limit
    )
    return ScansResponse(project=project, scans=[_scan_response(row) for row in rows])


@router.get("/v1/scans/{scan_run_id}", response_model=ScanDetailResponse)
async def get_scan(
    request: Request,
    authenticated: Authenticated,
    scan_run_id: str,
    project: Project = ...,
) -> ScanDetailResponse:
    authorize_project(authenticated, project)
    store = request.app.state.scan_runs
    row = await store.get_scan(project, scan_run_id)
    if row is None:
        raise HTTPException(status_code=404, detail=f"unknown scan_run_id: {scan_run_id}")
    summaries = await store.get_summaries(scan_run_id)
    triage = summaries["triage_summary"]
    project_summary = summaries["project_summary"]
    assessments = [
        {**item, "advisory": True, "source_llm": item.get("source") == "llm"}
        for item in summaries["assessments"]
    ]
    return ScanDetailResponse(
        project=project,
        scan=_scan_response(row),
        triage_summary={**triage, "advisory": True} if triage else None,
        project_summary={**project_summary, "advisory": True} if project_summary else None,
        assessments=assessments,
    )


@router.get("/v1/scans/{scan_run_id}/counters", response_model=ScanCountersResponse)
async def get_scan_counters(
    request: Request,
    authenticated: Authenticated,
    scan_run_id: str,
    project: Project = ...,
) -> ScanCountersResponse:
    authorize_project(authenticated, project)
    row = await request.app.state.scan_runs.get_scan(project, scan_run_id)
    if row is None:
        raise HTTPException(status_code=404, detail=f"unknown scan_run_id: {scan_run_id}")
    return ScanCountersResponse(
        project=project,
        scan_run_id=scan_run_id,
        counters=json.loads(row["counters_json"] or "{}"),
    )


def _metric_value(counters: dict[str, Any], metric: str) -> Any:
    node: Any = counters
    for part in metric.split("."):
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return node


@router.get("/v1/projects/{project}/trends", response_model=TrendsResponse)
async def project_trends(
    request: Request,
    authenticated: Authenticated,
    project: str,
    metric: str = Query(min_length=1),
    since: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=1000),
) -> TrendsResponse:
    """Тренд счётчика (dotted path по counters) + compliance по паттернам (§10)."""
    authorize_project(authenticated, project)
    if since is not None:
        _utc_datetime(since)
    store = request.app.state.scan_runs
    rows = await store.list_scans(project, since=since, limit=limit)
    points = []
    for row in reversed(rows):  # хронологический порядок
        if row["completed_at"] is None:
            continue
        value = _metric_value(json.loads(row["counters_json"] or "{}"), metric)
        points.append(
            TrendPoint(
                scan_run_id=row["scan_run_id"], completed_at=row["completed_at"], value=value
            )
        )
    assessments = await store.assessment_trend(project, since=since)
    return TrendsResponse(project=project, metric=metric, points=points, assessments=assessments)


@router.get("/v1/pattern-library", response_model=PatternLibraryResponse)
async def pattern_library(
    request: Request,
    authenticated: Authenticated,
    status_filter: str | None = Query(default=None, alias="status"),
) -> PatternLibraryResponse:
    """Библиотека паттернов для edge sync (ADR-0011 §7.1)."""
    rows = await request.app.state.patterns.list_patterns(status=status_filter)
    return PatternLibraryResponse(patterns=[PatternResponse(**row) for row in rows])


@router.patch("/v1/pattern-library/{pattern_id}", response_model=PatternResponse)
async def patch_pattern(
    request: Request,
    admin: Admin,
    pattern_id: str,
    payload: PatternPatchRequest,
) -> PatternResponse:
    """Обновить/создать паттерн (admin, ADR-0011 §10)."""
    store = request.app.state.patterns
    existing = await store.get_pattern(pattern_id)
    if existing is None and not payload.description:
        raise HTTPException(
            status_code=404, detail="unknown pattern_id (description required to create)"
        )
    base = existing or {}
    status_value = payload.status or base.get("status") or "active"
    promoted_at = base.get("promoted_at")
    if status_value == "promoted" and promoted_at is None:
        promoted_at = _utc_now_iso()
    await store.upsert_pattern(
        pattern_id,
        description=payload.description or base.get("description") or "",
        cwe_refs=payload.cwe_refs if payload.cwe_refs is not None else base.get("cwe_refs"),
        detection_hint=(
            payload.detection_hint
            if payload.detection_hint is not None
            else base.get("detection_hint")
        ),
        deterministic_rule_id=(
            payload.deterministic_rule_id
            if payload.deterministic_rule_id is not None
            else base.get("deterministic_rule_id")
        ),
        status=status_value,
        created_at=base.get("created_at") or _utc_now_iso(),
        promoted_at=promoted_at,
    )
    row = await store.get_pattern(pattern_id)
    assert row is not None
    return PatternResponse(**row)


@router.get("/v1/pattern-promotion/candidates", response_model=PromotionCandidatesResponse)
async def promotion_candidates(
    request: Request,
    authenticated: Authenticated,
    status_filter: str | None = Query(default=None, alias="status"),
) -> PromotionCandidatesResponse:
    rows = await request.app.state.patterns.list_candidates(status=status_filter)
    return PromotionCandidatesResponse(
        candidates=[
            PromotionCandidateResponse(
                candidate_id=row["candidate_id"],
                pattern_id=row["pattern_id"],
                occurrence_count=row["occurrence_count"],
                distinct_projects=row["distinct_projects"],
                evidence_sample=(
                    json.loads(row["evidence_sample_json"]) if row["evidence_sample_json"] else None
                ),
                status=row["status"],
                created_at=row["created_at"],
                reviewed_at=row["reviewed_at"],
                reviewed_by=row["reviewed_by"],
            )
            for row in rows
        ]
    )


@router.post("/v1/pattern-promotion/{candidate_id}/review", response_model=ReviewResponse)
async def review_promotion_candidate(
    request: Request,
    admin: Admin,
    candidate_id: str,
    payload: ReviewRequest,
) -> ReviewResponse:
    """Human review кандидата на промоушен (ADR-0011 §7.2; детектор — RSS-7)."""
    decision = "approved" if payload.decision == "approve" else "rejected"
    updated = await request.app.state.patterns.review_candidate(
        candidate_id,
        decision=decision,
        reviewed_at=_utc_now_iso(),
        reviewed_by=payload.reviewed_by,
    )
    if not updated:
        raise HTTPException(status_code=404, detail=f"no pending candidate: {candidate_id}")
    return ReviewResponse(candidate_id=candidate_id, status=decision)
