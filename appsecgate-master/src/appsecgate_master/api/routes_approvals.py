"""REST-маршруты approval workflows (ADR-0025 §4.1/§7, этап RBAC-4).

Запросы — агрегаты в append-only events (approval_requested/approved/rejected/
withdrawn); read-model — ApprovalStore. Апрувы требуют user-bound identity:
сервисные ключи лишены аппрувов матрицей (§2.4), audit называет человека.
Двухшаговая suppression-цепочка scope=global: maintainer → appsec (§4.1);
только финальный аппрув эмитит lifecycle-эффект (suppressed с request_id).
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from appsecgate_master.aggregate.approvals import APPROVAL_STATES, ApprovalState
from appsecgate_master.api.auth import (
    AuthContext,
    authenticate,
    authorize_project,
    require_permission,
)
from appsecgate_master.api.schemas import (
    ApprovalCreateRequest,
    ApprovalCreateResponse,
    ApprovalDecisionRequest,
    ApprovalDecisionResponse,
    ApprovalResponse,
    ApprovalsResponse,
)
from appsecgate_master.contracts.events import EventType, MasterEvent
from appsecgate_master.security.policy import (
    Permission,
    Principal,
    is_allowed,
    resolve_legacy_principal,
    resolve_user_principal,
)

router = APIRouter()
Authenticated = Annotated[AuthContext, Depends(authenticate)]
Project = Annotated[str, Query(min_length=1)]
RequestPerm = Annotated[Principal, Depends(require_permission(Permission.APPROVAL_REQUEST))]
ViewPerm = Annotated[Principal, Depends(require_permission(Permission.FINDING_VIEW_TEAM))]

# Аппрув/реджект по kind запроса (§4.1): suppression → suppression:approve,
# risk_accept → risk:accept, diff → diff:approve.
_KIND_PERMISSION: dict[str, Permission] = {
    "suppression": Permission.SUPPRESSION_APPROVE,
    "risk_accept": Permission.RISK_ACCEPT,
    "diff": Permission.DIFF_APPROVE,
}


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _approval_response(state: ApprovalState) -> ApprovalResponse:
    return ApprovalResponse(
        request_id=state.request_id,
        project_key=state.project_key,
        kind=state.kind,
        state=state.state,
        chain=state.chain,
        current_step=state.current_step,
        fp=state.fp,
        scope=state.scope,
        branch=state.branch,
        commit=state.commit,
        reason=state.reason,
        expires_at=state.expires_at,
        requester=state.requester,
        created_at=state.created_at,
        resolver=state.resolver,
        resolver_role=state.resolver_role,
        resolved_at=state.resolved_at,
        comment=state.comment,
    )


def _chain_for(kind: str, scope: str | None) -> list[str]:
    """Required approver roles (§4.1): global suppression — двухшаговая цепочка."""
    if kind == "suppression":
        return ["maintainer", "appsec"] if scope == "global" else ["maintainer"]
    if kind == "risk_accept":
        return ["auditor"]
    return ["maintainer"]  # diff: шаг один, роль проверяется матрицей diff:approve


async def _emit_approval_event(
    request: Request,
    *,
    principal: Principal,
    event_type: EventType,
    project_key: str,
    request_id: str,
    payload: ApprovalCreateRequest | None = None,
    chain: list[str] | None = None,
    comment: str | None = None,
    client_event_id: str | None = None,
) -> str:
    """Записать approval-событие в append-only events (снапшот actor/role, §5)."""
    at = _utc_now()
    event = MasterEvent(
        client_event_id=client_event_id or str(uuid.uuid4()),
        project_key=project_key,
        event_type=event_type,
        at=at,
        request_id=request_id,
        approval_kind=payload.kind if payload else None,
        chain=chain,
        fp=payload.fp if payload else None,
        scope=payload.scope if payload else None,
        branch=payload.branch if payload else None,
        commit=payload.commit if payload else None,
        reason=payload.reason if payload else None,
        expires_at=payload.expires_at if payload else None,
        comment=comment,
        actor=principal.id,
        actor_role=principal.role.value,
    )
    return (await request.app.state.events.ingest([event]))[0].outcome


@router.post("/v1/approvals", response_model=ApprovalCreateResponse)
async def create_approval(
    payload: ApprovalCreateRequest,
    request: Request,
    authenticated: Authenticated,
    requester: RequestPerm,
    project: Project = ...,
) -> ApprovalCreateResponse:
    """Создать approval request (approval:request). Idempotent по client_event_id."""
    authorize_project(authenticated, project)
    if payload.kind == "suppression" and not (payload.fp and payload.scope):
        raise HTTPException(status_code=422, detail="suppression requires fp and scope")
    if payload.kind == "risk_accept" and not payload.fp:
        raise HTTPException(status_code=422, detail="risk_accept requires fp")
    if payload.kind == "diff" and not (payload.branch and payload.commit):
        raise HTTPException(status_code=422, detail="diff requires branch and commit")
    if payload.client_event_id is not None:
        row = await request.app.state.db.fetchone(
            "SELECT request_id FROM events WHERE client_event_id = ?",
            (payload.client_event_id,),
        )
        if row is not None:
            # Идемпотентный replay (ADR-0012 §6.6): вернуть исходный запрос.
            existing = await request.app.state.approvals.get(project, str(row["request_id"]))
            assert existing is not None
            return ApprovalCreateResponse(request=_approval_response(existing), outcome="duplicate")
    chain = _chain_for(payload.kind, payload.scope)
    request_id = str(uuid.uuid4())
    outcome = await _emit_approval_event(
        request,
        principal=requester,
        event_type=EventType.APPROVAL_REQUESTED,
        project_key=project,
        request_id=request_id,
        payload=payload,
        chain=chain,
        client_event_id=payload.client_event_id,
    )
    if outcome == "duplicate":
        # Гонка concurrent create (TOCTOU): canonical request_id — из events.
        row = await request.app.state.db.fetchone(
            "SELECT request_id FROM events WHERE client_event_id = ?",
            (payload.client_event_id,),
        )
        assert row is not None
        existing = await request.app.state.approvals.rebuild_request(
            project, str(row["request_id"])
        )
        assert existing is not None
        return ApprovalCreateResponse(request=_approval_response(existing), outcome="duplicate")
    state = await request.app.state.approvals.rebuild_request(project, request_id)
    assert state is not None
    return ApprovalCreateResponse(request=_approval_response(state), outcome=outcome)


@router.get("/v1/approvals", response_model=ApprovalsResponse)
async def list_approvals(
    request: Request,
    authenticated: Authenticated,
    _allowed: ViewPerm,
    project: Project = ...,
    state: str | None = Query(default=None),
    kind: str | None = Query(default=None),
) -> ApprovalsResponse:
    """Очередь запросов (finding:view:team; RLS/authorize_project фильтрует)."""
    authorize_project(authenticated, project)
    if state is not None and state not in APPROVAL_STATES:
        raise HTTPException(status_code=422, detail=f"unknown approval state: {state}")
    states = await request.app.state.approvals.list(project, state=state, kind=kind)
    return ApprovalsResponse(approvals=[_approval_response(item) for item in states])


def _resolve_decision_principal(
    context: AuthContext, project_key: str, permission: Permission
) -> Principal:
    """Principal аппрувера для проекта запроса; сервисные ключи не аппрувят
    (матрица срезает APPROVAL_PERMISSIONS, §2.4)."""
    if context.is_user:
        assert context.user_id is not None
        role_name = context.memberships.get(project_key)
        principal = (
            resolve_user_principal(context.user_id, project_key, role_name)
            if role_name is not None
            else None
        )
    elif context.project_key == project_key:
        principal = resolve_legacy_principal(context.project_key, context.scope, context.key_id)
    else:
        principal = None
    if principal is None or not is_allowed(principal, permission):
        raise HTTPException(status_code=403, detail=f"permission denied: {permission.value}")
    return principal


async def _load_pending(request: Request, request_id: str) -> ApprovalState:
    row = await request.app.state.db.fetchone(
        "SELECT project_key FROM approval_requests WHERE request_id = ?", (request_id,)
    )
    if row is None:
        raise HTTPException(status_code=404, detail=f"unknown request_id: {request_id}")
    state = await request.app.state.approvals.get(str(row["project_key"]), request_id)
    assert state is not None
    return state


async def _decide(
    request: Request,
    authenticated: AuthContext,
    request_id: str,
    decision: str,
    comment: str | None,
) -> ApprovalDecisionResponse:
    state = await _load_pending(request, request_id)
    authorize_project(authenticated, state.project_key)
    if state.state != "PENDING":
        raise HTTPException(status_code=409, detail=f"request is {state.state} (terminal)")
    principal = _resolve_decision_principal(
        authenticated, state.project_key, _KIND_PERMISSION[state.kind]
    )
    if decision == "approve":
        # Двухшаговая suppression-цепочка (§4.1): роль шага строго совпадает;
        # финальный аппрув эмитит lifecycle-эффект.
        step = state.current_step
        if state.kind == "suppression" and principal.role.value != step:
            raise HTTPException(status_code=403, detail=f"current step requires role: {step}")
    event_type = (
        EventType.APPROVAL_APPROVED if decision == "approve" else EventType.APPROVAL_REJECTED
    )
    async with request.app.state.db.transaction():
        await _emit_approval_event(
            request,
            principal=principal,
            event_type=event_type,
            project_key=state.project_key,
            request_id=request_id,
            comment=comment,
        )
        new_state = await request.app.state.approvals.rebuild_request(state.project_key, request_id)
        assert new_state is not None
        emit_effect = (
            decision == "approve"
            and new_state.state == "APPROVED"
            and new_state.kind in {"suppression", "risk_accept"}
        )
        if emit_effect:
            await _emit_lifecycle_effect(request, new_state, principal)
    return ApprovalDecisionResponse(request=_approval_response(new_state))


async def _emit_lifecycle_effect(
    request: Request, state: ApprovalState, principal: Principal
) -> None:
    """Финальный аппрув → lifecycle-событие (§4.2, RBAC-5).

    suppression → suppressed с request_id (только такое ci/global активно в
    fold; edge-originated без APPROVED запроса инертно). risk_accept →
    risk_accepted с request_id (новый терминальный статус RISK_ACCEPTED).
    """
    event_type = EventType.SUPPRESSED if state.kind == "suppression" else EventType.RISK_ACCEPTED
    effect = MasterEvent(
        client_event_id=str(uuid.uuid4()),
        project_key=state.project_key,
        event_type=event_type,
        at=_utc_now(),
        fp=state.fp,
        scope=state.scope,
        reason=state.reason,
        expires_at=state.expires_at,
        request_id=state.request_id,
        created_by=principal.id,
        actor=principal.id,
        actor_role=principal.role.value,
    )
    assert state.fp is not None
    await request.app.state.events.ingest([effect])
    await request.app.state.aggregates.rebuild_keys({(state.project_key, state.fp)})


@router.post("/v1/approvals/{request_id}/approve", response_model=ApprovalDecisionResponse)
async def approve_approval(
    payload: ApprovalDecisionRequest,
    request: Request,
    authenticated: Authenticated,
    request_id: str,
) -> ApprovalDecisionResponse:
    return await _decide(request, authenticated, request_id, "approve", payload.comment)


@router.post("/v1/approvals/{request_id}/reject", response_model=ApprovalDecisionResponse)
async def reject_approval(
    payload: ApprovalDecisionRequest,
    request: Request,
    authenticated: Authenticated,
    request_id: str,
) -> ApprovalDecisionResponse:
    return await _decide(request, authenticated, request_id, "reject", payload.comment)


@router.post("/v1/approvals/{request_id}/withdraw", response_model=ApprovalDecisionResponse)
async def withdraw_approval(
    request: Request,
    authenticated: Authenticated,
    request_id: str,
) -> ApprovalDecisionResponse:
    """Отзыв запроса — только исходный requester, только из PENDING (§4.1)."""
    state = await _load_pending(request, request_id)
    authorize_project(authenticated, state.project_key)
    if state.state != "PENDING":
        raise HTTPException(status_code=409, detail=f"request is {state.state} (terminal)")
    if state.requester != authenticated.actor:
        raise HTTPException(status_code=403, detail="only the original requester can withdraw")
    async with request.app.state.db.transaction():
        await _emit_approval_event(
            request,
            principal=_requester_principal(authenticated, state.project_key),
            event_type=EventType.APPROVAL_WITHDRAWN,
            project_key=state.project_key,
            request_id=request_id,
        )
        new_state = await request.app.state.approvals.rebuild_request(state.project_key, request_id)
    assert new_state is not None
    return ApprovalDecisionResponse(request=_approval_response(new_state))


def _requester_principal(context: AuthContext, project_key: str) -> Principal:
    """Principal для withdraw-события (атрибуция actor; право — requester match)."""
    if context.is_user:
        assert context.user_id is not None
        role_name = context.memberships.get(project_key)
        assert role_name is not None
        principal = resolve_user_principal(context.user_id, project_key, role_name)
    else:
        principal = resolve_legacy_principal(project_key, context.scope, context.key_id)
    assert principal is not None
    return principal
