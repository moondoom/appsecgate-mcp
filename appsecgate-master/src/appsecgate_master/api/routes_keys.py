"""REST-маршруты управления API-ключами (ADR-0025 §2.5, этап RBAC-2).

Admin-only (``key:manage``), deny-by-default. Сервисные ключи для CI-агентов:
``project_key``+``scope``, обязательный ``expires_at`` ≤ 90 дней (§2.5a).
User-bound ключи для workstation-агентов: ``user_id``, гранты наследуются из
project_memberships (§2.5b). Self-service отсутствует: создание проверяет
scope ceiling — гранты нового ключа не выше эффективных прав создателя (§2.5).
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from appsecgate_master.api.auth import authenticate, require_permission
from appsecgate_master.api.routes import _utc_datetime
from appsecgate_master.api.schemas import (
    KeyCreateRequest,
    KeyCreateResponse,
    KeyResponse,
    KeyRevokeResponse,
    KeysResponse,
)
from appsecgate_master.security.policy import (
    LEGACY_SCOPE_GRANTS,
    POLICY_VERSION,
    Permission,
    Principal,
    Role,
)
from appsecgate_master.storage.stores.auth import generate_raw_key, new_key_id, utc_now_iso

router = APIRouter()
Authenticated = Annotated[object, Depends(authenticate)]
KeyManage = Annotated[Principal, Depends(require_permission(Permission.KEY_MANAGE))]

# §2.5a: долгоживущие CI-ключи — не более 90 дней (ротация документируется).
_MAX_KEY_LIFETIME = timedelta(days=90)


def _key_response(record: dict[str, object]) -> KeyResponse:
    return KeyResponse(
        key_id=str(record["key_id"]),
        project_key=str(record["project_key"]) if record["project_key"] is not None else None,
        user_id=int(str(record["user_id"])) if record["user_id"] is not None else None,
        scope=str(record["scope"]) if record["scope"] is not None else None,
        label=str(record["label"]),
        created_by=str(record["created_by"]),
        created_at=str(record["created_at"]),
        expires_at=str(record["expires_at"]) if record["expires_at"] is not None else None,
        revoked_at=str(record["revoked_at"]) if record["revoked_at"] is not None else None,
        scan_run_id=str(record["scan_run_id"]) if record["scan_run_id"] is not None else None,
    )


def role_permissions(role: Role) -> frozenset[Permission]:
    from appsecgate_master.security.policy import ROLE_PERMISSIONS

    return ROLE_PERMISSIONS[role]


def _validate_payload(request: Request, payload: KeyCreateRequest) -> None:
    service = payload.project_key is not None
    bound = payload.user_id is not None
    if service == bound:
        raise HTTPException(
            status_code=422, detail="exactly one of project_key or user_id is required"
        )
    if payload.scope is not None and not service:
        raise HTTPException(status_code=422, detail="scope applies to service keys only")
    if payload.expires_at is None:
        if service:
            raise HTTPException(
                status_code=422,
                detail="expires_at is required for service keys (ADR-0025 §2.5a)",
            )
    else:
        expires = _utc_datetime(payload.expires_at)
        if expires <= datetime.now(UTC):
            raise HTTPException(status_code=422, detail="expires_at must be in the future")
        if service and expires > datetime.now(UTC) + _MAX_KEY_LIFETIME:
            raise HTTPException(
                status_code=422, detail="expires_at must be ≤ 90 days (ADR-0025 §2.5a)"
            )


@router.post("/v1/keys", response_model=KeyCreateResponse)
async def create_key(
    payload: KeyCreateRequest,
    request: Request,
    creator: KeyManage,
) -> KeyCreateResponse:
    """Выпуск ключа админом (§2.5): scope ceiling ≤ прав создателя, audit."""
    _validate_payload(request, payload)
    if payload.user_id is not None:
        user = await request.app.state.auth.get_user(payload.user_id)
        if user is None:
            raise HTTPException(status_code=404, detail=f"unknown user_id: {payload.user_id}")
    else:
        role, extra = LEGACY_SCOPE_GRANTS[payload.scope or "admin"]
        new_permissions = role_permissions(role) | extra
        # Scope ceiling (§2.5a): сервисный ключ никогда не получает прав выше
        # роли создателя — эскалация закрыта конструктивно. Потолок —
        # ролевые права создателя без service-срезки аппрувов: admin выдаёт
        # ключи, при этом сам сервисный ключ аппрувить не может (§2.4).
        ceiling = role_permissions(creator.role) | creator.extra_permissions
        if not new_permissions <= ceiling:
            raise HTTPException(status_code=403, detail="scope ceiling exceeded")
    # User-bound ключ (§2.5b) не несёт собственного scope: гранты — только
    # из project_memberships пользователя, ими управляет user:manage; ключ
    # никогда не превышает гранты своего пользователя конструктивно.
    key_id = new_key_id()
    raw_key = generate_raw_key()
    await request.app.state.auth.create_key(
        key_id=key_id,
        raw_key=raw_key,
        project_key=payload.project_key,
        user_id=payload.user_id,
        scope=payload.scope,
        label=payload.label,
        created_by=creator.id,
        expires_at=payload.expires_at,
        scan_run_id=payload.scan_run_id,
    )
    record = await request.app.state.auth.get_key(key_id)
    assert record is not None
    await request.app.state.audit.record_auth_event(
        project_key=payload.project_key or creator.project_key or "master",
        key_id=key_id,
        event_type="auth_key_issued",
        outcome=f"by:{creator.id};policy:{POLICY_VERSION}",
    )
    return KeyCreateResponse(key=raw_key, record=_key_response(record))


@router.get("/v1/keys", response_model=KeysResponse)
async def list_keys(
    request: Request,
    _allowed: KeyManage,
    project: str | None = Query(default=None, min_length=1),
    user_id: int | None = Query(default=None),
) -> KeysResponse:
    """Редактированный список ключей (raw/hash не возвращаются)."""
    rows = await request.app.state.auth.list_keys(project_key=project, user_id=user_id)
    return KeysResponse(keys=[_key_response(row) for row in rows])


@router.get("/v1/keys/{key_id}", response_model=KeyResponse)
async def get_key(request: Request, _allowed: KeyManage, key_id: str) -> KeyResponse:
    record = await request.app.state.auth.get_key(key_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"unknown key_id: {key_id}")
    return _key_response(record)


@router.post("/v1/keys/{key_id}/revoke", response_model=KeyRevokeResponse)
async def revoke_key(request: Request, creator: KeyManage, key_id: str) -> KeyRevokeResponse:
    """Отзыв ключа: revoked_at + audit auth_key_revoked (§2.5)."""
    record = await request.app.state.auth.get_key(key_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"unknown key_id: {key_id}")
    if record["revoked_at"] is not None:
        raise HTTPException(status_code=409, detail="key is already revoked")
    revoked_at = utc_now_iso()
    await request.app.state.auth.revoke_key(key_id, revoked_at)
    await request.app.state.audit.record_auth_event(
        project_key=str(record["project_key"] or creator.project_key or "master"),
        key_id=key_id,
        event_type="auth_key_revoked",
        outcome=f"by:{creator.id};policy:{POLICY_VERSION}",
    )
    return KeyRevokeResponse(key_id=key_id, revoked_at=revoked_at)
