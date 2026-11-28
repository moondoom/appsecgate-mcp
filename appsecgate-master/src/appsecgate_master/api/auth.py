"""Проектная Bearer-аутентификация master API."""

from __future__ import annotations

import secrets
from typing import Annotated

from fastapi import HTTPException, Request, Security, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from appsecgate_master.api.config import MasterSettings
from appsecgate_master.security.policy import (
    Permission,
    Principal,
    admin_principal,
    is_allowed,
    resolve_legacy_principal,
)

_BEARER = HTTPBearer(auto_error=False)


def _unauthorized() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="missing or invalid bearer token",
        headers={"WWW-Authenticate": "Bearer"},
    )


async def authenticate(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Security(_BEARER)] = None,
) -> str:
    """Вернуть project_key, связанный с API-ключом."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise _unauthorized()
    settings: MasterSettings = request.app.state.settings
    project = None
    if settings.database_url is not None:
        project = await request.app.state.db.authenticate_key(credentials.credentials)
    else:
        for candidate, api_key in settings.api_keys.items():
            if secrets.compare_digest(credentials.credentials, api_key):
                project = candidate
                break
    if project is None:
        raise _unauthorized()
    if settings.database_url is not None:
        from appsecgate_master.storage.postgres import set_project

        set_project(project)
    return project


def authorize_project(authenticated: str, requested: str) -> None:
    if authenticated != requested:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="API key is not authorized for this project",
        )


def _forbidden(permission: Permission) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail=f"permission denied: {permission.value}",
    )


def require_permission(permission: Permission):
    """Deny-by-default проверка role × action (ADR-0025 §2.3, этап RBAC-1).

    Зависит от ``authenticate``: проектный ключ резолвится в legacy principal
    по scope→role mapping (§2.4). Неизвестная роль/грант или отсутствие права
    в матрице → 403. Расширение на user-bound ключи и memberships — RBAC-2.
    """

    async def _dependency(
        authenticated: Annotated[str, Security(authenticate)],
    ) -> Principal:
        principal = resolve_legacy_principal(authenticated)
        if principal is None or not is_allowed(principal, permission):
            raise _forbidden(permission)
        return principal

    return _dependency


def require_admin_permission(permission: Permission):
    """Проверка права для admin-ключей (APPSECGATE_MASTER_ADMIN_KEYS)."""

    async def _dependency(
        admin: Annotated[str, Security(authenticate_admin)],
    ) -> Principal:
        principal = admin_principal()
        if not is_allowed(principal, permission):
            raise _forbidden(permission)
        return principal

    return _dependency


async def authenticate_admin(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Security(_BEARER)] = None,
) -> str:
    """Admin-scope для pattern-library/review (ADR-0011 §10, open question 4).

    Отдельные ключи из APPSECGATE_MASTER_ADMIN_KEYS; project Bearer не подходит.
    Без настроенных admin-ключей эндпоинты закрыты (403).
    """
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise _unauthorized()
    settings: MasterSettings = request.app.state.settings
    for admin_key in settings.admin_keys:
        if secrets.compare_digest(credentials.credentials, admin_key):
            return "admin"
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="admin scope required",
    )
