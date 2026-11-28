"""Проектная Bearer-аутентификация master API."""

from __future__ import annotations

import secrets
from typing import Annotated

from fastapi import HTTPException, Request, Security, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from appsecgate_master.api.config import MasterSettings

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
