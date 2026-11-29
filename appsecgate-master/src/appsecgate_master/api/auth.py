"""Проектная Bearer-аутентификация master API (ADR-0025 §2.2, RBAC-2).

``authenticate`` резолвит Bearer в ``AuthContext``: сервисный ключ
(project-bound, legacy scope → роль по §2.4) или user-bound ключ
(гранты из ``project_memberships``, §2.5b). Fail-closed 401 на
unknown/revoked/expired ключ (§2.5, ADR-0012 §6.9.5).
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass, field
from typing import Annotated

from fastapi import FastAPI, HTTPException, Request, Security, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from appsecgate_master.api.config import MasterSettings
from appsecgate_master.security.policy import (
    Permission,
    Principal,
    admin_principal,
    is_allowed,
    resolve_legacy_principal,
    resolve_user_principal,
)

_BEARER = HTTPBearer(auto_error=False)


@dataclass(frozen=True, slots=True)
class AuthContext:
    """Результат аутентификации Bearer (ADR-0025 §2.2).

    Сервисный ключ: ``project_key`` привязан, ``user_id`` None.
    User-bound ключ: ``user_id`` задан, гранты в ``memberships``
    (project_key → role_name), привязки к проекту нет.
    """

    actor: str  # api-key:<id> | user:<id> — audit actor (ADR-0012 §6.9.6)
    key_id: str | None
    project_key: str | None
    scope: str | None
    user_id: int | None
    memberships: dict[str, str] = field(default_factory=dict)

    @property
    def is_user(self) -> bool:
        return self.user_id is not None


def _unauthorized() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="missing or invalid bearer token",
        headers={"WWW-Authenticate": "Bearer"},
    )


def _context_from_record(record: dict[str, object], memberships: dict[str, str]) -> AuthContext:
    user_id = record["user_id"]
    if user_id is not None:
        return AuthContext(
            actor=f"user:{user_id}",
            key_id=str(record["key_id"]),
            project_key=None,
            scope=None,
            user_id=int(str(user_id)),
            memberships=memberships,
        )
    return AuthContext(
        actor=f"api-key:{record['key_id']}",
        key_id=str(record["key_id"]),
        project_key=str(record["project_key"]),
        scope=str(record["scope"]) if record["scope"] is not None else None,
        user_id=None,
    )


async def resolve_bearer(app: FastAPI, raw_key: str) -> AuthContext | None:
    """Резолв Bearer-ключа в AuthContext; None — отказ (401, fail-closed).

    Порядок: таблица ``api_keys`` (оба backend'а), затем legacy config-ключи
    из настроек (только SQLite — на PG init_security записывает их в таблицу).
    Revoked/expired ключи дают audit-строку ``auth_revoked``/``auth_expired``
    (ADR-0012 §6.9.5) и отказ.
    """
    settings: MasterSettings = app.state.settings
    record = await app.state.auth.authenticate_key(raw_key)
    if record is not None:
        denial = record.get("denial")
        if denial is not None:
            await app.state.audit.record_auth_event(
                project_key=str(record["project_key"] or "master"),
                key_id=str(record["key_id"]),
                event_type=f"auth_{denial}",
                outcome="rejected",
            )
            return None
        user_id = record["user_id"]
        memberships = (
            await app.state.auth.memberships_for_user(int(str(user_id)))
            if user_id is not None
            else {}
        )
        return _context_from_record(record, memberships)
    if settings.database_url is None:
        # Legacy config-ключи Phase 2 (SQLite): scope не записан →
        # LEGACY_DEFAULT_SCOPE при резолве principal (ADR-0025 §2.4, G4).
        for project, api_key in settings.api_keys.items():
            if secrets.compare_digest(raw_key, api_key):
                return AuthContext(
                    actor=f"api-key:{project}",
                    key_id=None,
                    project_key=project,
                    scope=None,
                    user_id=None,
                )
    return None


def _apply_pg_principal(settings: MasterSettings, context: AuthContext, project: str) -> None:
    """Выставить RLS principal-контекст на PG (ADR-0012 §6.9.4, RBAC-3).

    api_key-ветка: project привязан к ключу. user-ветка: principal_id =
    user_id, current_project = целевой проект запроса — функция
    ``app.current_can_access_project()`` проверяет membership.
    """
    if settings.database_url is None:
        return
    from appsecgate_master.storage.postgres import set_principal

    if context.is_user:
        assert context.user_id is not None
        set_principal("user", str(context.user_id), project)
    else:
        set_principal("api_key", context.key_id or "", project)


async def authenticate(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Security(_BEARER)] = None,
) -> AuthContext:
    """Резолвить Bearer в AuthContext (сервисный или user-bound ключ)."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise _unauthorized()
    context = await resolve_bearer(request.app, credentials.credentials)
    if context is None:
        raise _unauthorized()
    settings: MasterSettings = request.app.state.settings
    if settings.database_url is not None and context.project_key is not None:
        _apply_pg_principal(settings, context, context.project_key)
    return context


def authorize_project(authenticated: AuthContext, requested: str) -> None:
    """Изоляция проекта: сервисный ключ привязан, user — по membership."""
    if authenticated.is_user:
        if requested not in authenticated.memberships:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="user has no grant for this project",
            )
    elif authenticated.project_key != requested:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="API key is not authorized for this project",
        )


def _forbidden(permission: Permission) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail=f"permission denied: {permission.value}",
    )


def _target_project(request: Request) -> str | None:
    """Проект запроса: query-параметр ``project`` или path-параметр."""
    project = request.query_params.get("project")
    if project:
        return project
    path_project = request.path_params.get("project")
    return str(path_project) if path_project else None


def _resolve_principal(
    context: AuthContext, request: Request, permission: Permission
) -> Principal | None:
    """Principal для контекста и целевого проекта (ADR-0025 §2.2/§2.4).

    Сервисный ключ — scope→role mapping по привязанному проекту. User-bound —
    membership-грант запрошенного проекта; для маршрутов без проекта
    (key/pattern management) право проверяется по всем грантам пользователя
    (достаточно одного), изоляция остаётся на route-level authorize_project +
    RLS/изоляции проектов.
    """
    if not context.is_user:
        assert context.project_key is not None
        return resolve_legacy_principal(context.project_key, context.scope, context.key_id)
    assert context.user_id is not None
    project = _target_project(request)
    if project is not None:
        role_name = context.memberships.get(project)
        if role_name is None:
            return None
        return resolve_user_principal(context.user_id, project, role_name)
    principals = [
        principal
        for principal in (
            resolve_user_principal(context.user_id, member_project, role_name)
            for member_project, role_name in context.memberships.items()
        )
        if principal is not None
    ]
    for principal in principals:
        if is_allowed(principal, permission):
            return principal
    return principals[0] if principals else None


def require_permission(permission: Permission):
    """Deny-by-default проверка role × action (ADR-0025 §2.3, этапы RBAC-1/2).

    Неизвестная роль, отсутствие гранта на целевой проект или отсутствие
    права в матрице → 403.
    """

    async def _dependency(
        request: Request,
        authenticated: Annotated[AuthContext, Security(authenticate)],
    ) -> Principal:
        principal = _resolve_principal(authenticated, request, permission)
        if principal is None or not is_allowed(principal, permission):
            raise _forbidden(permission)
        # User-bound ключ: RLS-контекст выставляется на целевой проект
        # запроса (сервисный контекст уже выставлен в authenticate).
        if authenticated.is_user and principal.project_key is not None:
            settings: MasterSettings = request.app.state.settings
            _apply_pg_principal(settings, authenticated, principal.project_key)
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
