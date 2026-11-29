"""Единый источник правды RBAC-политики master (ADR-0025 §3, этап RBAC-1).

Матрица product vision §5.3.1 в версионированном коде: изменение матрицы =
code change + bump ``POLICY_VERSION``. Runtime-редактируемая политика
отвергнута (ADR-0025 §3): нужен стабильный, reviewable артефакт.

RLS/изоляция проектов не меняется (ADR-0012 §6.9); этот модуль — второй
слой: role × action, deny-by-default (ADR-0025 §2.3).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum

POLICY_VERSION = "1.2.0"


class Role(StrEnum):
    """Пять ролей ADR-0025 §2.1 (lead→maintainer, ciso→auditor)."""

    DEVELOPER = "developer"
    MAINTAINER = "maintainer"
    APPSEC = "appsec"
    AUDITOR = "auditor"
    ADMIN = "admin"


class Permission(StrEnum):
    """Права матрицы §5.3.1 + добавления ADR-0025 §3.

    ``EVENT_INGEST`` и ``APPROVAL_REQUEST`` — дополнения к матрице:
    первое — service-only (выдаётся через scope, не через роль),
    второе — явное право на создание approval request (ADR-0025 §3).
    """

    SCAN_RUN = "scan:run"
    FINDING_VIEW_OWN = "finding:view:own"
    FINDING_VIEW_TEAM = "finding:view:team"
    FINDING_VIEW_ALL = "finding:view:all"
    FINDING_FEEDBACK = "finding:feedback"
    FINDING_TRIAGE = "finding:triage"
    FINDING_ASSIGN = "finding:assign"
    FINDING_OVERRIDE = "finding:override"
    SUPPRESSION_CREATE_OWN = "suppression:create:own"
    SUPPRESSION_CREATE_TEAM = "suppression:create:team"
    SUPPRESSION_CREATE_ANY = "suppression:create:any"
    SUPPRESSION_APPROVE = "suppression:approve"
    DIFF_APPROVE = "diff:approve"
    POLICY_VIEW = "policy:view"
    POLICY_EDIT = "policy:edit"
    POLICY_APPROVE = "policy:approve"
    METRICS_VIEW_TEAM = "metrics:view:team"
    METRICS_VIEW_ALL = "metrics:view:all"
    AUDIT_VIEW = "audit:view"
    USER_MANAGE = "user:manage"
    RISK_ACCEPT = "risk:accept"
    EVENT_INGEST = "event:ingest"
    APPROVAL_REQUEST = "approval:request"
    # Управление API-ключами (ADR-0025 §2.5, RBAC-2): только admin.
    KEY_MANAGE = "key:manage"


_ALL_ROLES = frozenset(Role)

_READ_ROLES = frozenset({Role.APPSEC, Role.AUDITOR, Role.ADMIN})
_TEAM_ROLES = frozenset({Role.MAINTAINER, Role.APPSEC, Role.AUDITOR, Role.ADMIN})
_EXPERT_ROLES = frozenset({Role.APPSEC, Role.AUDITOR, Role.ADMIN})


def _grants(cells: dict[Permission, frozenset[Role]]) -> dict[Role, frozenset[Permission]]:
    """Инвертировать матрицу «право → роли» в «роль → права» (deny-by-default)."""
    result: dict[Role, set[Permission]] = {role: set() for role in Role}
    for permission, roles in cells.items():
        for role in roles:
            result[role].add(permission)
    return {role: frozenset(perms) for role, perms in result.items()}


_MATRIX: dict[Permission, frozenset[Role]] = {
    Permission.SCAN_RUN: _ALL_ROLES,
    Permission.FINDING_VIEW_OWN: _ALL_ROLES,
    Permission.FINDING_VIEW_TEAM: _ALL_ROLES,
    Permission.FINDING_VIEW_ALL: _READ_ROLES,
    Permission.FINDING_FEEDBACK: _ALL_ROLES,
    Permission.FINDING_TRIAGE: _TEAM_ROLES,
    Permission.FINDING_ASSIGN: _TEAM_ROLES,
    Permission.FINDING_OVERRIDE: _EXPERT_ROLES,
    Permission.SUPPRESSION_CREATE_OWN: _ALL_ROLES,
    Permission.SUPPRESSION_CREATE_TEAM: _TEAM_ROLES,
    Permission.SUPPRESSION_CREATE_ANY: _EXPERT_ROLES,
    Permission.SUPPRESSION_APPROVE: frozenset({Role.MAINTAINER, Role.APPSEC, Role.AUDITOR}),
    Permission.DIFF_APPROVE: _TEAM_ROLES,
    Permission.POLICY_VIEW: _ALL_ROLES,
    Permission.POLICY_EDIT: frozenset({Role.APPSEC, Role.ADMIN}),
    Permission.POLICY_APPROVE: frozenset({Role.AUDITOR, Role.ADMIN}),
    Permission.METRICS_VIEW_TEAM: _TEAM_ROLES,
    Permission.METRICS_VIEW_ALL: _EXPERT_ROLES,
    Permission.AUDIT_VIEW: frozenset({Role.AUDITOR, Role.ADMIN}),
    Permission.USER_MANAGE: frozenset({Role.ADMIN}),
    Permission.KEY_MANAGE: frozenset({Role.ADMIN}),
    Permission.RISK_ACCEPT: frozenset({Role.AUDITOR, Role.ADMIN}),
    # Запросы создают Developer/Maintainer/AppSec (ADR-0025 §4.1); admin —
    # escape hatch; auditor только аттестует, не запрашивает.
    Permission.APPROVAL_REQUEST: frozenset(
        {Role.DEVELOPER, Role.MAINTAINER, Role.APPSEC, Role.ADMIN}
    ),
    # EVENT_INGEST намеренно отсутствует: service-only, выдаётся через
    # legacy scope (ADR-0025 §2.4), ни одна роль его не несёт.
}

ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = _grants(_MATRIX)

# ADR-0025 §5 (RBAC-6, fold rule 7): ранг роли для decision-class событий.
# Вышестоящая роль побеждает независимо от at; ранг берётся из снапшота
# actor_role в payload события (demotion не переписывает историю). События
# без снапшота (edge-originated) — ранг 0. Scan-originated события никогда
# не взвешиваются — ground truth.
ROLE_RANK: dict[Role, int] = {
    Role.ADMIN: 5,
    Role.AUDITOR: 4,
    Role.APPSEC: 3,
    Role.MAINTAINER: 2,
    Role.DEVELOPER: 1,
}


def decision_rank(role_name: str | None) -> int:
    """Ранг actor_role-снапшота; неизвестная/отсутствующая роль → 0."""
    if role_name is None:
        return 0
    try:
        return ROLE_RANK[Role(role_name)]
    except ValueError:
        return 0


# Апрувы требуют user-bound identity (ADR-0025 §2.4): сервисные ключи
# никогда не аппрувят, чтобы audit всегда называл человека-аппрувера.
APPROVAL_PERMISSIONS = frozenset(
    {Permission.SUPPRESSION_APPROVE, Permission.RISK_ACCEPT, Permission.DIFF_APPROVE}
)

# Обратная совместимость ADR-0025 §2.4: Phase 2 scope → роль + сервисные
# доп. права. Ключи Phase 2 без записанного scope — full-access, им
# соответствует дефолт "admin" (поведение не меняется, goal G4).
LEGACY_DEFAULT_SCOPE = "admin"
LEGACY_SCOPE_GRANTS: dict[str, tuple[Role, frozenset[Permission]]] = {
    "reader": (Role.DEVELOPER, frozenset()),
    "writer": (Role.DEVELOPER, frozenset({Permission.EVENT_INGEST})),
    "admin": (Role.ADMIN, frozenset({Permission.EVENT_INGEST})),
}


@dataclass(frozen=True, slots=True)
class Principal:
    """Авторизованный субъект (ADR-0025 §2.2): api_key:<id> или user:<id>."""

    id: str
    project_key: str | None
    role: Role
    is_service: bool
    extra_permissions: frozenset[Permission] = field(default_factory=frozenset)


def effective_permissions(principal: Principal) -> frozenset[Permission]:
    """Итоговые права: роль + service-доп. права − апрувы для сервисных."""
    permissions = ROLE_PERMISSIONS[principal.role] | principal.extra_permissions
    if principal.is_service:
        permissions = permissions - APPROVAL_PERMISSIONS
    return permissions


def is_allowed(principal: Principal, permission: Permission) -> bool:
    return permission in effective_permissions(principal)


def resolve_legacy_principal(
    project_key: str, scope: str | None = None, key_id: str | None = None
) -> Principal | None:
    """Сервисный principal из legacy API-ключа (ADR-0025 §2.4).

    Неизвестный scope → None (fail-closed). Отсутствующий scope →
    ``LEGACY_DEFAULT_SCOPE``: ключи Phase 2 — full-access, поведение
    сохраняется; fallback заменяется записанным scope, как только он
    зафиксирован в ``api_keys`` (RBAC-2). ``key_id`` — атрибуция audit
    actor'а (§2.5); без него id выводится из project_key (старое поведение).
    """
    grant = LEGACY_SCOPE_GRANTS.get(scope or LEGACY_DEFAULT_SCOPE)
    if grant is None:
        return None
    role, extra = grant
    return Principal(
        id=f"api-key:{key_id or project_key}",
        project_key=project_key,
        role=role,
        is_service=True,
        extra_permissions=extra,
    )


def resolve_user_principal(
    user_id: int | str, project_key: str, role_name: str
) -> Principal | None:
    """User-bound principal из membership-гранта (ADR-0025 §2.2).

    Неизвестная роль → None (fail-closed, deny-by-default §2.3). Апрувы
    доступны только user-bound identity (§2.4): ``is_service=False``,
    поэтому ``effective_permissions`` не срезает ``APPROVAL_PERMISSIONS``.
    """
    try:
        role = Role(role_name)
    except ValueError:
        return None
    return Principal(
        id=f"user:{user_id}",
        project_key=project_key,
        role=role,
        is_service=False,
    )


def admin_principal() -> Principal:
    """Principal для admin-ключей (APPSECGATE_MASTER_ADMIN_KEYS, ADR-0011 §10)."""
    return Principal(
        id="admin",
        project_key=None,
        role=Role.ADMIN,
        is_service=True,
    )
