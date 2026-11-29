"""RBAC-1 (ADR-0025 §3): матрица роль×право, legacy scope mapping, deny-by-default."""

from __future__ import annotations

from appsecgate_master.security.policy import (
    APPROVAL_PERMISSIONS,
    LEGACY_SCOPE_GRANTS,
    POLICY_VERSION,
    ROLE_PERMISSIONS,
    Permission,
    Principal,
    Role,
    effective_permissions,
    is_allowed,
    resolve_legacy_principal,
)

D, M, S, A, X = Role.DEVELOPER, Role.MAINTAINER, Role.APPSEC, Role.AUDITOR, Role.ADMIN

# Ожидаемая матрица product vision §5.3.1 (lead→maintainer, ciso→auditor)
# + добавления ADR-0025 §3 (event:ingest, approval:request).
EXPECTED: dict[Permission, frozenset[Role]] = {
    Permission.SCAN_RUN: frozenset({D, M, S, A, X}),
    Permission.FINDING_VIEW_OWN: frozenset({D, M, S, A, X}),
    Permission.FINDING_VIEW_TEAM: frozenset({D, M, S, A, X}),
    Permission.FINDING_VIEW_ALL: frozenset({S, A, X}),
    Permission.FINDING_FEEDBACK: frozenset({D, M, S, A, X}),
    Permission.FINDING_TRIAGE: frozenset({M, S, A, X}),
    Permission.FINDING_ASSIGN: frozenset({M, S, A, X}),
    Permission.FINDING_OVERRIDE: frozenset({S, A, X}),
    Permission.SUPPRESSION_CREATE_OWN: frozenset({D, M, S, A, X}),
    Permission.SUPPRESSION_CREATE_TEAM: frozenset({M, S, A, X}),
    Permission.SUPPRESSION_CREATE_ANY: frozenset({S, A, X}),
    Permission.SUPPRESSION_APPROVE: frozenset({M, S, A}),
    Permission.DIFF_APPROVE: frozenset({M, S, A, X}),
    Permission.POLICY_VIEW: frozenset({D, M, S, A, X}),
    Permission.POLICY_EDIT: frozenset({S, X}),
    Permission.POLICY_APPROVE: frozenset({A, X}),
    Permission.METRICS_VIEW_TEAM: frozenset({M, S, A, X}),
    Permission.METRICS_VIEW_ALL: frozenset({S, A, X}),
    Permission.AUDIT_VIEW: frozenset({A, X}),
    Permission.USER_MANAGE: frozenset({X}),
    Permission.KEY_MANAGE: frozenset({X}),
    Permission.RISK_ACCEPT: frozenset({A, X}),
    Permission.APPROVAL_REQUEST: frozenset({D, M, S, X}),
}


def _grants(cells: dict[Permission, frozenset[Role]]) -> dict[Role, frozenset[Permission]]:
    result: dict[Role, set[Permission]] = {role: set() for role in Role}
    for permission, roles in cells.items():
        for role in roles:
            result[role].add(permission)
    return {role: frozenset(perms) for role, perms in result.items()}


def test_policy_version_is_semver():
    assert isinstance(POLICY_VERSION, str)
    major, minor, patch = POLICY_VERSION.split(".")
    assert all(part.isdigit() for part in (major, minor, patch))


def test_matrix_matches_product_vision_verbatim():
    assert ROLE_PERMISSIONS == _grants(EXPECTED)


def test_every_matrix_cell_is_deterministic_allow_or_deny():
    for role in Role:
        for permission, roles in EXPECTED.items():
            principal = Principal(id="user:u1", project_key="proj", role=role, is_service=False)
            assert is_allowed(principal, permission) is (role in roles)


def test_event_ingest_is_service_only_not_in_any_role():
    assert Permission.EVENT_INGEST not in EXPECTED
    for role in Role:
        assert Permission.EVENT_INGEST not in ROLE_PERMISSIONS[role]


def test_service_keys_never_receive_approval_permissions():
    for role in Role:
        service = Principal(id="api-key:k", project_key="proj", role=role, is_service=True)
        assert effective_permissions(service).isdisjoint(APPROVAL_PERMISSIONS)
        user = Principal(id="user:u", project_key="proj", role=role, is_service=False)
        assert effective_permissions(user) >= (ROLE_PERMISSIONS[role] & APPROVAL_PERMISSIONS)


def test_approval_permissions_are_exactly_the_governed_trio():
    assert APPROVAL_PERMISSIONS == frozenset(
        {Permission.SUPPRESSION_APPROVE, Permission.RISK_ACCEPT, Permission.DIFF_APPROVE}
    )


def test_legacy_reader_maps_to_developer_read_without_ingest():
    principal = resolve_legacy_principal("proj", "reader")
    assert principal is not None
    assert principal.role is Role.DEVELOPER
    assert principal.is_service
    assert Permission.FINDING_VIEW_TEAM in effective_permissions(principal)
    assert Permission.EVENT_INGEST not in effective_permissions(principal)
    assert Permission.AUDIT_VIEW not in effective_permissions(principal)


def test_legacy_writer_maps_to_developer_plus_event_ingest():
    principal = resolve_legacy_principal("proj", "writer")
    assert principal is not None
    assert principal.role is Role.DEVELOPER
    assert Permission.EVENT_INGEST in effective_permissions(principal)
    assert Permission.SUPPRESSION_APPROVE not in effective_permissions(principal)


def test_legacy_admin_maps_to_admin_with_event_ingest():
    for scope in ("admin", None):
        principal = resolve_legacy_principal("proj", scope)
        assert principal is not None
        assert principal.role is Role.ADMIN
        assert Permission.EVENT_INGEST in effective_permissions(principal)
        assert Permission.USER_MANAGE in effective_permissions(principal)


def test_unknown_legacy_scope_is_denied_fail_closed():
    assert resolve_legacy_principal("proj", "superuser") is None


def test_legacy_scope_grants_cover_exactly_three_scopes():
    assert set(LEGACY_SCOPE_GRANTS) == {"reader", "writer", "admin"}
