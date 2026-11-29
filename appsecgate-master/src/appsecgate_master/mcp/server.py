from __future__ import annotations

import asyncio
import hashlib
import time
from typing import Any

from fastapi import FastAPI
from fastmcp import FastMCP
from fastmcp.server.dependencies import CurrentRequest
from starlette.middleware import Middleware as ASGIMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

from appsecgate_master.api.auth import AuthContext, resolve_bearer
from appsecgate_master.security.policy import (
    Permission,
    is_allowed,
    resolve_legacy_principal,
    resolve_user_principal,
)
from appsecgate_master.storage.postgres import set_principal
from appsecgate_master.storage.query import run_query

_REQUEST = CurrentRequest()
# Версия column-allowlist'ов describe_schema: bump при любом изменении
# _SCHEMA (semver-дата; consumers могут pin'ить ожидания схемы).
_SCHEMA_VERSION = "2026-11-29.2"
_SCHEMA = {
    "v_triage_verdicts": [
        "project_key",
        "fp",
        "verdict_id",
        "run_id",
        "verdict",
        "confidence",
        "confidence_level",
        "model_confidence_level",
        "model_verdict",
        "downgrade_reason",
        "evidence_basis",
        "evidence_quote",
        "source_file",
        "start_line",
        "end_line",
        "read_event_id",
        "quote_hash",
        "reasoning",
        "prompt_mode",
        "verdict_source",
        "actor_id",
        "revision_reason",
        "review_status",
        "scanner",
        "rule_id",
        "ruleset_hash",
        "rule_hash",
        "rule_hash_status",
        "package",
        "ecosystem",
        "cve_id",
        "explanation",
        "evidence",
        "agent_version",
        "model",
        "created_at",
        "at",
    ],
    "v_triage_knowledge": [
        "verdict_id",
        "verdict",
        "rule_id",
        "package",
        "ecosystem",
        "cve_id",
        "explanation",
        "evidence",
        "created_at",
        "at",
        "confidence_level",
        "evidence_basis",
    ],
    "v_cve": ["cve_id", "payload", "source", "fetched_at", "content_hash"],
    "v_cve_affected": ["cve_id", "ecosystem", "package", "payload"],
    # Operational views (0.2.0) — storage/stores/operational.py.
    # Free-text поля не экспонируются; suppress_reason — осознанное
    # исключение (untrusted, ADR-0026 §5).
    "v_findings": [
        "project_key",
        "fp",
        "status",
        "severity",
        "first_seen_at",
        "last_seen_at",
        "first_seen_branch",
        "first_seen_commit",
        "last_seen_branch",
        "last_seen_commit",
        "scan_count",
        "missed_scan_count",
        "verified_status",
        "verified_at",
        "status_updated_at",
        "last_seen_scan_id",
        "risk_accepted_at",
    ],
    "v_suppressions": [
        "project_key",
        "fp",
        "severity",
        "status",
        "suppression_scope",
        "suppressed_at",
        "suppression_expires_at",
        "affects_ci",
        "suppress_reason",
        "last_seen_branch",
    ],
    "v_scan_runs": [
        "scan_run_id",
        "project_key",
        "branch",
        "commit_sha",
        "scope",
        "started_at",
        "completed_at",
        "status",
        "verdict",
        "agent_version",
        "mcp_version",
        "counters_json",
    ],
    "v_gate_policy": ["project_key", "policy", "at"],
}
_CALLS: dict[str, list[float]] = {}


class BearerMiddleware:
    def __init__(self, app: Any, *, master_app: FastAPI) -> None:
        self.app = app
        self.master_app = master_app

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = {key.decode().lower(): value.decode() for key, value in scope["headers"]}
        authorization = headers.get("authorization", "")
        principal, project, context = await self._resolve(authorization)
        if project is None:
            response = JSONResponse({"detail": "missing or invalid bearer token"}, status_code=401)
            await response(scope, receive, send)
            return
        scope["project_key"] = project
        # ADR-0025 RBAC-1/2: principal для deny-by-default проверок в тулах;
        # None (неизвестная роль/scope) → отказ на уровне тулов, не 401.
        scope["principal"] = principal
        if self.master_app.state.settings.database_url is not None and context is not None:
            # RBAC-3: RLS principal-контекст (user-ветка по membership).
            if context.is_user:
                assert context.user_id is not None
                set_principal("user", str(context.user_id), project)
            else:
                set_principal("api_key", context.key_id or "", project)
        await self.app(scope, receive, send)

    async def _resolve(self, authorization: str) -> tuple[Any, str | None, AuthContext | None]:
        """Bearer → (principal, project, context). Read-модель MCP
        однопроектная: user-bound ключ допустим только с ровно одним
        membership-грантом (несколько/ноль грантов → fail-closed 401;
        мультипроектный read остаётся у REST, ADR-0025 §10 open question 2).
        """
        if not authorization.lower().startswith("bearer "):
            return None, None, None
        context = await resolve_bearer(self.master_app, authorization[7:])
        if context is None:
            return None, None, None
        if context.is_user:
            assert context.user_id is not None
            if len(context.memberships) != 1:
                return None, None, None
            project, role_name = next(iter(context.memberships.items()))
            principal = resolve_user_principal(context.user_id, project, role_name)
            return principal, project, context
        assert context.project_key is not None
        principal = resolve_legacy_principal(context.project_key, context.scope, context.key_id)
        return principal, context.project_key, context


def _forbidden(request: Request, permission: Permission) -> dict[str, Any] | None:
    """Deny-by-default проверка role × action для master MCP (ADR-0025 §2.3)."""
    principal = request.scope.get("principal")
    if principal is None or not is_allowed(principal, permission):
        return {"status": "error", "reason": "forbidden", "permission": permission.value}
    return None


def create_master_mcp(master_app: FastAPI) -> Any:
    server = FastMCP("AppSecGate Master")

    @server.tool()
    async def describe_schema(request: Request = _REQUEST) -> dict[str, Any]:
        denied = _forbidden(request, Permission.FINDING_VIEW_TEAM)
        if denied is not None:
            return denied
        return {
            "status": "ok",
            "schema_version": _SCHEMA_VERSION,
            "views": _SCHEMA,
            "project_key": request.scope["project_key"],
        }

    @server.tool()
    async def query_findings_db(
        sql: str,
        params: list[Any] | None = None,
        knowledge_cutoff: str | None = None,
        request: Request = _REQUEST,
    ) -> dict[str, Any]:
        denied = _forbidden(request, Permission.FINDING_VIEW_TEAM)
        if denied is not None:
            return denied
        project = request.scope["project_key"]
        now = time.monotonic()
        calls = [item for item in _CALLS.get(project, []) if now - item < 60]
        if len(calls) >= 10:
            return {"status": "error", "reason": "rate_limited", "retry_after": 60}
        calls.append(now)
        _CALLS[project] = calls
        try:
            result = await asyncio.wait_for(
                run_query(master_app.state.db, sql, params, project, knowledge_cutoff),
                timeout=5,
            )
        except (ValueError, TimeoutError) as exc:
            return {"status": "error", "reason": str(exc)}
        await master_app.state.audit.record_tool(
            project_key=project,
            tool="query_findings_db",
            sql_hash=hashlib.sha256(sql.encode()).hexdigest(),
            result_count=result["row_count"],
        )
        return result

    @server.tool()
    async def list_approvals(
        state: str | None = None,
        kind: str | None = None,
        request: Request = _REQUEST,
    ) -> dict[str, Any]:
        """Approval queue read tool (ADR-0025 §7, RBAC-7).

        Любая роль с finding:view:team; проект — из Bearer-контекста
        (read-модель MCP однопроектная). Фильтры: state (PENDING/APPROVED/
        REJECTED/WITHDRAWN), kind (suppression/risk_accept/diff).
        """
        denied = _forbidden(request, Permission.FINDING_VIEW_TEAM)
        if denied is not None:
            return denied
        project = request.scope["project_key"]
        approvals = await master_app.state.approvals.list(project, state=state, kind=kind)
        return {
            "status": "ok",
            "project_key": project,
            "approvals": [
                {
                    "request_id": item.request_id,
                    "kind": item.kind,
                    "state": item.state,
                    "current_step": item.current_step,
                    "fp": item.fp,
                    "scope": item.scope,
                    "branch": item.branch,
                    "commit": item.commit,
                    "reason": item.reason,
                    "requester": item.requester,
                    "created_at": item.created_at,
                    "resolver": item.resolver,
                    "resolver_role": item.resolver_role,
                    "resolved_at": item.resolved_at,
                    "comment": item.comment,
                }
                for item in approvals
            ],
        }

    @server.tool()
    async def get_policy(request: Request = _REQUEST) -> dict[str, Any]:
        """Эффективная RBAC-матрица + POLICY_VERSION (policy:view, §3/§7)."""
        denied = _forbidden(request, Permission.POLICY_VIEW)
        if denied is not None:
            return denied
        from appsecgate_master.security.policy import (
            POLICY_VERSION,
            ROLE_PERMISSIONS,
            Role,
        )

        return {
            "status": "ok",
            "policy_version": POLICY_VERSION,
            "matrix": {
                permission.value: sorted(
                    role.value for role in Role if permission in ROLE_PERMISSIONS[role]
                )
                for permission in Permission
            },
        }

    return server.http_app(
        path="/",
        middleware=[ASGIMiddleware(BearerMiddleware, master_app=master_app)],
    )
