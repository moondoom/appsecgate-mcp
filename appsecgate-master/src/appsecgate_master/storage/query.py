from __future__ import annotations

import re
import sqlite3
from pathlib import Path
from typing import Any

from appsecgate_master.storage.db import Database

_VIEWS = {
    "v_triage_verdicts",
    "v_triage_knowledge",
    "v_cve",
    "v_cve_affected",
    # Operational views (0.2.0): findings/status, suppressions, scan runs,
    # gate policy. Project-scoped; колонки — curated allowlist
    # (storage/stores/operational.py).
    "v_findings",
    "v_suppressions",
    "v_scan_runs",
    "v_gate_policy",
}
# Views с колонкой project_key: SQLite-изоляция — инъекция предиката
# (PG изолирует RLS через security_invoker views). Глобальные справочники
# (v_triage_knowledge, v_cve*) предикат не получают.
_PROJECT_SCOPED = {
    "v_triage_verdicts",
    "v_findings",
    "v_suppressions",
    "v_scan_runs",
    "v_gate_policy",
}
_FORBIDDEN = re.compile(
    r"\b(ATTACH|DETACH|PRAGMA|CREATE|DROP|ALTER|INSERT|UPDATE|DELETE|REPLACE|"
    r"VACUUM|REINDEX|BEGIN|COMMIT|ROLLBACK|SAVEPOINT)\b",
    re.IGNORECASE,
)
_LIMIT = re.compile(r"\bLIMIT\b", re.IGNORECASE)
_TABLE = re.compile(r"\b(?:FROM|JOIN)\s+([A-Za-z_][A-Za-z0-9_]*)", re.IGNORECASE)
_SAFE_PROJECT = re.compile(r"^[A-Za-z0-9_.:-]+$")
_SAFE_CUTOFF = re.compile(r"^[0-9T:+.Z-]+$")


def _validate(sql: str) -> set[str]:
    if not sql.strip().lower().startswith("select") or ";" in sql:
        raise ValueError("only one SELECT statement is allowed")
    if _FORBIDDEN.search(sql):
        raise ValueError("statement contains a forbidden keyword")
    views = {item.lower() for item in _TABLE.findall(sql)}
    if not views or not views.issubset(_VIEWS):
        raise ValueError("only whitelisted views are allowed")
    if re.search(r"\b(?:FROM|JOIN)\s*\(", sql, re.IGNORECASE):
        raise ValueError("subqueries are not allowed")
    return views


def _finalize(sql: str, views: set[str], project: str, cutoff: str | None) -> str:
    if not _SAFE_PROJECT.fullmatch(project):
        raise ValueError("invalid project key")
    if cutoff is not None and not _SAFE_CUTOFF.fullmatch(cutoff):
        raise ValueError("invalid knowledge cutoff")
    result = sql.strip()
    # Пер-view подзапросы: предикаты изоляции/cutoff применяются к view
    # до проекции пользователя и не зависят от структуры запроса
    # (GROUP BY, FILTER (WHERE ...), LIMIT внутри — не проблема).
    for view in sorted(views):
        view_conditions: list[str] = []
        if view in _PROJECT_SCOPED:
            view_conditions.append(f"project_key = '{project}'")
        if cutoff and view in {"v_triage_verdicts", "v_triage_knowledge"}:
            view_conditions.append(f"at <= '{cutoff}'")
        if not view_conditions:
            continue
        predicate = " AND ".join(view_conditions)
        result = re.sub(
            rf"\b(FROM|JOIN)\s+{view}\b",
            rf"\1 (SELECT * FROM {view} WHERE {predicate}) {view}",
            result,
            flags=re.IGNORECASE,
        )
    if not _LIMIT.search(result):
        result += " LIMIT 1000"
    return result


def _authorizer(action: int, *_args: Any) -> int:
    allowed = {sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION}
    return sqlite3.SQLITE_OK if action in allowed else sqlite3.SQLITE_DENY


async def run_query(
    db: Database, sql: str, params: list[Any] | None, project: str, cutoff: str | None
) -> dict[str, Any]:
    views = _validate(sql)
    finalized = _finalize(sql, views, project, cutoff)
    if getattr(db, "is_postgres", False):
        async with db.transaction():
            await db.execute("SET TRANSACTION READ ONLY")
            rows = [dict(row) for row in await db.fetchall(finalized, tuple(params or ()))]
    else:
        uri = f"file:{Path(db.path).resolve().as_posix()}?mode=ro"
        connection = sqlite3.connect(uri, uri=True)
        connection.row_factory = sqlite3.Row
        connection.set_authorizer(_authorizer)
        try:
            rows = [
                dict(row) for row in connection.execute(finalized, tuple(params or ())).fetchall()
            ]
        finally:
            connection.close()
    return {"status": "ok", "rows": rows, "row_count": len(rows), "sql": finalized}
