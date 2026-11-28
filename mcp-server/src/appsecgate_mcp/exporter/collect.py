"""Сбор экспортного состояния из локальных БД (ADR-0024, MS-8b).

Читает только ``shown_findings`` + ``finding_context`` (уже redacted поля,
инвариант №4) + suppression-слои (local / remote ci-global). Проектный
источник не перечитывается (no-enrichment, ADR-0024 §5); скан не запускается,
scanner-бинарники не вызываются (G2).
"""

from __future__ import annotations

from typing import Any

from appsecgate_mcp.exporter.sarif import ExportFinding
from appsecgate_mcp.storage.db import Database


async def collect_export_findings(db: Database, project_id: str) -> list[ExportFinding]:
    """Собирает все записи shown_findings проекта с контекстом и suppression-состоянием.

    Suppression-scope: remote (ci/global) имеет приоритет над local — зеркало
    гейт-матрицы (ADR-0006 §2.3, строка 7 раньше строки 8). Истёкшие suppression
    откатывает сериализатор (``_effective``), здесь scope сохраняется как есть.
    Отсутствующий finding_context → line 1..1 без snippet/message: экспорт
    не выдумывает данные (ADR-0024 §5).
    """
    rows = await db.fetchall(
        "SELECT fingerprint, rule_id, file_path, severity, scanner, category, status, "
        "suppress_reason, wont_fix_reason FROM shown_findings "
        "WHERE project_id = ? ORDER BY fingerprint",
        (project_id,),
    )
    if not rows:
        return []
    contexts = await _contexts(db, project_id)
    scopes = await _suppression_scopes(db, project_id)
    findings: list[ExportFinding] = []
    for row in rows:
        ctx = contexts.get(row["fingerprint"]) or {}
        scope, expires_at = scopes.get(row["fingerprint"], (None, None))
        findings.append(
            ExportFinding(
                fingerprint=row["fingerprint"],
                rule_id=row["rule_id"],
                severity=row["severity"],
                file_path=row["file_path"],
                line_start=ctx.get("line_start") or 1,
                line_end=ctx.get("line_end") or 1,
                message=ctx.get("message") or "",
                snippet=ctx.get("snippet") or "",
                scanner=row["scanner"],
                category=row["category"],
                status=row["status"],
                suppression_scope=scope,
                suppression_reason=row["suppress_reason"],
                suppression_expires_at=expires_at,
                wont_fix_reason=row["wont_fix_reason"],
            )
        )
    return findings


async def _contexts(db: Database, project_id: str) -> dict[str, dict[str, Any]]:
    rows = await db.fetchall(
        "SELECT fingerprint, line_start, line_end, snippet, message FROM finding_context "
        "WHERE project_id = ?",
        (project_id,),
    )
    return {row["fingerprint"]: dict(row) for row in rows}


async def _suppression_scopes(db: Database, project_id: str) -> dict[str, tuple[str, str | None]]:
    """fingerprint → (scope, expires_at); remote (ci/global) перекрывает local."""
    scopes: dict[str, tuple[str, str | None]] = {}
    local = await db.fetchall(
        "SELECT fingerprint, scope, expires_at FROM suppressions WHERE project_id = ?",
        (project_id,),
    )
    for row in local:
        scopes[row["fingerprint"]] = (row["scope"], row["expires_at"])
    remote = await db.fetchall(
        "SELECT fingerprint, scope, expires_at FROM remote_suppressions WHERE project_id = ?",
        (project_id,),
    )
    for row in remote:
        scopes[row["fingerprint"]] = (row["scope"], row["expires_at"])
    return scopes
