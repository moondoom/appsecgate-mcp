"""Детерминированный verdict репозитория (ADR-0011 §3, цель G2).

`verdict ∈ {clean, issues, blocked, unknown}` вычисляется ТОЛЬКО из
shown_findings + GateEngine (матрица ADR-0006 §2.3). LLM-выходы (триаж,
summary, assessment) на verdict не влияют никогда — они advisory.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from appsecgate_mcp.config.models import Config
from appsecgate_mcp.orchestration.gate import GateEngine
from appsecgate_mcp.storage.stores import shown_report

if TYPE_CHECKING:
    from appsecgate_mcp.storage.stores import ShownFindingsStore

VERDICT_CLEAN = "clean"
VERDICT_ISSUES = "issues"
VERDICT_BLOCKED = "blocked"
VERDICT_UNKNOWN = "unknown"


async def compute_repo_verdict(
    config: Config,
    shown_store: ShownFindingsStore,
    *,
    branch: str | None,
) -> tuple[str, dict[str, Any]]:
    """Возвращает ``(verdict, reason)`` по активным находкам проекта.

    - ``blocked`` — gate-матрица (ci-режим) блокирует хотя бы одну находку;
    - ``issues`` — активные находки есть, но блокирующих нет;
    - ``clean`` — активных находок нет.
    ``unknown`` сюда не входит: его выставляет вызывающий код, когда данных
    о прогоне нет (run не найден/ failed).
    """
    findings = await shown_report.list_active_findings(shown_store.db, shown_store.project_id)
    engine = GateEngine(config, shown_store=shown_store, branch=branch)
    summary = await engine.evaluate_all(findings, mode="ci")
    if summary.should_fail:
        verdict = VERDICT_BLOCKED
    elif findings:
        verdict = VERDICT_ISSUES
    else:
        verdict = VERDICT_CLEAN
    reason: dict[str, Any] = {
        "active_findings": len(findings),
        "by_reason": summary.by_reason,
        "blocked_fps": [d.fingerprint for d in summary.blocked][:25],
    }
    return verdict, reason
