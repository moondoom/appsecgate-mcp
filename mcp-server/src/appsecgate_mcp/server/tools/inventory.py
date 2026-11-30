"""Тулы инвентаря находок последнего скана: get_scan_findings."""

from __future__ import annotations

import hashlib
from typing import Any

from appsecgate_mcp.models.finding import SARIF_SCANNER_PREFIX
from appsecgate_mcp.server.app import mcp
from appsecgate_mcp.server.logging_utils import _log_tool
from appsecgate_mcp.server.session import SessionState
from appsecgate_mcp.server.tools.common import resolve_session as ensure_session
from appsecgate_mcp.server.tools.scan import _mark_shown


def _finding_output(state: SessionState, item: Any) -> dict[str, Any]:
    payload = {**item.model_dump(mode="json"), "finding_id": item.fingerprint}
    resolved = state.config.resolved_rules if state.config is not None else None
    provenance = (
        resolved.rule_provenance(item.scanner, item.rule_id)
        if resolved is not None
        else {"rule_hash": None, "rule_hash_status": "unavailable"}
    )
    return {**payload, **provenance}


def _scan_findings_page(
    state: SessionState,
    *,
    scope: str,
    cursor: int,
    limit: int,
    extra: list[Any] | None = None,
) -> dict[str, Any]:
    result = state.last_results.get(scope)
    if result is None:
        return {"status": "error", "reason": f"no scan result for scope: {scope}"}
    findings = list(result.findings)
    if extra:
        # ADR-0021 §2.1: импортированные (sarif:*) находки входят в инвентарь
        # и inventory hash наравне с native (дедуп по fingerprint).
        known = {f.fingerprint for f in findings}
        findings.extend(f for f in extra if f.fingerprint not in known)
    ordered = sorted(findings, key=lambda item: item.fingerprint)
    finding_ids = [item.fingerprint for item in ordered]
    inventory_hash = hashlib.sha256("\n".join(finding_ids).encode()).hexdigest()
    page = ordered[cursor : cursor + limit]
    next_cursor = cursor + len(page)
    return {
        "status": "ok",
        "scope": scope,
        "project_id": state.project_id,
        "total": len(ordered),
        "finding_ids": finding_ids,
        "inventory_hash": inventory_hash,
        "findings": [_finding_output(state, item) for item in page],
        "cursor": cursor,
        "next_cursor": next_cursor if next_cursor < len(ordered) else None,
    }


@mcp.tool()
@_log_tool
async def get_scan_findings(
    scope: str = "full", cursor: int = 0, limit: int = 20, project_id: str | None = None
) -> dict[str, Any]:
    """Return a deterministic page of findings from the latest scan."""
    state = await (ensure_session() if project_id is None else ensure_session(project_id))
    if scope not in {"file", "diff", "full"}:
        return {"status": "error", "reason": f"invalid scope: {scope}"}
    if cursor < 0:
        return {"status": "error", "reason": "cursor must be non-negative"}
    if limit < 1 or limit > 50:
        return {"status": "error", "reason": "limit must be between 1 and 50"}
    extra = None
    if scope == "full":
        # Импортированные находки читаются из shown-БД (ADR-0021 §2.1);
        # источники без поддержки листинга пропускаются (capability-подход).
        lister = getattr(state.shown_store, "list_imported_findings", None)
        if lister is not None:
            extra = await lister(SARIF_SCANNER_PREFIX)
    output = _scan_findings_page(state, scope=scope, cursor=cursor, limit=limit, extra=extra)
    if output["status"] == "ok":
        await _mark_shown(state, [item["fingerprint"] for item in output["findings"]])
    return output
