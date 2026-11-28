"""Экспорт scan_run observability событий из edge-БД (RSS-6, ADR-0011 §9).

Как и finding-события (export.py), scan-события РЕКОНСТРУИРУЮТСЯ из
materialized state (scan_runs + advisory-таблицы): client_event_id —
детерминированный uuid5, повторный экспорт идемпотентен. Прогон без
completed_at даёт только scan_started (hung detection на master, §9).
"""

from __future__ import annotations

import json
from typing import Any

from appsecgate_mcp.sync.export import SCHEMA_VERSION, _client_event_id

# Таблицы, которые читает экспорт (все — в shown_findings.db).
SCAN_TABLES = ("scan_runs", "triage_summaries", "project_summaries", "assessment_summaries")


def _event_id(project: str, scan_run_id: str, event_type: str, at: str, suffix: str = "") -> str:
    fp = f"scan:{scan_run_id}" + (f":{suffix}" if suffix else "")
    return _client_event_id(project, fp, event_type, at)


def _loads(value: str | None, fallback: Any) -> Any:
    if not value:
        return fallback
    try:
        return json.loads(value)
    except (TypeError, json.JSONDecodeError):
        return fallback


def _base(project: str, scan_run_id: str, event_type: str, at: str, suffix: str = "") -> dict:
    return {
        "schema_version": SCHEMA_VERSION,
        "client_event_id": _event_id(project, scan_run_id, event_type, at, suffix),
        "project_key": project,
        "event_type": event_type,
        "at": at,
        "scan_run_id": scan_run_id,
    }


def _run_events(row: dict[str, Any]) -> list[dict[str, Any]]:
    """scan_started (+ scan_completed, если прогон завершён) из строки scan_runs."""
    project = row["project_id"]
    scan_run_id = row["scan_run_id"]
    started: dict[str, Any] = {
        **_base(project, scan_run_id, "scan_started", row["started_at"]),
        "branch": row["branch"],
        "commit": row["commit_sha"],
        "scan_scope": row["scope"],
        "started_at": row["started_at"],
    }
    if row.get("llm_model"):
        started["model"] = row["llm_model"]
    if row.get("llm_backend"):
        started["llm_backend"] = row["llm_backend"]
    if row.get("agent_version"):
        started["agent_version"] = row["agent_version"]
    if row.get("mcp_version"):
        started["mcp_version"] = row["mcp_version"]
    events = [started]
    if row.get("completed_at"):
        completed: dict[str, Any] = {
            **_base(project, scan_run_id, "scan_completed", row["completed_at"]),
            "branch": row["branch"],
            "commit": row["commit_sha"],
            "scan_scope": row["scope"],
            "completed_at": row["completed_at"],
            "scan_status": row["status"],
            "scanner_versions": _loads(row.get("scanner_versions_json"), {}),
            "ruleset_hash": row.get("ruleset_hash") or "",
            "counters": _loads(row.get("counters_json"), {}),
            "repo_verdict": row.get("verdict") or "unknown",
        }
        if row.get("llm_model"):
            completed["model"] = row["llm_model"]
        if row.get("llm_backend"):
            completed["llm_backend"] = row["llm_backend"]
        reason = _loads(row.get("verdict_reason_json"), None)
        if reason is not None:
            completed["verdict_reason"] = reason
        warnings = _loads(row.get("warnings_json"), None)
        if warnings is not None:
            completed["warnings"] = warnings
        events.append(completed)
    return events


def _triage_event(project: str, row: dict[str, Any]) -> dict[str, Any]:
    at = row["completed_at"]
    event = {
        **_base(project, row["scan_run_id"], "triage_summary", at),
        "advisory": True,
        "completed_at": at,
        "findings_triaged": row.get("findings_triaged") or 0,
        "fp_count": row.get("fp_count") or 0,
        "tp_count": row.get("tp_count") or 0,
        "suspicious_no_context": row.get("suspicious_no_context") or 0,
    }
    if row.get("model"):
        event["model"] = row["model"]
    if row.get("verdict_llm"):
        event["verdict_llm"] = row["verdict_llm"]
    return event


def _project_event(project: str, row: dict[str, Any]) -> dict[str, Any]:
    at = row["completed_at"]
    event = {
        **_base(project, row["scan_run_id"], "project_summary", at),
        "advisory": True,
        "completed_at": at,
        "summary": row.get("summary") or "",
        "languages_detected": _loads(row.get("languages_detected_json"), []),
        "frameworks": _loads(row.get("frameworks_json"), []),
    }
    if row.get("model"):
        event["model"] = row["model"]
    if row.get("confidence") is not None:
        event["confidence_score"] = row["confidence"]
    return event


def _assessment_event(project: str, row: dict[str, Any]) -> dict[str, Any]:
    at = row["completed_at"]
    event = {
        **_base(project, row["scan_run_id"], "assessment_summary", at, row["pattern_id"]),
        "advisory": True,
        "completed_at": at,
        "pattern_id": row["pattern_id"],
        "pattern_status": row["status"],
        "source": row["source"],
        "evidence_refs": _loads(row.get("evidence_refs_json"), []),
    }
    if row.get("confidence") is not None:
        event["confidence_score"] = row["confidence"]
    return event


def build_scan_events(
    scan_runs: list[dict[str, Any]],
    triage: list[dict[str, Any]],
    projects: list[dict[str, Any]],
    assessments: list[dict[str, Any]],
    project_id: str | None,
) -> list[dict[str, Any]]:
    """События ADR-0011 §9 из строк edge-БД (фильтр по проекту, детерминированный порядок).

    Advisory-таблицы не несут project_id — проект строки определяется через
    scan_run_id → scan_runs; сводки без известного прогона пропускаются.
    """
    run_project = {row["scan_run_id"]: row["project_id"] for row in scan_runs}

    def run_wanted(scan_run_id: str) -> bool:
        project = run_project.get(scan_run_id)
        return project is not None and (project_id is None or project == project_id)

    events: list[dict[str, Any]] = []
    for row in scan_runs:
        if project_id is not None and row["project_id"] != project_id:
            continue
        events.extend(_run_events(row))
    for row in triage:
        if run_wanted(row["scan_run_id"]):
            events.append(_triage_event(run_project[row["scan_run_id"]], row))
    for row in projects:
        if run_wanted(row["scan_run_id"]):
            events.append(_project_event(run_project[row["scan_run_id"]], row))
    for row in assessments:
        if run_wanted(row["scan_run_id"]):
            events.append(_assessment_event(run_project[row["scan_run_id"]], row))
    return events
