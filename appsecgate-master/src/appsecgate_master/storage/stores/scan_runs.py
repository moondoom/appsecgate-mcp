"""ScanRunsStore — материализованные прогоны и advisory-сводки (ADR-0011 §4.3–4.4).

Источник истины — append-only ``events``; таблицы пересобираются fold'ом
scan-level событий (идемпотентно), как aggregates для находок. ``verdict``
в строке — только детерминированный из scan_completed (§3); advisory-сводки
живут отдельными таблицами и на verdict не влияют.
"""

from __future__ import annotations

import json
from collections.abc import Collection
from typing import Any

from appsecgate_master.contracts.events import EventType, MasterEvent
from appsecgate_master.storage.db import Database

_SCAN_TYPES = (
    EventType.SCAN_STARTED.value,
    EventType.SCAN_COMPLETED.value,
    EventType.TRIAGE_SUMMARY.value,
    EventType.PROJECT_SUMMARY.value,
    EventType.ASSESSMENT_SUMMARY.value,
)

_DDL = """
CREATE TABLE IF NOT EXISTS scan_runs (
    scan_run_id           TEXT PRIMARY KEY,
    project_key           TEXT NOT NULL,
    branch                TEXT NOT NULL,
    commit_sha            TEXT NOT NULL,
    scope                 TEXT NOT NULL,
    started_at            TEXT NOT NULL,
    completed_at          TEXT,                -- NULL: запущен и не завершён (hung, §9)
    status                TEXT NOT NULL,       -- running|completed|partial|failed
    llm_model             TEXT,
    llm_backend           TEXT,
    agent_version         TEXT NOT NULL DEFAULT '',
    mcp_version           TEXT NOT NULL DEFAULT '',
    scanner_versions_json TEXT NOT NULL DEFAULT '{}',
    ruleset_hash          TEXT NOT NULL DEFAULT '',
    counters_json         TEXT NOT NULL DEFAULT '{}',
    verdict               TEXT,
    verdict_reason_json   TEXT,
    warnings_json         TEXT,
    client_event_id       TEXT UNIQUE          -- событие scan_completed (NULL для running)
);
CREATE INDEX IF NOT EXISTS idx_scan_runs_pb ON scan_runs (project_key, branch, completed_at);

CREATE TABLE IF NOT EXISTS triage_summaries (
    scan_run_id           TEXT PRIMARY KEY REFERENCES scan_runs(scan_run_id),
    project_key           TEXT NOT NULL,
    model                 TEXT,
    findings_triaged      INTEGER NOT NULL DEFAULT 0,
    fp_count              INTEGER NOT NULL DEFAULT 0,
    tp_count              INTEGER NOT NULL DEFAULT 0,
    suspicious_no_context INTEGER NOT NULL DEFAULT 0,
    verdict_llm           TEXT,
    completed_at          TEXT
);

CREATE TABLE IF NOT EXISTS project_summaries (
    scan_run_id             TEXT PRIMARY KEY REFERENCES scan_runs(scan_run_id),
    project_key             TEXT NOT NULL,
    model                   TEXT,
    summary                 TEXT NOT NULL DEFAULT '',
    languages_detected_json TEXT NOT NULL DEFAULT '[]',
    frameworks_json         TEXT NOT NULL DEFAULT '[]',
    confidence              REAL,
    completed_at            TEXT
);

CREATE TABLE IF NOT EXISTS assessment_summaries (
    scan_run_id        TEXT NOT NULL REFERENCES scan_runs(scan_run_id),
    project_key        TEXT NOT NULL,
    pattern_id         TEXT NOT NULL,
    status             TEXT NOT NULL,
    source             TEXT NOT NULL,
    evidence_refs_json TEXT NOT NULL DEFAULT '[]',
    confidence         REAL,
    completed_at       TEXT,
    PRIMARY KEY (scan_run_id, pattern_id)
);
"""


def _dump(value: Any) -> str:
    return json.dumps(value if value is not None else {}, ensure_ascii=False, sort_keys=True)


class ScanRunsStore:
    """Материализованные scan_runs + advisory-сводки; источник — events."""

    def __init__(self, db: Database) -> None:
        self.db = db

    async def init_schema(self) -> None:
        await self.db.execute_script(_DDL)

    async def rebuild_runs(self, project_key: str, scan_run_ids: Collection[str]) -> int:
        """Пересчитать прогоны из event-log (идемпотентно, ADR-0011 §4.3)."""
        wanted = set(scan_run_ids)
        if not wanted:
            return 0
        placeholders = ",".join("?" * len(_SCAN_TYPES))
        rows = await self.db.fetchall(
            f"SELECT payload FROM events WHERE project_key = ? "
            f"AND event_type IN ({placeholders}) ORDER BY at, client_event_id",
            (project_key, *_SCAN_TYPES),
        )
        events = [MasterEvent.model_validate_json(str(row["payload"])) for row in rows]
        count = 0
        for scan_run_id in sorted(wanted):
            run_events = [e for e in events if e.scan_run_id == scan_run_id]
            if await self._fold_run(project_key, scan_run_id, run_events):
                count += 1
        return count

    async def _fold_run(
        self, project_key: str, scan_run_id: str, events: list[MasterEvent]
    ) -> bool:
        started = next((e for e in events if e.event_type is EventType.SCAN_STARTED), None)
        completed = next((e for e in events if e.event_type is EventType.SCAN_COMPLETED), None)
        base = completed or started
        if base is None:
            # Только advisory-события без started/completed — прогон не материализуем,
            # но сводки сохраняем (advisory привязан к scan_run_id строкой).
            await self._fold_summaries(project_key, scan_run_id, events)
            return False

        def _pick(attr: str) -> Any:
            """Поле completed, при отсутствии — started (модель/версии на старте)."""
            value = getattr(completed, attr, None) if completed else None
            if value in (None, ""):
                value = getattr(started, attr, None) if started else None
            return value

        await self.db.execute(
            """
            INSERT OR REPLACE INTO scan_runs (
                scan_run_id, project_key, branch, commit_sha, scope, started_at, completed_at,
                status, llm_model, llm_backend, agent_version, mcp_version,
                scanner_versions_json, ruleset_hash, counters_json,
                verdict, verdict_reason_json, warnings_json, client_event_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan_run_id,
                project_key,
                base.branch or "<unknown>",
                base.commit or "<unknown>",
                base.scan_scope or "full",
                (started or base).started_at or base.at,
                completed.completed_at if completed else None,
                (completed.scan_status if completed else None) or "running",
                _pick("model"),
                _pick("llm_backend"),
                _pick("agent_version") or "",
                _pick("mcp_version") or "",
                _dump(_pick("scanner_versions")),
                _pick("ruleset_hash") or "",
                _dump(completed.counters if completed else None),
                completed.repo_verdict if completed else None,
                json.dumps(completed.verdict_reason, ensure_ascii=False, sort_keys=True)
                if completed and completed.verdict_reason is not None
                else None,
                json.dumps(completed.warnings, ensure_ascii=False)
                if completed and completed.warnings is not None
                else None,
                completed.client_event_id if completed else None,
            ),
        )
        await self._fold_summaries(project_key, scan_run_id, events)
        return True

    async def _fold_summaries(
        self, project_key: str, scan_run_id: str, events: list[MasterEvent]
    ) -> None:
        """Advisory-сводки: LWW для triage/project, upsert (run, pattern) для assessment."""
        for event in events:
            if event.event_type is EventType.TRIAGE_SUMMARY:
                await self.db.execute(
                    "INSERT OR REPLACE INTO triage_summaries (scan_run_id, project_key, model,"
                    " findings_triaged, fp_count, tp_count, suspicious_no_context, verdict_llm,"
                    " completed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        scan_run_id,
                        project_key,
                        event.model,
                        event.findings_triaged or 0,
                        event.fp_count or 0,
                        event.tp_count or 0,
                        event.suspicious_no_context or 0,
                        event.verdict_llm,
                        event.completed_at or event.at,
                    ),
                )
            elif event.event_type is EventType.PROJECT_SUMMARY:
                await self.db.execute(
                    "INSERT OR REPLACE INTO project_summaries (scan_run_id, project_key, model,"
                    " summary, languages_detected_json, frameworks_json, confidence,"
                    " completed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        scan_run_id,
                        project_key,
                        event.model,
                        event.summary or "",
                        json.dumps(event.languages_detected or [], ensure_ascii=False),
                        json.dumps(event.frameworks or [], ensure_ascii=False),
                        event.confidence_score,
                        event.completed_at or event.at,
                    ),
                )
            elif event.event_type is EventType.ASSESSMENT_SUMMARY:
                await self.db.execute(
                    "INSERT OR REPLACE INTO assessment_summaries (scan_run_id, project_key,"
                    " pattern_id, status, source, evidence_refs_json, confidence, completed_at)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        scan_run_id,
                        project_key,
                        event.pattern_id,
                        event.pattern_status,
                        event.source,
                        json.dumps(event.evidence_refs or [], ensure_ascii=False),
                        event.confidence_score,
                        event.completed_at or event.at,
                    ),
                )

    async def list_scans(
        self,
        project_key: str,
        *,
        branch: str | None = None,
        since: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        rows = await self.db.fetchall(
            "SELECT * FROM scan_runs WHERE project_key = ?"
            " AND (? IS NULL OR branch = ?) AND (? IS NULL OR completed_at >= ?)"
            " ORDER BY COALESCE(completed_at, started_at) DESC, scan_run_id DESC LIMIT ?",
            (project_key, branch, branch, since, since, limit),
        )
        return [dict(row) for row in rows]

    async def get_scan(self, project_key: str, scan_run_id: str) -> dict[str, Any] | None:
        row = await self.db.fetchone(
            "SELECT * FROM scan_runs WHERE project_key = ? AND scan_run_id = ?",
            (project_key, scan_run_id),
        )
        return dict(row) if row else None

    async def get_summaries(self, scan_run_id: str) -> dict[str, Any]:
        """Advisory-сводки прогона: triage + project + assessments (§10)."""
        triage = await self.db.fetchone(
            "SELECT * FROM triage_summaries WHERE scan_run_id = ?", (scan_run_id,)
        )
        project = await self.db.fetchone(
            "SELECT * FROM project_summaries WHERE scan_run_id = ?", (scan_run_id,)
        )
        assessments = await self.db.fetchall(
            "SELECT * FROM assessment_summaries WHERE scan_run_id = ? ORDER BY pattern_id",
            (scan_run_id,),
        )
        return {
            "triage_summary": dict(triage) if triage else None,
            "project_summary": dict(project) if project else None,
            "assessments": [dict(r) for r in assessments],
        }

    async def latest_completed(
        self, project_key: str, *, branch: str | None = None
    ) -> dict[str, Any] | None:
        row = await self.db.fetchone(
            "SELECT * FROM scan_runs WHERE project_key = ? AND completed_at IS NOT NULL"
            " AND (? IS NULL OR branch = ?) ORDER BY completed_at DESC LIMIT 1",
            (project_key, branch, branch),
        )
        return dict(row) if row else None

    async def previous_completed(
        self, project_key: str, *, branch: str | None, before: str
    ) -> dict[str, Any] | None:
        row = await self.db.fetchone(
            "SELECT * FROM scan_runs WHERE project_key = ? AND completed_at IS NOT NULL"
            " AND completed_at < ? AND (? IS NULL OR branch = ?)"
            " ORDER BY completed_at DESC LIMIT 1",
            (project_key, before, branch, branch),
        )
        return dict(row) if row else None

    async def assessment_trend(
        self, project_key: str, *, since: str | None = None
    ) -> dict[str, dict[str, int]]:
        """Compliance по паттернам: pattern_id → {status: count} (§10 trends)."""
        rows = await self.db.fetchall(
            "SELECT a.pattern_id, a.status, COUNT(*) AS n FROM assessment_summaries a"
            " JOIN scan_runs s ON s.scan_run_id = a.scan_run_id"
            " WHERE a.project_key = ? AND (? IS NULL OR s.completed_at >= ?)"
            " GROUP BY a.pattern_id, a.status",
            (project_key, since, since),
        )
        trend: dict[str, dict[str, int]] = {}
        for row in rows:
            trend.setdefault(str(row["pattern_id"]), {})[str(row["status"])] = int(row["n"])
        return trend
