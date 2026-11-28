"""ScanAdvisoriesStore — advisory LLM-выходы прогонов на edge (ADR-0011 §4.4/§6).

Всё здесь — advisory: ничто не влияет на детерминированный `verdict`
(инвариант §3). Таблицы — источник для sync export (RSS-6) и для ответов
`GET /v1/scans/{id}` на master. Redaction: только агрегаты и file:line
(инвариант №4) — свободный текст ограничен `summary`/`explanation`.
"""

from __future__ import annotations

import json
from typing import Any

from appsecgate_mcp.storage.db import Database
from appsecgate_mcp.storage.stores._time import _now

_DDL = (
    """
    CREATE TABLE IF NOT EXISTS triage_summaries (
        scan_run_id             TEXT PRIMARY KEY,
        model                   TEXT,
        findings_triaged        INTEGER NOT NULL DEFAULT 0,
        fp_count                INTEGER NOT NULL DEFAULT 0,
        tp_count                INTEGER NOT NULL DEFAULT 0,
        suspicious_no_context   INTEGER NOT NULL DEFAULT 0,
        verdict_llm             TEXT,                  -- advisory, НЕ repo_status
        completed_at            TIMESTAMP NOT NULL
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS project_summaries (
        scan_run_id             TEXT PRIMARY KEY,
        model                   TEXT,
        summary                 TEXT NOT NULL DEFAULT '',
        languages_detected_json TEXT NOT NULL DEFAULT '[]',
        frameworks_json         TEXT NOT NULL DEFAULT '[]',
        confidence              REAL,
        completed_at            TIMESTAMP NOT NULL
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS assessment_summaries (
        scan_run_id        TEXT NOT NULL,
        pattern_id         TEXT NOT NULL,
        status             TEXT NOT NULL,              -- pass|fail|partial|not_applicable|unsure
        source             TEXT NOT NULL,              -- llm|deterministic
        evidence_refs_json TEXT NOT NULL DEFAULT '[]', -- [{file, line}] — без кода
        confidence         REAL,
        completed_at       TIMESTAMP NOT NULL,
        PRIMARY KEY (scan_run_id, pattern_id)
    );
    """,
)


class ScanAdvisoriesStore:
    """Advisory-сводки прогонов: triage / project summary / pattern assessment."""

    def __init__(self, db: Database, project_id: str) -> None:
        self.db = db
        self.project_id = project_id

    def init_schema(self) -> None:
        for ddl in _DDL:
            self.db._execute_ddl(ddl)

    async def put_triage_summary(
        self,
        scan_run_id: str,
        *,
        model: str | None,
        findings_triaged: int,
        fp_count: int,
        tp_count: int,
        suspicious_no_context: int,
        verdict_llm: str | None,
    ) -> None:
        """LWW по scan_run_id (повторный submit перезаписывает)."""
        await self.db.execute(
            """
            INSERT INTO triage_summaries (scan_run_id, model, findings_triaged, fp_count,
                                          tp_count, suspicious_no_context, verdict_llm, completed_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(scan_run_id) DO UPDATE SET
                model = excluded.model, findings_triaged = excluded.findings_triaged,
                fp_count = excluded.fp_count, tp_count = excluded.tp_count,
                suspicious_no_context = excluded.suspicious_no_context,
                verdict_llm = excluded.verdict_llm, completed_at = excluded.completed_at
            """,
            (
                scan_run_id,
                model,
                findings_triaged,
                fp_count,
                tp_count,
                suspicious_no_context,
                verdict_llm,
                _now(),
            ),
        )

    async def put_project_summary(
        self,
        scan_run_id: str,
        *,
        model: str | None,
        summary: str,
        languages_detected: list[str],
        frameworks: list[str],
        confidence: float | None,
    ) -> None:
        """LWW по scan_run_id (ADR-0011 §15.6)."""
        await self.db.execute(
            """
            INSERT INTO project_summaries (scan_run_id, model, summary, languages_detected_json,
                                           frameworks_json, confidence, completed_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(scan_run_id) DO UPDATE SET
                model = excluded.model, summary = excluded.summary,
                languages_detected_json = excluded.languages_detected_json,
                frameworks_json = excluded.frameworks_json,
                confidence = excluded.confidence, completed_at = excluded.completed_at
            """,
            (
                scan_run_id,
                model,
                summary,
                json.dumps(languages_detected, ensure_ascii=False),
                json.dumps(frameworks, ensure_ascii=False),
                confidence,
                _now(),
            ),
        )

    async def put_assessments(self, scan_run_id: str, assessments: list[dict[str, Any]]) -> None:
        """Upsert по (scan_run_id, pattern_id) — дедуп на приёме (ADR-0011 §9)."""
        now = _now()
        await self.db.execute_many(
            """
            INSERT INTO assessment_summaries (scan_run_id, pattern_id, status, source,
                                              evidence_refs_json, confidence, completed_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(scan_run_id, pattern_id) DO UPDATE SET
                status = excluded.status, source = excluded.source,
                evidence_refs_json = excluded.evidence_refs_json,
                confidence = excluded.confidence, completed_at = excluded.completed_at
            """,
            [
                (
                    scan_run_id,
                    str(item["pattern_id"]),
                    str(item["status"]),
                    str(item.get("source", "llm")),
                    json.dumps(item.get("evidence_refs", []), ensure_ascii=False),
                    item.get("confidence"),
                    now,
                )
                for item in assessments
            ],
        )

    async def list_for_export(self, table: str) -> list[dict[str, Any]]:
        """Строки advisory-таблицы для sync export (whitelist имён — без SQL-инъекций)."""
        if table not in ("triage_summaries", "project_summaries", "assessment_summaries"):
            raise ValueError(f"unknown advisory table: {table}")
        rows = await self.db.fetchall(
            f"SELECT * FROM {table} ORDER BY completed_at"  # noqa: S608 — whitelist выше
        )
        return [dict(r) for r in rows]
