"""PatternStore — библиотека security-паттернов и кандидаты на промоушен (ADR-0011 §7).

Master — источник истины; edge получает кэш через sync (`GET /v1/pattern-library`).
Детектор кандидатов (N≥5 проектов) — RSS-7 (после MVP); здесь — хранение,
review-flow и выдача для sync.
"""

from __future__ import annotations

from typing import Any

from appsecgate_master.storage.db import Database

_DDL = """
CREATE TABLE IF NOT EXISTS pattern_library (
    pattern_id             TEXT PRIMARY KEY,
    description            TEXT NOT NULL,
    cwe_refs               TEXT,
    detection_hint         TEXT,
    deterministic_rule_id  TEXT,             -- NULL = ещё не промоутнут
    status                 TEXT NOT NULL,    -- active|deprecated|promoted
    created_at             TEXT NOT NULL,
    promoted_at            TEXT
);

CREATE TABLE IF NOT EXISTS pattern_promotion_candidates (
    candidate_id         TEXT PRIMARY KEY,
    pattern_id           TEXT NOT NULL REFERENCES pattern_library(pattern_id),
    occurrence_count     INTEGER NOT NULL,
    distinct_projects    INTEGER NOT NULL,
    evidence_sample_json TEXT,
    status               TEXT NOT NULL,      -- pending|approved|rejected
    created_at           TEXT NOT NULL,
    reviewed_at          TEXT,
    reviewed_by          TEXT
);
"""

_PATTERN_COLUMNS = (
    "pattern_id, description, cwe_refs, detection_hint, deterministic_rule_id,"
    " status, created_at, promoted_at"
)


class PatternStore:
    """Библиотека паттернов + кандидаты на промоушен (human-in-the-loop)."""

    def __init__(self, db: Database) -> None:
        self.db = db

    async def init_schema(self) -> None:
        await self.db.execute_script(_DDL)

    async def list_patterns(self, *, status: str | None = None) -> list[dict[str, Any]]:
        rows = await self.db.fetchall(
            f"SELECT {_PATTERN_COLUMNS} FROM pattern_library"
            " WHERE (? IS NULL OR status = ?) ORDER BY pattern_id",
            (status, status),
        )
        return [dict(row) for row in rows]

    async def get_pattern(self, pattern_id: str) -> dict[str, Any] | None:
        row = await self.db.fetchone(
            f"SELECT {_PATTERN_COLUMNS} FROM pattern_library WHERE pattern_id = ?",
            (pattern_id,),
        )
        return dict(row) if row else None

    async def upsert_pattern(
        self,
        pattern_id: str,
        *,
        description: str,
        cwe_refs: str | None = None,
        detection_hint: str | None = None,
        deterministic_rule_id: str | None = None,
        status: str = "active",
        created_at: str,
        promoted_at: str | None = None,
    ) -> None:
        """Создать/обновить паттерн (admin PATCH, ADR-0011 §10)."""
        await self.db.execute(
            "INSERT OR REPLACE INTO pattern_library (pattern_id, description, cwe_refs,"
            " detection_hint, deterministic_rule_id, status, created_at, promoted_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                pattern_id,
                description,
                cwe_refs,
                detection_hint,
                deterministic_rule_id,
                status,
                created_at,
                promoted_at,
            ),
        )

    async def list_candidates(self, *, status: str | None = None) -> list[dict[str, Any]]:
        rows = await self.db.fetchall(
            "SELECT * FROM pattern_promotion_candidates"
            " WHERE (? IS NULL OR status = ?) ORDER BY created_at",
            (status, status),
        )
        return [dict(row) for row in rows]

    async def review_candidate(
        self, candidate_id: str, *, decision: str, reviewed_at: str, reviewed_by: str
    ) -> bool:
        """approve/reject кандидата (human review, §7.2). False — кандидат не найден."""
        updated = await self.db.execute_rowcount(
            "UPDATE pattern_promotion_candidates SET status = ?, reviewed_at = ?,"
            " reviewed_by = ? WHERE candidate_id = ? AND status = 'pending'",
            (decision, reviewed_at, reviewed_by, candidate_id),
        )
        return updated > 0
