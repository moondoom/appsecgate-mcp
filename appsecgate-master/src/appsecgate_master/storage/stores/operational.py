"""OperationalStore — curated read-only operational views для master MCP (0.2.0).

Минимальные project-scoped views поверх materialized таблиц (ADR-0013 §4.2,
ADR-0026 §4): findings/status, suppressions, scan_runs, gate policy.
Только allow-listed колонки: free-text поля (suppress_reason — единственное
осознанное исключение, нужно suppression-debt скиллу, untrusted по
ADR-0026 §5) и raw payload не экспонируются. PG: security_invoker = true,
изоляция — RLS базовых таблиц; SQLite: предикат project_key инъектируется
storage/query.py.
"""

from __future__ import annotations

from appsecgate_master.storage.db import Database

_SQLITE_VIEWS = """
CREATE VIEW IF NOT EXISTS v_findings AS
SELECT
    project_key, fp, status, severity,
    first_seen_at, last_seen_at,
    first_seen_branch, first_seen_commit,
    last_seen_branch, last_seen_commit,
    scan_count, missed_scan_count,
    verified_status, verified_at, status_updated_at, last_seen_scan_id,
    risk_accepted_at
FROM aggregates;
CREATE VIEW IF NOT EXISTS v_suppressions AS
SELECT
    project_key, fp, severity, status,
    suppression_scope, suppressed_at, suppression_expires_at, affects_ci,
    suppress_reason, last_seen_branch
FROM aggregates
WHERE suppression_scope IS NOT NULL;
CREATE VIEW IF NOT EXISTS v_scan_runs AS
SELECT
    scan_run_id, project_key, branch, commit_sha, scope,
    started_at, completed_at, status, verdict,
    agent_version, mcp_version, counters_json
FROM scan_runs;
CREATE VIEW IF NOT EXISTS v_gate_policy AS
SELECT
    e.project_key,
    json_extract(e.payload, '$.policy') AS policy,
    e.at
FROM events e
WHERE e.event_type = 'config_policy'
    AND e.at = (
        SELECT MAX(latest.at) FROM events latest
        WHERE latest.event_type = 'config_policy'
            AND latest.project_key = e.project_key
    );
"""

_POSTGRES_VIEWS = _SQLITE_VIEWS.replace(
    "json_extract(e.payload, '$.", "e.payload::jsonb ->> '"
).replace("') AS", "' AS")

_PROJECT_SCOPED = ("v_findings", "v_suppressions", "v_scan_runs", "v_gate_policy")


class OperationalStore:
    """Curated operational views; источник — aggregates/scan_runs/events."""

    def __init__(self, db: Database) -> None:
        self.db = db

    async def init_schema(self) -> None:
        if getattr(self.db, "is_postgres", False):
            views = _POSTGRES_VIEWS.replace("CREATE VIEW IF NOT EXISTS", "CREATE OR REPLACE VIEW")
            for name in _PROJECT_SCOPED:
                views = views.replace(
                    f"CREATE OR REPLACE VIEW {name} AS",
                    f"CREATE OR REPLACE VIEW {name} WITH (security_invoker = true) AS",
                )
        else:
            views = _SQLITE_VIEWS
        await self.db.execute_script(views)
