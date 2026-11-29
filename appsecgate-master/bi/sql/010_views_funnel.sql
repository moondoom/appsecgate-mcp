-- 010_views_funnel.sql — funnel metric views (ADR-0026 §2.3).
-- PostgreSQL only. Idempotent (CREATE OR REPLACE VIEW). Applied by the DB
-- owner AFTER 001_bi_role.sql. Views are owner-owned without
-- security_invoker, so RLS on source tables is bypassed BY DESIGN
-- (ADR-0026 §2.2): the BI role is a cross-project operations credential.
-- Only allow-listed columns are exposed — free-text note/reason/explanation
-- fields are excluded at view definition time (ADR-0026 §5).

BEGIN;

-- Shared category taxonomy (README §taxonomy): sast | secret | sca | iac | cve.
-- Derived from scanner name / rule namespace of the latest rule-bearing
-- events payload. iac is a heuristic on the rule namespace.
-- Corpus events may carry rule_id without scanner (e.g. discovered events
-- from the corpus-300 edge): then the taxonomy falls back to the rule
-- namespace (CVE-/GHSA- prefixes → cve, DS-\d+ → iac, gitleaks-style secret
-- rule ids → secret, external semgrep/opengrep namespace → sast). The secret
-- keywords match rule NAMES only, never credential values.

-- bi_finding_state picks the latest rule-bearing event per finding,
-- preferring scanner-bearing events: discovered events carry no scanner key,
-- so a plain at-DESC ordering would collapse the taxonomy to sast/iac.

CREATE OR REPLACE VIEW bi.bi_funnel_daily AS
SELECT
    e.project_key,
    date_trunc('day', NULLIF(e.at, '')::timestamptz) AS day,
    COALESCE(a.severity, 'unknown') AS severity,
    CASE
        WHEN e.payload::jsonb ->> 'cve_id' IS NOT NULL
            OR e.payload::jsonb ->> 'rule_id' ~ '^(CVE-|GHSA-)' THEN 'cve'
        WHEN e.payload::jsonb ->> 'scanner' IN ('gitleaks', 'trufflehog') THEN 'secret'
        WHEN lower(e.payload::jsonb ->> 'rule_id') ~
            '(iac|terraform|docker|k8s|kubernetes|^ds-[0-9]+)' THEN 'iac'
        WHEN e.payload::jsonb ->> 'scanner' LIKE 'trivy%' THEN 'sca'
        WHEN e.payload::jsonb ->> 'scanner' ~ '^(semgrep|opengrep|sarif:)' THEN 'sast'
        WHEN e.payload::jsonb ->> 'rule_id' ~ '^(home\.appsecgate|opt\.appsecgate)' THEN 'sast'
        WHEN lower(e.payload::jsonb ->> 'rule_id') ~
            '(api-key|private-key|access-token|secret|password|auth-header|credential)'
            THEN 'secret'
        ELSE 'sast'
    END AS category,
    COUNT(*) FILTER (WHERE e.event_type = 'discovered') AS discovered,
    COUNT(*) FILTER (WHERE e.event_type = 'reaffirmed') AS reaffirmed,
    COUNT(*) FILTER (WHERE e.event_type = 'not_found_in_scope') AS not_found_in_scope,
    COUNT(*) FILTER (WHERE e.event_type = 'verify_fixed') AS verify_fixed,
    COUNT(*) FILTER (WHERE e.event_type = 'verify_not_fixed') AS verify_not_fixed,
    COUNT(*) FILTER (WHERE e.event_type = 'verify_wont_fix') AS verify_wont_fix,
    COUNT(*) FILTER (WHERE e.event_type = 'suppressed') AS suppressed,
    COUNT(*) FILTER (WHERE e.event_type = 'suppression_expired') AS suppression_expired,
    COUNT(*) FILTER (WHERE e.event_type = 'unsuppressed') AS unsuppressed,
    COUNT(*) FILTER (WHERE e.event_type = 'reopened') AS reopened
FROM events e
LEFT JOIN aggregates a ON a.project_key = e.project_key AND a.fp = e.fp
WHERE e.fp IS NOT NULL
GROUP BY 1, 2, 3, 4;

COMMENT ON VIEW bi.bi_funnel_daily IS 'bi_dataset_version 0.1.1 (ADR-0026)';

CREATE OR REPLACE VIEW bi.bi_finding_state AS
SELECT
    a.project_key,
    a.fp,
    a.status,
    COALESCE(a.severity, 'unknown') AS severity,
    CASE
        WHEN r.cve_id IS NOT NULL OR r.rule_id ~ '^(CVE-|GHSA-)' THEN 'cve'
        WHEN r.scanner IN ('gitleaks', 'trufflehog') THEN 'secret'
        WHEN lower(r.rule_id) ~ '(iac|terraform|docker|k8s|kubernetes|^ds-[0-9]+)' THEN 'iac'
        WHEN r.scanner LIKE 'trivy%' THEN 'sca'
        WHEN r.scanner ~ '^(semgrep|opengrep|sarif:)' THEN 'sast'
        WHEN r.rule_id ~ '^(home\.appsecgate|opt\.appsecgate)' THEN 'sast'
        WHEN lower(r.rule_id) ~
            '(api-key|private-key|access-token|secret|password|auth-header|credential)'
            THEN 'secret'
        ELSE 'sast'
    END AS category,
    r.rule_id,
    r.scanner,
    NULLIF(a.first_seen_at, '')::timestamptz AS first_seen_at,
    NULLIF(a.last_seen_at, '')::timestamptz AS last_seen_at,
    a.first_seen_branch,
    a.last_seen_branch,
    a.scan_count,
    a.missed_scan_count,
    a.suppression_scope,
    NULLIF(a.suppression_expires_at, '')::timestamptz AS suppression_expires_at,
    NULLIF(a.wont_fix_at, '')::timestamptz AS wont_fix_at,
    a.verified_status,
    NULLIF(a.verified_at, '')::timestamptz AS verified_at,
    NULLIF(a.status_updated_at, '')::timestamptz AS status_updated_at,
    a.affects_ci
FROM aggregates a
LEFT JOIN LATERAL (
    SELECT
        e.payload::jsonb ->> 'rule_id' AS rule_id,
        e.payload::jsonb ->> 'scanner' AS scanner,
        e.payload::jsonb ->> 'cve_id' AS cve_id
    FROM events e
    WHERE e.project_key = a.project_key
      AND e.fp = a.fp
      AND e.payload::jsonb ->> 'rule_id' IS NOT NULL
    ORDER BY (e.payload::jsonb ->> 'scanner' IS NULL),
        NULLIF(e.at, '')::timestamptz DESC
    LIMIT 1
) r ON TRUE;

COMMENT ON VIEW bi.bi_finding_state IS 'bi_dataset_version 0.1.1 (ADR-0026)';

CREATE OR REPLACE VIEW bi.bi_escalation_latency AS
SELECT
    a.project_key,
    a.fp,
    COALESCE(a.severity, 'unknown') AS severity,
    a.status,
    a.last_seen_branch,
    NULLIF(a.first_seen_at, '')::timestamptz AS first_seen_at,
    NULLIF(a.suppressed_at, '')::timestamptz AS suppressed_at,
    NULLIF(a.wont_fix_at, '')::timestamptz AS wont_fix_at,
    NULLIF(a.verified_at, '')::timestamptz AS verified_at,
    a.verified_status,
    EXTRACT(EPOCH FROM (
        NULLIF(a.suppressed_at, '')::timestamptz
        - NULLIF(a.first_seen_at, '')::timestamptz)) / 3600.0 AS hours_to_suppress,
    EXTRACT(EPOCH FROM (
        NULLIF(a.wont_fix_at, '')::timestamptz
        - NULLIF(a.first_seen_at, '')::timestamptz)) / 3600.0 AS hours_to_wont_fix,
    EXTRACT(EPOCH FROM (
        NULLIF(a.verified_at, '')::timestamptz
        - NULLIF(a.first_seen_at, '')::timestamptz)) / 3600.0 AS hours_to_verify
FROM aggregates a;

COMMENT ON VIEW bi.bi_escalation_latency IS 'bi_dataset_version 0.1.1 (ADR-0026)';

CREATE OR REPLACE VIEW bi.bi_scan_runs AS
SELECT
    s.scan_run_id,
    s.project_key,
    s.branch,
    s.commit_sha,
    s.scope,
    NULLIF(s.started_at, '')::timestamptz AS started_at,
    NULLIF(s.completed_at, '')::timestamptz AS completed_at,
    s.status,
    EXTRACT(EPOCH FROM (
        NULLIF(s.completed_at, '')::timestamptz
        - NULLIF(s.started_at, '')::timestamptz)) AS duration_seconds,
    s.verdict,
    (s.completed_at IS NULL
        AND NULLIF(s.started_at, '')::timestamptz < now() - interval '1 hour') AS hung_run,
    s.agent_version,
    s.llm_model,
    s.llm_backend,
    NULLIF(s.counters_json::jsonb ->> 'loc_estimate', '')::bigint AS loc_estimate,
    s.counters_json
FROM scan_runs s;

COMMENT ON VIEW bi.bi_scan_runs IS 'bi_dataset_version 0.1.1 (ADR-0026)';

CREATE OR REPLACE VIEW bi.bi_triage_daily AS
SELECT
    t.project_key,
    date_trunc('day', NULLIF(COALESCE(t.completed_at, s.completed_at), '')::timestamptz)
        AS day,
    COUNT(*) AS runs_with_triage,
    SUM(t.findings_triaged) AS findings_triaged,
    SUM(t.fp_count) AS fp_count,
    SUM(t.tp_count) AS tp_count,
    CASE WHEN SUM(t.findings_triaged) > 0
        THEN SUM(t.fp_count)::numeric / SUM(t.findings_triaged) END AS fp_rate,
    CASE WHEN SUM(t.findings_triaged) > 0
        THEN SUM(t.tp_count)::numeric / SUM(t.findings_triaged) END AS tp_rate,
    COUNT(*) FILTER (WHERE t.verdict_llm = 'clean') AS verdict_clean,
    COUNT(*) FILTER (WHERE t.verdict_llm = 'issues') AS verdict_issues,
    COUNT(*) FILTER (WHERE t.verdict_llm = 'blocked') AS verdict_blocked
FROM triage_summaries t
JOIN scan_runs s ON s.scan_run_id = t.scan_run_id
GROUP BY 1, 2;

COMMENT ON VIEW bi.bi_triage_daily IS 'bi_dataset_version 0.1.1 (ADR-0026)';

COMMIT;
