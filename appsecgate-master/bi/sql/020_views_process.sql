-- 020_views_process.sql — process metric views (ADR-0026 §2.3).
-- PostgreSQL only. Idempotent. Same tenancy model as 010_views_funnel.sql.

BEGIN;

-- Top Noisy Rules / FPR per rule, trailing 30 days, from triage_verdicted
-- event payloads (rule-bearing verdicts only).
-- Same taxonomy as 010_views_funnel.sql: when scanner is absent from the
-- payload, the rule namespace decides (CVE-/GHSA- → cve, DS-\d+ → iac,
-- gitleaks-style secret rule names → secret). The secret keywords match rule
-- NAMES only, never credential values.
CREATE OR REPLACE VIEW bi.bi_noisy_rules AS
SELECT
    e.project_key,
    e.payload::jsonb ->> 'rule_id' AS rule_id,
    e.payload::jsonb ->> 'scanner' AS scanner,
    CASE
        WHEN e.payload::jsonb ->> 'cve_id' IS NOT NULL
            OR e.payload::jsonb ->> 'rule_id' ~ '^(CVE-|GHSA-)' THEN 'cve'
        WHEN e.payload::jsonb ->> 'scanner' IN ('gitleaks', 'trufflehog') THEN 'secret'
        WHEN lower(e.payload::jsonb ->> 'rule_id') ~
            '(iac|terraform|docker|k8s|kubernetes|^ds-[0-9]+)'
            THEN 'iac'
        WHEN e.payload::jsonb ->> 'scanner' LIKE 'trivy%' THEN 'sca'
        WHEN e.payload::jsonb ->> 'scanner' ~ '^(semgrep|opengrep|sarif:)' THEN 'sast'
        WHEN e.payload::jsonb ->> 'rule_id' ~ '^(home\.appsecgate|opt\.appsecgate)' THEN 'sast'
        WHEN lower(e.payload::jsonb ->> 'rule_id') ~
            '(api-key|private-key|access-token|secret|password|auth-header|credential)'
            THEN 'secret'
        ELSE 'sast'
    END AS category,
    COUNT(*) FILTER (WHERE e.payload::jsonb ->> 'verdict' = 'FALSE_POSITIVE') AS fp_count,
    COUNT(*) FILTER (WHERE e.payload::jsonb ->> 'verdict' = 'TRUE_POSITIVE') AS tp_count,
    COUNT(*) FILTER (WHERE e.payload::jsonb ->> 'verdict' = 'NEEDS_REVIEW')
        AS needs_review_count,
    COUNT(*) AS verdicts_30d,
    COUNT(*) FILTER (WHERE e.payload::jsonb ->> 'verdict' = 'FALSE_POSITIVE')::numeric
        / NULLIF(
            COUNT(*) FILTER (WHERE e.payload::jsonb ->> 'verdict'
                IN ('FALSE_POSITIVE', 'TRUE_POSITIVE')),
            0) AS fp_ratio
FROM events e
WHERE e.event_type = 'triage_verdicted'
  AND e.payload::jsonb ->> 'rule_id' IS NOT NULL
  AND NULLIF(e.at, '')::timestamptz >= now() - interval '30 days'
GROUP BY 1, 2, 3, 4;

COMMENT ON VIEW bi.bi_noisy_rules IS 'bi_dataset_version 0.1.1 (ADR-0026)';

-- Suppression Debt: active suppressions with age and expiry anomalies.
-- suppress_reason is excluded: free text, redacted at ingest but still
-- untrusted content (ADR-0026 §5 allow-listed columns only).
CREATE OR REPLACE VIEW bi.bi_suppression_debt AS
SELECT
    a.project_key,
    a.fp,
    COALESCE(a.severity, 'unknown') AS severity,
    a.status,
    a.first_seen_branch,
    a.last_seen_branch,
    a.suppression_scope,
    NULLIF(a.suppressed_at, '')::timestamptz AS suppressed_at,
    NULLIF(a.suppression_expires_at, '')::timestamptz AS suppression_expires_at,
    EXTRACT(DAY FROM now() - NULLIF(a.suppressed_at, '')::timestamptz) AS age_days,
    EXTRACT(DAY FROM NULLIF(a.suppression_expires_at, '')::timestamptz - now())
        AS expires_in_days,
    (NULLIF(a.suppression_expires_at, '')::timestamptz < now()
        AND a.status = 'SUPPRESSED') AS expired_active
FROM aggregates a
WHERE a.suppression_scope IS NOT NULL;

COMMENT ON VIEW bi.bi_suppression_debt IS 'bi_dataset_version 0.1.1 (ADR-0026)';

-- Local Catch Rate / escape proxy (approximation, see README): shown-local
-- lifecycle events per day. Precise CI-escape marking requires a future
-- event-type marker (README §availability).
CREATE OR REPLACE VIEW bi.bi_local_catch AS
SELECT
    e.project_key,
    date_trunc('day', NULLIF(e.at, '')::timestamptz) AS day,
    COUNT(*) FILTER (WHERE e.event_type = 'discovered') AS local_shown,
    COUNT(*) FILTER (WHERE e.event_type = 'reaffirmed') AS reaffirmed,
    COUNT(*) FILTER (WHERE e.event_type IN ('suppressed', 'verify_wont_fix'))
        AS escalations,
    COUNT(*) FILTER (WHERE e.event_type = 'verify_fixed') AS verified_fixed,
    COUNT(*) FILTER (WHERE e.event_type = 'reopened') AS reopened
FROM events e
WHERE e.fp IS NOT NULL
GROUP BY 1, 2;

COMMENT ON VIEW bi.bi_local_catch IS 'bi_dataset_version 0.1.1 (ADR-0026)';

-- Ingest health / rejection rates / MCP tool-call volume from audit_log.
CREATE OR REPLACE VIEW bi.bi_audit_activity AS
SELECT
    l.project_key,
    date_trunc('day', NULLIF(l.received_at, '')::timestamptz) AS day,
    l.event_type,
    COUNT(*) FILTER (WHERE l.outcome = 'accepted') AS accepted,
    COUNT(*) FILTER (WHERE l.outcome = 'duplicate') AS duplicate,
    COUNT(*) FILTER (WHERE l.outcome LIKE 'rejected%') AS rejected,
    COUNT(*) FILTER (WHERE l.outcome LIKE 'accepted%') AS accepted_total
FROM audit_log l
GROUP BY 1, 2, 3;

COMMENT ON VIEW bi.bi_audit_activity IS 'bi_dataset_version 0.1.1 (ADR-0026)';

COMMIT;
