-- 001_bi_role.sql — dedicated schema `bi` and read-only role (ADR-0026 §2.4).
-- PostgreSQL only. Idempotent; applied manually by the DB owner (psql).
-- Password/secret comes from deployment env, never from this repo.

BEGIN;

CREATE SCHEMA IF NOT EXISTS bi;

-- Cross-project operations credential (ADR-0026 §2.2): deliberately NOT a
-- per-developer credential. It can read only curated bi.* views.
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'appsecgate_bi_reader') THEN
        CREATE ROLE appsecgate_bi_reader
            LOGIN
            NOSUPERUSER
            NOCREATEDB
            NOCREATEROLE
            NOINHERIT
            NOBYPASSRLS
            CONNECTION LIMIT 10;
    END IF;
END
$$;

-- Enforce attributes even if the role already exists.
ALTER ROLE appsecgate_bi_reader
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS CONNECTION LIMIT 10;

-- Bound dashboard queries (ADR-0026 §2.4).
ALTER ROLE appsecgate_bi_reader SET statement_timeout = '15s';

-- Dashboard/variable SQL references views unqualified (bi_funnel_daily, ...):
-- resolve them in schema bi for this role.
ALTER ROLE appsecgate_bi_reader SET search_path = bi;

-- Least privilege: SELECT on bi.* only, nothing else.
GRANT USAGE ON SCHEMA bi TO appsecgate_bi_reader;
GRANT SELECT ON ALL TABLES IN SCHEMA bi TO appsecgate_bi_reader;
ALTER DEFAULT PRIVILEGES IN SCHEMA bi GRANT SELECT ON TABLES TO appsecgate_bi_reader;

-- No access to raw tables (events, aggregates, audit_log, api_keys, ...).
REVOKE ALL ON SCHEMA public FROM appsecgate_bi_reader;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM appsecgate_bi_reader;

COMMIT;
