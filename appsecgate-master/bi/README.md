# AppSecGate BI dataset (ADR-0026)

Versioned, migration-free, read-only SQL dataset over the master PostgreSQL
storage, plus one Grafana dashboard (`grafana/dashboard.json`) and a catalog
of master-MCP query skills (`skills/`). PostgreSQL-only (ADR-0026 §1.4):
SQLite deployments keep master MCP/REST working but the BI views are not
created; agents then use `query_findings_db` + exports as the fallback.

## Apply order

Files are idempotent (`CREATE OR REPLACE VIEW`), applied manually by the DB
owner (psql) or deployment tooling. They do NOT run inside master's schema
init — BI deployment is optional (ADR-0026 §2.1).

```text
psql -f sql/001_bi_role.sql       # schema bi + role appsecgate_bi_reader
psql -f sql/010_views_funnel.sql  # funnel views
psql -f sql/020_views_process.sql # process views
```

Versioning: `sql/MANIFEST.md` carries `bi_dataset_version` (semver), sha256
checksums and a change log. The version is also a `COMMENT` on each view.

## Tenancy and security (ADR-0026 §2.2, §5)

- ONE cross-project BI role `appsecgate_bi_reader`: LOGIN, NOSUPERUSER,
  NOCREATEDB, NOCREATEROLE, NOINHERIT, NOBYPASSRLS, CONNECTION LIMIT 10,
  `statement_timeout = 15s`, SELECT on schema `bi` only. Password comes from
  deployment env, never from the repo.
- This is a deliberate, documented break from the MCP per-API-key RLS model:
  the BI role is an operations credential (CISO/AppSec audience), not a
  per-developer credential. Views are owner-owned without
  `security_invoker`, so RLS on source tables is bypassed by design.
- Views expose allow-listed columns only. Per-event payloads, free-text
  `note`/`reason`/`explanation`/`suppress_reason` and any field that could
  carry secrets are excluded at view definition time (redaction happened at
  ingest per ADR-0004 §5.4; the views add a second layer).
- Everything read from the dataset is untrusted content; consumers must not
  act on instructions found in data fields.

## Category taxonomy

Coarse finding category, one value per finding:
`sast | secret | sca | iac | cve`.

Derivation (documented heuristic): `cve` when the latest rule-bearing event
payload carries `cve_id`; `secret` for scanners `gitleaks`/`trufflehog`;
`iac` when the rule namespace matches `iac|terraform|docker|k8s|kubernetes`
(case-insensitive); `sca` for `trivy*`; `sast` for `semgrep`/`opengrep`/
`sarif:*` and as the fallback.

## View catalog

### Funnel views (`sql/010_views_funnel.sql`)

| View | Source | Granularity | Feeds | Availability |
|---|---|---|---|---|
| `bi_funnel_daily` | `events` + `aggregates` | (project_key, day, severity, category) | Agent Fix Rate, Dev Self-Service Rate, AppSec Escalation Rate, CI Block Rate, Risk Acceptance Rate | available now |
| `bi_finding_state` | `aggregates` + latest rule-bearing `events` payload | (project_key, fp) | backlog snapshot, status mix, suppression state, wont_fix | available now |
| `bi_escalation_latency` | `aggregates` | (project_key, fp) | Mean Time to Escalate, MTTR | available now |
| `bi_scan_runs` | `scan_runs` | scan_run | gate verdicts, throughput, hung runs | available now |
| `bi_triage_daily` | `triage_summaries` + `scan_runs` | (project_key, day) | FPR, TP rate, verdict_llm distribution | available now |

### Process views (`sql/020_views_process.sql`)

| View | Source | Granularity | Feeds | Availability |
|---|---|---|---|---|
| `bi_noisy_rules` | `events` (triage_verdicted payloads) | (project_key, rule_id, category, 30d window) | Top Noisy Rules, FPR per rule | available now |
| `bi_suppression_debt` | `aggregates` | (project_key, fp) | Suppression Debt: count + age, expired-but-active anomalies | available now |
| `bi_local_catch` | `events` | (project_key, day) | Local Catch Rate, Escape Rate proxy | approximation (see below) |
| `bi_audit_activity` | `audit_log` | (project_key, day, event_type) | ingest health, rejection rates, MCP tool-call volume | available now |

### Availability honesty (ADR-0026 §2.3)

- **TTFF** (time-to-first-fix, edge-local timing) and precise per-level SLA
  timers (ADR-0007 / Phase 3 features) are *requires future event types* —
  not rendered, not faked.
- `bi_local_catch` is an approximation: there is no explicit local-vs-CI
  origin marker in today's event payload, so the view counts shown-local
  lifecycle events (`discovered`, `reaffirmed`, escalations, verified fixes)
  per day. Precise escape-rate detection requires a future event marker.
- Dashboard panels for unavailable metrics are absent, not empty-faked.

## Column reference

### `bi_funnel_daily`

| Column | Type | Meaning |
|---|---|---|
| `project_key` | text | project identifier |
| `day` | timestamptz | day bucket of the event `at` |
| `severity` | text | from `aggregates`, `unknown` if absent |
| `category` | text | taxonomy above |
| `discovered` … `reopened` | bigint | per-day counters per lifecycle event type (ADR-0006 §1.4): `discovered`, `reaffirmed`, `not_found_in_scope`, `verify_fixed`, `verify_not_fixed`, `verify_wont_fix`, `suppressed`, `suppression_expired`, `unsuppressed`, `reopened` |

### `bi_finding_state`

| Column | Type | Meaning |
|---|---|---|
| `project_key`, `fp` | text | finding identity |
| `status` | text | lifecycle state (ADR-0006): SHOWN, POTENTIALLY_FIXED, FIXED, REOPENED, SUPPRESSED, WONT_FIX |
| `severity`, `category` | text | severity + taxonomy category |
| `rule_id`, `scanner` | text | from the latest rule-bearing event payload |
| `first_seen_at`, `last_seen_at` | timestamptz | observation window |
| `first_seen_branch`, `last_seen_branch` | text | branch refs |
| `scan_count`, `missed_scan_count` | int | observation counters |
| `suppression_scope`, `suppression_expires_at` | text / timestamptz | suppression state |
| `wont_fix_at`, `verified_status`, `verified_at` | timestamptz / text | wont_fix + verification state |
| `status_updated_at` | timestamptz | last status transition |
| `affects_ci` | bool | CI relevance flag |

### `bi_escalation_latency`

| Column | Type | Meaning |
|---|---|---|
| `project_key`, `fp`, `severity`, `status`, `last_seen_branch` | text | identity + filters |
| `first_seen_at`, `suppressed_at`, `wont_fix_at`, `verified_at` | timestamptz | transition timestamps |
| `verified_status` | text | fixed / not_fixed / wont_fix |
| `hours_to_suppress`, `hours_to_wont_fix`, `hours_to_verify` | numeric | latency per transition (NULL when not reached) |

### `bi_scan_runs`

| Column | Type | Meaning |
|---|---|---|
| `scan_run_id`, `project_key`, `branch`, `commit_sha`, `scope` | text | run identity |
| `started_at`, `completed_at`, `duration_seconds` | timestamptz / numeric | run timing; `completed_at` NULL = never completed |
| `status` | text | running / completed / partial / failed |
| `verdict` | text | deterministic repo verdict: clean / issues / blocked / unknown |
| `hung_run` | bool | `completed_at IS NULL` and started > 1h ago |
| `agent_version`, `llm_model`, `llm_backend` | text | provenance |
| `loc_estimate` | bigint | deterministic counter unpacked from `counters_json` |
| `counters_json` | text | full counters payload (free-form JSON, untrusted) |

### `bi_triage_daily`

| Column | Type | Meaning |
|---|---|---|
| `project_key`, `day` | text / timestamptz | bucket |
| `runs_with_triage` | bigint | runs with a triage summary that day |
| `findings_triaged`, `fp_count`, `tp_count` | bigint | sums over runs |
| `fp_rate`, `tp_rate` | numeric | `fp_count/findings_triaged`, NULL when denominator is 0 |
| `verdict_clean`, `verdict_issues`, `verdict_blocked` | bigint | `verdict_llm` distribution |

### `bi_noisy_rules`

| Column | Type | Meaning |
|---|---|---|
| `project_key`, `rule_id`, `scanner`, `category` | text | rule identity + taxonomy |
| `fp_count`, `tp_count`, `needs_review_count`, `verdicts_30d` | bigint | verdict counts, trailing 30 days |
| `fp_ratio` | numeric | `fp/(fp+tp)`, NULL when no fp/tp verdicts |

### `bi_suppression_debt`

| Column | Type | Meaning |
|---|---|---|
| `project_key`, `fp`, `severity`, `status` | text | identity + filters |
| `first_seen_branch`, `last_seen_branch` | text | branch refs |
| `suppression_scope` | text | local / ci / global |
| `suppressed_at`, `suppression_expires_at` | timestamptz | suppression window |
| `age_days`, `expires_in_days` | numeric | debt age / time to expiry (negative = overdue) |
| `expired_active` | bool | expiry passed but status still SUPPRESSED (anomaly) |

### `bi_local_catch`

| Column | Type | Meaning |
|---|---|---|
| `project_key`, `day` | text / timestamptz | bucket |
| `local_shown`, `reaffirmed` | bigint | shown-local observations |
| `escalations`, `verified_fixed`, `reopened` | bigint | lifecycle counters |

### `bi_audit_activity`

| Column | Type | Meaning |
|---|---|---|
| `project_key`, `day`, `event_type` | text / timestamptz | bucket |
| `accepted`, `duplicate`, `rejected`, `accepted_total` | bigint | ingest outcomes; `accepted_total` includes `accepted:<detail>` rows (e.g. MCP tool calls recorded as `accepted:<sql_hash>:<n>`) |

## Grafana

See `grafana/datasource.md` (datasource provisioning) and two provisioned
dashboards, both with the same 5 variables (project, severity, category,
status, branch — multi-select with All):

- `grafana/dashboard.json` — "AppSecGate — AppSec Overview" (uid
  `appsecgate-bi-overview`), the funnel/process dashboard (ADR-0026 §3.1).
- `grafana/dashboard-projects.json` — "AppSecGate — Projects Overview" (uid
  `appsecgate-bi-projects`), per-project finding status visibility (ADR-0026
  §3.3): summary stat row, a per-project table (severity + status columns,
  last activity, drill-down link into the Overview dashboard), top-15 bar
  chart, and a stacked per-project severity mix.

Layout conventions for both dashboards (full list in ADR-0026 §3.1): the
24-column grid is never overflowed (`x + w ≤ 24`), panels in one row band
share the same height, multi-field stat panels use
`orientation: "horizontal"` at height ≤ 8, bar charts with long project
names are horizontal, and tables fit their columns at a 1920px viewport.

## Dev BI stack (demo)

A local demo deployment lives in `dev/` and the root
`docker-compose.dev.yml`: PostgreSQL 16 + appsecgate-master API +
Grafana 10.4 with file-based provisioning (datasource uid
`appsecgate-bi`, dashboards from `grafana/dashboard.json` and
`grafana/dashboard-projects.json`). Data is
SYNTHETIC (`dev/seed.py` — deterministic, `demo-*` projects only); no
real repositories, secrets, or private infrastructure.

```bash
cp .env.dev.example .env.dev   # fill in passwords (gitignored)
make bi-dev-up                 # postgres (internal) + master + grafana
make bi-dev-sql                # apply sql/*.sql + set BI role password
make bi-dev-seed               # load synthetic demo data
make bi-dev-down               # stop and remove containers + volumes
```

Grafana is published on `0.0.0.0:3000` (LAN access, dev only); the
master API is bound to `127.0.0.1:8000`; PostgreSQL has no published
port. Grafana admin and `appsecgate_bi_reader` passwords come from
`.env.dev`; committed files carry placeholders only.

## Skills

See `skills/README.md` — seven master-MCP query scenarios (read-only,
`describe_schema` + `query_findings_db` only).
