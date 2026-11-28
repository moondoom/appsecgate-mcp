# TP: BI dataset + Grafana dashboard validation against corpus-300 data

**ID:** BI-CORPUS300
**Date:** 2026-11-28 (draft; executed later by the owner on the node that
holds the corpus-300 results)
**Scope:** validate the BI dataset (`appsecgate-master/bi/sql/`, ADR-0026) and
the Grafana dashboard (`appsecgate-master/bi/grafana/dashboard.json`) against
REAL corpus-300 experiment data instead of the synthetic demo seed.
**Executor:** owner (the corpus results live on another machine; this plan
is a runbook for that node). No code changes are part of this plan.
**Related:** ADR-0026 (dataset/dashboard/skills), ADR-0004 §5 (event model),
ADR-0011 (scan_run observability), `appsecgate-master/bi/README.md`,
`appsecgate-master/bi/sql/MANIFEST.md`.

---

## 1. Goal and non-goals

### Goal

Prove that the BI views and the dashboard answer real questions on real
corpus-300 output, and produce a screenshot set + discrepancy report as
evidence.

### Non-goals (explicitly out of scope for this pass)

- No ASOC uploads (cancelled by owner 2026-11-28, ADR-0024 §9).
- No LLM runs, no triage, no re-scanning of any repository.
- No dashboard design rework (tiles are known to need rework; dashboard.json
  is intentionally uncommitted). Layout problems are recorded in the
  discrepancy report, not fixed here.
- No changes to `bi/sql/*.sql`: if a view is found wrong, it is reported as
  a defect, not patched in place.
- No new event types: TTFF/SLA-related gaps are recorded as known gaps only.
- No master code changes; no whitelist expansion for master MCP skills.

---

## 2. Inventory of available corpus outputs (on the corpus node)

Before starting, enumerate and record what actually exists:

| Artifact | Where (typical) | What it is | Used for |
|---|---|---|---|
| Master DB (PostgreSQL or SQLite) with ingested corpus events | corpus run environment | append-only `events`, `aggregates`, `audit_log`, `scan_runs`, triage journals | primary BI source |
| `report.json` per run (300 repos, incl. repeats) | experiment artifacts dir | final agent report per repo: verdict counts, gate outcome, funnel counters | ground truth for dashboard cross-check |
| Triage journals / `llm_calls.ndjson` | experiment artifacts dir | per-batch verdicts, reuse markers, NEEDS_REVIEW records | spot-checks of funnel metrics |
| Run-config / image id records | experiment artifacts dir | which code/config produced the data | provenance note in the report |
| Prometheus/GPU telemetry (if kept) | monitoring stack | wall-time windows | optional context for scan-run panels |

Record in the discrepancy report: total runs with `report.json`, runs by
`exit_reason` (`report_generated`, `gate_block`, `timeout`, …), date range of
events, number of distinct `project_key`s. If any corpus runs were executed
against a SQLite master, note that the BI views are PostgreSQL-only and the
SQLite→PostgreSQL loading path (§4) is mandatory for those runs.

---

## 3. Transfer (read-only)

1. On the corpus node, export a representative master DB snapshot **without
   modifying the source**: `pg_dump` (PostgreSQL) or a file copy of the
   SQLite DB plus a list of which runs/projects it covers.
   - Preferred: full dump if it is small enough; otherwise pick a
     representative subset (at least the 20 preflight repos + ~100 main-corpus
     repos + the 10 repeat runs), keeping ALL event types for the selected
     projects so funnel views stay coherent.
   - Alternative: export the raw `events`/`aggregates`/`scan_runs`/journals
     tables to CSV/NDJSON and load those (document which path was taken).
2. Transfer is one-way, read-only on the source: the corpus master keeps
   running untouched; the BI test environment gets a copy.
3. Redaction invariant holds end-to-end: events were redacted at ingest
   (ADR-0004 §5.4), so the dump must not contain raw secrets — verify with a
   quick scan of a random sample of `events.payload` rows before loading.
   If any raw credential is found, STOP and report; do not proceed.
4. Keep the dump off the repo tree; BI test artifacts live outside any
   publication path.

---

## 4. Load into PostgreSQL and apply the BI dataset

1. Stand up the dev stack on the BI test machine per
   `docker-compose.dev.yml` header: `cp .env.dev.example .env.dev`, fill in
   passwords, then `make bi-dev-up`.
2. Load the corpus dump into the dev PostgreSQL (container
   `appsecgate-bi-dev-postgres`), into the `appsecgate` DB that master
   expects, using the same schema master's init would create. Options:
   - `pg_restore`/plain-SQL restore of a PostgreSQL dump; or
   - run master once against the empty DB to create the schema, then bulk
     insert the exported tables (CSV/NDJSON path).
3. Do NOT run `make bi-dev-seed` — synthetic demo data must not pollute the
   real dataset. If demo data was loaded earlier, drop and recreate the
   volume (`make bi-dev-down` removes volumes, then `make bi-dev-up`).
4. Apply the BI dataset: `make bi-dev-sql` (applies `bi/sql/*.sql` in
   MANIFEST order and sets the `appsecgate_bi_reader` password).
5. Sanity checks after apply:
   - `SELECT obj_description('bi_funnel_daily'::regclass);` returns
     `bi_dataset_version 0.1.0`.
   - Every view in `MANIFEST.md` exists and returns rows
     (`SELECT count(*) FROM bi.<view>` for each of the 9 views).
   - `bi_scan_runs` row count matches the number of scan runs in the corpus
     inventory (± documented delta).

---

## 5. Point Grafana at the real data

The dev stack already wires Grafana to the dev PostgreSQL via
`appsecgate-master/bi/dev/grafana/provisioning/datasources/appsecgate-bi.yaml`
(role `appsecgate_bi_reader`). Once the real data is loaded per §4, the
provisioned dashboard (`provisioning/dashboards/appsecgate-bi.yaml` →
`grafana/dashboard.json`) reads real data with no further changes. Verify:

1. Grafana at `http://<host>:3000` shows the "AppSecGate — AppSec Overview"
   dashboard (provisioned, not manually imported).
2. The `project` variable dropdown lists the corpus project keys, not the
   demo seed names.
3. No panel shows the synthetic seed markers; time range covers the corpus
   event window.

If the dashboard cannot be provisioned in this environment (owner's rework
in progress), import `grafana/dashboard.json` manually via the Grafana UI
and note the deviation in the report.

---

## 6. Validation checklist — dashboard variables

For each of the 5 variables (`project`, `severity`, `category`, `status`,
`branch`):

- [ ] Variable populates from real data (values match a direct SQL query
      against the source tables/views).
- [ ] Selecting a single value filters every panel that references the
      variable (spot-check 2 panels per variable).
- [ ] "All" selection equals the unfiltered totals.
- [ ] Multi-select (where enabled) behaves as OR of the selected values.
- [ ] `project`: each corpus project key appears exactly once; cross-project
      numbers are independent (pick 2 projects, compare sums vs combined).
- [ ] `severity`: values ⊆ {critical, high, medium, low, info}.
- [ ] `category`: values ⊆ {sast, secret, sca, iac, cve} (taxonomy in
      `bi/README.md`); spot-check 5 findings: view category == manual
      derivation from scanner/rule.
- [ ] `status`: values match the lifecycle states produced by the corpus
      (SHOWN / POTENTIALLY_FIXED / FIXED / SUPPRESSED / WONT_FIX / REOPENED
      as applicable).
- [ ] `branch`: reflects the branches the corpus actually ran on; unknown/
      empty branch handling does not silently drop findings.

## 7. Validation checklist — panels

Panel IDs refer to `grafana/dashboard.json` (schemaVersion 39).

- [ ] **P1 Funnel rates (Agent Fix / Self-Service / Escalation)**
      (timeseries, `bi_funnel_daily`): rates in [0,1]; daily buckets align
      with corpus run dates; no negative or >1 values.
- [ ] **P2 CI Block Rate / Risk Acceptance proxies** (timeseries): proxy
      nature documented; numbers match direct SQL on the same window.
- [ ] **P3 Mean Time to Escalate / MTTR** (stat, `bi_escalation_latency`):
      compare against a hand-computed median/mean on the underlying events
      for one project.
- [ ] **P4 Findings backlog by status** (barchart, `bi_finding_state`):
      total backlog equals `count(*)` of non-terminal states in SQL; status
      breakdown matches group-by.
- [ ] **P5 False Positive Rate trend** (timeseries): FP rate per day/week
      matches triage journal aggregates for a sample week.
- [ ] **P6 Top Noisy Rules (30d)** (table, `bi_noisy_rules`): ordering by
      the documented metric; top-1 rule verified manually in SQL.
- [ ] **P7 Suppression Debt** (stat, `bi_suppression_debt`): equals direct
      SQL count of active suppressions; zero/suppressed states handled.
- [ ] **P8 Suppressions expiring soon / expired-but-active** (table):
      boundary cases (expires within 30d, already expired but finding still
      active) match SQL; empty state renders cleanly if no suppressions.
- [ ] **P9 Scan run verdict distribution / hung runs (30d)** (stat,
      `bi_scan_runs`): verdict distribution matches `scan_runs` group-by;
      hung-run count matches runs without terminal status.

## 8. Cross-check against corpus report aggregates

The dashboards must agree with the deterministic corpus aggregates:

1. From the set of `report.json` files, compute (with a small script, kept
   as a report artifact): total runs, runs by verdict/exit_reason, total
   findings triaged, verdict distribution (TP/FP/NEEDS_REVIEW), reuse ratio,
   gate_block ratio.
2. Compare each aggregate with the corresponding dashboard number
   (P1/P5/P9 primarily; P4 for backlog) for the same projects and window.
3. Acceptance: every compared number matches within documented rounding
   (rates ±1pp) or the delta is explained by a recorded known gap (§9).
4. Include 2–3 deep-dive examples in the report: pick individual findings
   from a report.json and trace them to `bi_finding_state` rows.

## 9. Known gaps (record, do not fix)

- **TTFF (time-to-first-finding) and SLA metrics are unavailable**: they
  require future event types not emitted by the corpus pipeline (ADR-0026
  §7 open questions). Any panel/proxy touching them is approximate.
- Some views are documented approximations (category taxonomy heuristic,
  escalation latency proxies, risk-acceptance proxies). Record each
  approximation observed in real data and its measured deviation.
- `bi_funnel_daily` retention and long-term granularity are open
  (ADR-0026 §7); note the observed day-bucket behaviour on the real range.
- Branch coverage depends on what the corpus runs recorded; missing branch
  values are a data gap, not a view defect.

## 10. Deliverables

1. **Screenshot set** (PNG, stored next to this plan's report): one full
   dashboard screenshot per meaningful variable combination (at minimum:
   All-projects overview, one single project, one severity filter, one
   category filter), plus per-panel close-ups where a discrepancy was found.
2. **Discrepancy report** (Markdown, in `docs/reports/` on the corpus
   node): inventory numbers (§2), transfer/loading path taken (§3–§4),
   checklist results (§6–§7), aggregate comparison table with deltas (§8),
   known gaps observed (§9), defect list (view or panel bugs found) —
   defects are reported only, not fixed in this pass.
3. The helper script used for §8 aggregate computation, committed by the
   owner if reusable.

## 11. Execution notes

- Owner runs this on the node with the corpus results; expected effort is a
  few hours including screenshot collection.
- Any STOP condition (raw secret in dump, schema mismatch that blocks
  loading) aborts the pass and is reported back before any fix attempt.
