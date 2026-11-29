# TP: BI dataset + Grafana dashboards validation against corpus-100 data

**ID:** BI-CORPUS100 (renamed from BI-CORPUS300; corpus-300 was cancelled by
the owner on cost grounds — corpus-100 is the only validation target)
**Date:** 2026-11-28 (draft) / 2026-11-29 (executed, see §10)
**Scope:** validate the BI dataset (`appsecgate-master/bi/sql/`, ADR-0026,
dataset 0.1.1) and BOTH Grafana dashboards
(`appsecgate-master/bi/grafana/dashboard.json` and
`dashboard-projects.json`, ADR-0026 as amended) against REAL corpus-100
experiment data instead of the synthetic demo seed.
**Related:** ADR-0026 (dataset/dashboards/skills), ADR-0004 §5 (event model),
ADR-0011 (scan_run observability), `appsecgate-master/bi/README.md`,
`appsecgate-master/bi/sql/MANIFEST.md`,
`bi-dev-artifacts/bi-corpus100-report-2026-11-29.md` (execution report).

---

## 1. Goal and non-goals

### Goal

Prove that the BI views and the two dashboards answer real questions on real
corpus-100 output, and produce a screenshot set + discrepancy report as
evidence.

### Non-goals (explicitly out of scope for this pass)

- No ASOC uploads (cancelled by owner 2026-11-28, ADR-0024 §9).
- No LLM runs, no triage, no re-scanning of any repository.
- No dashboard design rework. Layout defects against the documented
  conventions (ADR-0026 §3.1) are fixed; anything beyond is recorded in the
  discrepancy report, not fixed here.
- No changes to `bi/sql/*.sql`: if a view is found wrong, it is reported as
  a defect, not patched in place.
- No new event types: TTFF/SLA-related gaps are recorded as known gaps only.
- No master code changes; no whitelist expansion for master MCP skills.

---

## 2. Inventory of available corpus outputs (on the corpus node)

| Artifact | Where (typical) | What it is | Used for |
|---|---|---|---|
| Master DB (PostgreSQL or SQLite) with ingested corpus events | corpus run environment | append-only `events`, `aggregates`, `audit_log`, `scan_runs`, triage journals | primary BI source |
| `report.json` per run (corpus-100 repos, incl. repeats) | experiment artifacts dir | final agent report per repo: verdict counts, gate outcome, funnel counters | ground truth for dashboard cross-check |
| Triage journals / `llm_calls.ndjson` | experiment artifacts dir | per-batch verdicts, reuse markers, NEEDS_REVIEW records | spot-checks of funnel metrics |
| Run-config / image id records | experiment artifacts dir | which code/config produced the data | provenance note in the report |

Record in the discrepancy report: total runs, runs by verdict/exit_reason,
date range of events, number of distinct `project_key`s, and any non-corpus
project keys sharing the DB. If any corpus runs were executed against a
SQLite master, note that the BI views are PostgreSQL-only and the
SQLite→PostgreSQL loading path (§4) is mandatory for those runs.

---

## 3. Transfer (read-only)

1. On the corpus node, export a representative master DB snapshot **without
   modifying the source**: `pg_dump` (PostgreSQL) or a file copy of the
   SQLite DB plus a list of which runs/projects it covers.
   Keep ALL event types for the selected projects so funnel views stay
   coherent.
2. Transfer is one-way, read-only on the source: the corpus master keeps
   running untouched; the BI test environment gets a copy.
3. Redaction invariant holds end-to-end: events were redacted at ingest
   (ADR-0004 §5.4), so the dump must not contain raw secrets — verify with a
   quick scan of a random sample of `events.payload` rows before loading.
   If any raw credential is found, STOP and report; do not proceed.
4. Keep the dump off the repo tree; BI test artifacts live outside any
   publication path.

If the corpus master itself is reachable as a PostgreSQL instance (as in the
2026-11-29 execution), it MAY be validated in place read-only — transfer is
then skipped and the fact is recorded in the report.

---

## 4. Load and apply the BI dataset

1. Stand up the dev stack on the BI test machine per
   `docker-compose.dev.yml` header: `cp .env.dev.example .env.dev`, fill in
   passwords, then `make bi-dev-up`.
2. Load the corpus dump into the dev PostgreSQL (container
   `appsecgate-bi-dev-postgres`) into the `appsecgate` DB, using the same
   schema master's init would create (`pg_restore`, or run master once
   against the empty DB then bulk-insert exported tables).
3. Do NOT run `make bi-dev-seed` — synthetic demo data must not pollute the
   real dataset. If demo data was loaded earlier, drop and recreate the
   volume (`make bi-dev-down`, then `make bi-dev-up`).
4. Apply the BI dataset: `make bi-dev-sql` (applies `bi/sql/*.sql` in
   MANIFEST order and sets the `appsecgate_bi_reader` password).
5. Sanity checks after apply:
   - `SELECT obj_description('bi.bi_funnel_daily'::regclass);` returns
     `bi_dataset_version 0.1.1 ...`.
   - Every view in `MANIFEST.md` exists (`SELECT count(*) FROM bi.<view>`
     for each of the 9 views).
   - `bi_scan_runs` row count matches the number of scan runs in the corpus
     inventory (± documented delta).

---

## 5. Point Grafana at the real data

The dev stack wires Grafana to the dev PostgreSQL via
`appsecgate-master/bi/dev/grafana/provisioning/datasources/appsecgate-bi.yaml`
(role `appsecgate_bi_reader`) and provisions BOTH dashboards
(`grafana/dashboard.json`, `grafana/dashboard-projects.json`). Verify:

1. Grafana shows "AppSecGate — AppSec Overview" (uid
   `appsecgate-bi-overview`) AND "AppSecGate — Projects Overview" (uid
   `appsecgate-bi-projects`), provisioned, not manually imported.
2. The `project` variable dropdown lists the corpus project keys, not the
   demo seed names.
3. No panel shows synthetic seed markers; time range covers the corpus
   event window.

## 6. Validation checklist — dashboard variables (both dashboards)

For each of the 5 variables (`project`, `severity`, `category`, `status`,
`branch`):

- [ ] Variable populates from real data (values match a direct SQL query).
- [ ] Variable queries are IDENTICAL in both dashboards.
- [ ] Selecting a single value filters every panel referencing it
      (spot-check 2 panels per variable).
- [ ] "All" selection equals the unfiltered totals.
- [ ] Multi-select behaves as OR of the selected values.
- [ ] `project`: each corpus project key appears exactly once.
- [ ] `severity`: values ⊆ {critical, high, medium, low, info}.
- [ ] `category`: values ⊆ {sast, secret, sca, iac, cve} (taxonomy in
      `bi/README.md`); spot-check 5 findings incl. the 0.1.1 rule-namespace
      fallback (CVE-/GHSA- → cve, gitleaks-style ids → secret, DS-\d+ → iac).
- [ ] `status`: values match the lifecycle states the corpus produced.
- [ ] `branch`: reflects the branches the corpus ran on; empty branch does
      not silently drop findings.

## 7. Validation checklist — panels

Panel IDs refer to each dashboard JSON (schemaVersion 39).

Overview (`dashboard.json`):

- [ ] **P1 Funnel rates** (timeseries, `bi_funnel_daily`): rates in [0,1];
      day buckets align with corpus run dates.
- [ ] **P2 CI Block Rate / Risk Acceptance proxies**: numbers match direct
      SQL on the same window.
- [ ] **P3 Mean Time to Escalate / MTTR** (stat, `bi_escalation_latency`):
      multi-field stat renders horizontal at h ≤ 8 (layout convention).
- [ ] **P4 Findings backlog by status** (barchart, `bi_finding_state`):
      total equals direct SQL count of non-terminal states.
- [ ] **P5 False Positive Rate trend** (timeseries, `bi_triage_daily`).
- [ ] **P6 Top Noisy Rules (30d)** (table, `bi_noisy_rules`): top-1 rule
      verified manually in SQL.
- [ ] **P7 Suppression Debt** (stat, `bi_suppression_debt`): equals direct
      SQL count; zero state handled.
- [ ] **P8 Suppressions expiring soon / expired-but-active** (table): empty
      state renders cleanly when no suppressions exist.
- [ ] **P9 Scan run verdict distribution / hung runs (30d)** (stat,
      `bi_scan_runs`): matches `scan_runs` GROUP BY.

Projects (`dashboard-projects.json`):

- [ ] **P1–P4 stat row** (Projects / Open / Fixed-in-verification /
      Blocked-Clean): each equals a direct SQL count.
- [ ] **P5 Findings by project** (table): per-project totals equal direct
      GROUP BY on `bi_finding_state`; drill-down link targets the Overview
      dashboard.
- [ ] **P6/P7 Top-15 barcharts**: horizontal orientation (long project
      names); top-1 project verified manually in SQL.

Structural acceptance of all of the above (plus grid conventions, bi.*-only
SQL, no-private-infra) is automated in
`appsecgate-master/tests/test_bi_dataset.py`; SQL-level execution against
real data is automated in `bi-dev-artifacts/validate_dashboard_sql.py`.

## 8. Cross-check against corpus report aggregates

1. From the set of `report.json` files, compute: total runs, runs by
   verdict/exit_reason, total findings triaged, verdict distribution
   (TP/FP/NEEDS_REVIEW), gate_block ratio.
2. Compare each aggregate with the corresponding dashboard number
   (P1/P5/P9 primarily; P4 for backlog) for the same projects and window.
3. Acceptance: every compared number matches within documented rounding
   (rates ±1pp) or the delta is explained by a recorded known gap (§9).
4. Include 2–3 deep-dive examples: pick individual findings from a
   report.json and trace them to `bi_finding_state` rows.

## 9. Known gaps (record, do not fix)

- **TTFF (time-to-first-finding) and SLA metrics are unavailable**: they
  require future event types not emitted by the corpus pipeline (ADR-0026
  §7). Any panel/proxy touching them is approximate.
- Some views are documented approximations (category taxonomy heuristic,
  escalation latency proxies, risk-acceptance proxies). Record each
  approximation observed in real data and its measured deviation.
- `bi_funnel_daily` retention and long-term granularity are open
  (ADR-0026 §7); note the observed day-bucket behaviour on the real range.
- If the corpus pipeline emits no verify_fix / suppression / `issues`
  verdicts, the corresponding series (Agent Fix Rate, panels 7/8, "issues")
  are legitimately zero/empty — a data gap, not a view defect.
- Non-corpus project keys sharing the master DB inflate project-level
  panels; record them in the inventory.

## 10. Execution record (2026-11-29, subagent BI-100-01)

Full detail in `bi-dev-artifacts/bi-corpus100-report-2026-11-29.md`.

**Data identification (critical):** corpus-100 = the **vibe100** stage-3
cohort. Master-side state = the **pg1** dump (70/100 keys: 56 vibe100 + 14
vibe100fix; the 30 zero-finding repos produced no events). The live
`appsecgate-bi-corpus-*` stack holds **pg2 = the partial corpus-300
(agent300) run** — validated separately (owner's own pass in
`/home/animage/projects/tp-0001/bi-validation-artifacts/`); it is NOT the
corpus-100 dataset and was not mixed into this cross-check.

- **§2 inventory:** deterministic aggregates from the owner tree
  `/home/animage/projects/tp-0001/tp/tp-0001/artifacts/` (read-only;
  R100-01 reproduced headline numbers 45/45): 114 runs (100 vibe100 +
  14 vibe100fix), exit_reasons gate_block 70 / report_generated 30 /
  llm_error 14; funnel raw 4,931 / shown 574; model verdicts TP 435 /
  FP 59 / NR 70; final triage TP 389 / FP 116.
- **§3–§4 load + apply:** throwaway container
  `appsecgate-bi-vibe100-postgres` on a docker-volume **copy** of pg1
  (original untouched). BI dataset 0.1.1 applied (all 9 views, version
  stamp verified). `scan_runs`/`triage_summaries` absent in pg1
  (pre-ADR-0011) → stubs created and loaded from the 114 `report.json`
  files (documented shim, same pattern as the owner's pg2 pass).
- **§8 aggregate cross-check** (`bi-dev-artifacts/crosscheck_vibe100.py` →
  `crosscheck-vibe100.json`): 18 checks, 17 exact/OK:
  - runs 114/114; outcome mix matches exactly (blocked 70 / clean 30 /
    error 14); master keys == final gate_block repo keys exactly (70/70);
  - triage sums identical (564/59/435); triage.json composition explained
    (505 = TP+NR re-classified to 389/116);
  - findings: DB 4,554 discovered vs funnel raw 4,931 — single explained
    delta (−377, edge fingerprint dedup on 20 repos, zero master
    rejections);
  - suppressions: 0 on vibe100 keys (the 198 suppressed events in pg1 all
    belong to pygoat gate-cycle fixtures; `bi_suppression_debt` verified
    working on those 198 rows);
  - 3 deep-dives traced triage-TP findings into `bi_finding_state` with
    correct 0.1.1 taxonomy (secret/sast/cve).
- **Defect fixed in pass (dashboard):** overview P3 stat `orientation:
  auto → horizontal` (layout convention violation). No view/SQL defects
  found on corpus-100 data.
- **Open for owner:** Grafana UI acceptance on corpus-100 data — needs the
  BI datasource pointed at a pg1-backed deployment plus the UI/screenshot
  pass (credentials were not used by the agent). Existing UI evidence
  (owner's + `bi-dev-artifacts/*.png`) covers pg2/synthetic, not vibe100.

## 11. Deliverables

1. **Screenshot set** (PNG, next to the report): full dashboard per
   meaningful variable combination of BOTH dashboards on corpus-100 data —
   OWNER PENDING (§10).
2. **Discrepancy report** — DONE:
   `bi-dev-artifacts/bi-corpus100-report-2026-11-29.md`.
3. **Helper scripts** — DONE: `bi-dev-artifacts/validate_dashboard_sql.py`
   (variable + panel SQL execution), `bi-dev-artifacts/crosscheck_vibe100.py`
   (§8 aggregate cross-check → `crosscheck-vibe100.json`).

## 12. Execution notes

- STOP conditions: raw secret in dump/events (spot-check passed 2026-11-29:
  0 matches for private-key/AWS/bearer patterns, 463 redaction markers
  found), schema mismatch blocking loading.
- Redaction invariant: agents must not read `.env.dev`; stack credentials
  are used only via the running containers' own configuration.
