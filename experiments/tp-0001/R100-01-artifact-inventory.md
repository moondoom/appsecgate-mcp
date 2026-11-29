# R100-01 — Corpus-100 artifact inventory and reproducibility audit

Dates: 2026-11-29 (initial audit + continuation after owner pointer).
Auditor: subagent R100-01. Scope: audit only; no new scans, no LLM runs.

## 1. Executive summary (updated)

**Primary corpus-100 data exists and the headline numbers reproduce.**
The artifacts are absent from this git checkout (they are gitignored,
`.gitignore:80–86`, and were never tracked), but the owner preserved the full
experiment tree at `/home/animage/projects/tp-0001/`:

- `tp/tp-0001/` — complete `experiments/tp-0001/` working tree (25 GB):
  `artifacts/` (1,674 entries), `repos/` (325 frozen clones), `runtime/`
  (edge SQLite state per run), `progress.json`, `stage2-freeze.json`.
- `300_pg_dump*.tar.gz` + extracted `pg1..pg4/` — PostgreSQL master dumps;
  `pg1` holds the vibe100/gate-cycle master state, `pg2` the agent300 run
  (see owner's `CLASSIFICATION.md` there).

A recompute script run against that tree passes **45/45 checks** against the
numbers published in REPORT.md / FINDINGS.md
(`r100_analysis/recompute_headline_results.json`). All 15 internal-consistency
checks from the first audit also pass
(`r100_analysis/consistency_check_results.json`).

### Provenance choice (multiple copies exist)

Canonical source for this audit: **`/home/animage/projects/tp-0001/tp/tp-0001/`
(extracted from `300_tp.tgz`)**, because it is the complete self-describing
tree (artifacts + repos + runtime + freeze files, mtimes 2026-11-03…11-09,
documented by the owner's `CLASSIFICATION.md`). The four PG dumps are
complementary master-side state, not alternatives to the artifact tree; they
were not mixed into artifact recomputation. Per CLASSIFICATION.md, pg1 covers
only 70 of 100 vibe100 project keys — so for master-side questions the
artifact tree remains authoritative.

## 2. Artifact inventory

### 2.1 In this checkout (tracked in git) — unchanged from first audit

Narrative layer only: `REPORT.md`, `FINDINGS.md`, `SCRIPTS.md`, scenario
docs, `resources.json`, `improvements_log.json`, `fixtures/`,
`repos/stage1_project.json`, `gate_tests/tests.json`, `schema.json`,
`prompts_hash.txt`, and the ~40 pipeline scripts. See section 3.

### 2.2 In the owner tree `/home/animage/projects/tp-0001/tp/tp-0001/` — verified present and parsed

Corpus-100 (vibe100) set, all under `artifacts/` unless noted:

| File | Verified content |
|---|---|
| `vibe100-final.json` | 100 repos; 70 vibe / 30 contrast; full metadata |
| `vibe100-benchmark.json` | first pass: 86/100 successful, p4, gemmaq3 |
| `vibe100fix-benchmark.json` | fix pass: 14/14 in 620.0 s, 28 protocol retries |
| `vibe100-failed14.json` | the 14 aborted repo names |
| `vibe100-funnel.json` | 100 rows; sums: 58,446 files / 13,485,009 lines / 4,931 raw / 574 deduped / 435 TP / 70 NR / 59 FP |
| `vibe100-tp-review.json(.md)` | 505 reviewed TP/NR rows with model verdicts |
| `vibe100-triage.json` | 505 rows; `triage_verdict`: 389 TP / 116 FP; `human_reviewed` flag on 23 rows |
| `vibe100-findings-analysis.json` | categories 371/13/4/1; SCA 157 crit + 214 high; ecosystems 276/82/11/2; IaC rules 6/6/1; top CVEs/packages |
| `vibe100-clusters.json/.md` | 3.9 vs 3.8 TP/100k (vibe/contrast); 34.8 (<100 stars); 21.4 (≤5 contributors); 40 repos `unknown` contributors |
| `vibe100-all.sarif` + `.sarifexplorer` | final TP export + human annotations |
| `vibe100-sarif/` | 58 per-repo SARIF files (only repos with TPs) |
| `vibe100-shortlist.json` | sourcing shortlist (pre-selection) |

Stage 2 / gate / cost set:

| File | Verified content |
|---|---|
| `stage2-freeze.json` (artifacts/) | gemmaq3 freeze: ollama ref + digest sha256, 13.0 GB UD-Q3_K_M (note: `stage2-freeze.json` at tree root is the *earlier smoke* gemma4 freeze — do not confuse) |
| `oss20-benchmark*.json` (7 files) | per-model benchmark series; gemmaq3: rpm 4.40, p50 35.8, p95 126.4, 20/20 |
| `oss20-ground-truth.json` + `.md` | 63 items with per-model verdicts and `human_verdict`; 3 TP |
| `oss20-f1-scores.json` | F1/precision per model; matches REPORT table rows checked |
| `cost-system-baseline.json`, `decode-tps-baseline.json` | system cost model; gemmaq3 0.61 RUB/1M tok |
| `gate21-gate-results.json` | 8/8 true |
| `gate23-live-results.json` | 3/3 true + Prometheus GPU window |
| `gate30…39-gate-results.json` | 80/80 true across ten cycles |
| `progress.json` (tree root) | Stage 1 machine-readable status |
| `repos/` (21 GB) | 325 frozen clones (100 vibe100 corpus + agent300 + extras) — enables offline rescan |
| `runtime/` (3.6 GB) | per-run edge DBs + outbox journals; **contains credentials (`agent300-keys.json`, `agent300-postgres.env`) — never copy or quote** |

### 2.3 Master-side dumps (`/home/animage/projects/tp-0001/`)

Per owner's `CLASSIFICATION.md` (trusted, not re-derived here): **pg1**
(= `300_pg_dump.tar.gz`, extracted `pg1/`) holds vibe100 stage-3 + gate-cycle
events (70 of 100 vibe100 keys: 56 + 14; 30 repos have no master events);
**pg2** is the corpus-300 run DB; pg3/pg4 are synthetic fixtures. Known
coverage gap for R100-02: pg1 is a partial master view of corpus-100.

## 3. Data dictionary (primary, verified)

- `vibe100-funnel.json` rows: `repo, contrast, lang, stars, contributors,
  agents_detected, files, lines, raw_findings, deduped, tp, nr, fp` — one row
  per repo; `deduped` = findings shown to agent (top-10 limit), tp/nr/fp =
  model verdicts.
- `vibe100-triage.json` rows: funnel fields plus `verdict` (model verdict,
  TP/NR only — 505 rows), `triage_verdict` (final: 389 TP / 116 FP),
  `auto_assessment`, `auto_reason`, `triage_reason`, `human_reviewed` (23
  true), `rule, file, line, severity, scanner, explanation, patch`.
- `vibe100-clusters.json`: `by_contrast / by_lang / by_stars / by_contributors
  / by_agent / by_scanner`, each with `tp, repos, severity, top_rules,
  tp_per_100k_lines`.
- `oss20-benchmark*.json`: per-model records `{model, parallelism, wall_sec,
  throughput_repositories_per_min, p50_sec, p95_sec, successful_runs,
  total_runs, protocol_retries, runs[], prometheus}`.
- `oss20-ground-truth.json`: `{total_unique, disputed, consensus_sampled,
  items[63]}` with per-item `model_verdicts` map + `human_verdict`.
- Benchmark files (`vibe100-benchmark.json` etc.): single-element list with
  aggregate run stats.

## 4. Question → data → admissible conclusion map (updated)

| Question | Data (owner tree) | Status |
|---|---|---|
| Corpus 100 repos, 70/30? | `vibe100-final.json` | **Reproduced** |
| 4,931 raw / 574 shown / 58,446 files / 13,485,009 lines? | `vibe100-funnel.json` sums | **Reproduced exactly** |
| Verdicts 435/70/59 + 10 unverdicted? | funnel sums; 574−564 | **Reproduced** |
| Final 389 TP / 116 FP? | `triage_verdict` counts | **Reproduced** |
| 100/100 completion, 14 aborts, 620 s fix pass? | two benchmark JSONs + `vibe100-failed14.json` | **Reproduced** (86/100 + 14/14) |
| Category/severity/ecosystem/CVE/package tables? | `vibe100-findings-analysis.json` | **Reproduced** (file is also the generator output; per-finding regeneration possible via `findings_report.py` + `repos/`) |
| Cohort densities 3.9/3.8, 34.8, 21.4? | `vibe100-clusters.json` | **Reproduced** |
| Model table rpm/p50/p95/F1/precision? | `oss20-benchmark*.json`, `oss20-f1-scores.json`, `oss20-ground-truth.json` | **Reproduced** for all checked rows (gemmaq3 fully; F1 for 6 models) |
| Cost 0.61 RUB/1M tok? | `cost-system-baseline.json` | **Reproduced** as stored figure; raw power series are in Prometheus history (not in tree) — sensitivity re-derivation still limited |
| Gates 8/8, 3/3, 80/80? | `gate21/gate23/gate30–39` result JSONs | **Reproduced** |
| Freeze digest? | `artifacts/stage2-freeze.json` | **Verified present** (gemmaq3, sha256 digest recorded) |
| Stage 1: 30 cycles, 135/135? | `progress.json` (tree root) | Present; not re-checked in this pass (low priority) |
| SCA ages (52/274/11 d)? | needs `git log -S` in `repos/` clones | **Reproducible on demand** (clones present); not recomputed here |
| Master-side event reconciliation? | pg1 dump + `runtime/` edge DBs | Available, **partial** (70/100 keys in pg1) |

## 5. Recomputed metrics (executed)

`python3 experiments/tp-0001/r100_analysis/recompute_headline.py` (read-only
against the owner tree) → `recompute_headline_results.json`: **45/45 ok, 0
mismatches**. Covers: funnel sums (files/lines/raw/deduped/verdicts), corpus
split, stage-3 pass counts and fix-pass wall time, triage verdict counts, all
FINDINGS.md category/severity/ecosystem/IaC numbers, all four cohort
densities, oss20 ground-truth size (63) and TP count (3), F1/precision for
six models, gemmaq3 rpm/p50/p95/run completeness, gemmaq3 cost, all three
gate series, freeze model identity + digest.

Plus the earlier `consistency_check.py` (15/15) for pure arithmetic closure.

## 6. Remaining non-reproduced / gaps

- **Stage 1 aggregates** (30 cycles, 135/135, stability 1.0): `progress.json`
  exists but was not re-validated in this pass.
- **Cost sensitivity**: only the final RUB/1M tok figures are stored; raw
  GPU/power time series live in the LLM VM's Prometheus, not in the tree.
- **SCA ages**: not recomputed (needs git archaeology in clones; feasible
  offline, deferred to R100-03 if wanted).
- **pg1 master coverage**: only 70/100 vibe100 project keys (owner-documented;
  30 repos without master events). Edge-side `runtime/` DBs can fill the gap
  but were not opened here.
- **Human review trail**: `triage_verdict` + 23 `human_reviewed` flags +
  `.sarifexplorer` annotations are present; the full annotation→triage mapping
  history (24 annotations, 7 corrections) was not re-walked.
- **`resources.json` in this checkout contains private LAN addresses** —
  pre-existing; do not quote in public docs.

## 7. Canonical path map for follow-up agents

Root: `/home/animage/projects/tp-0001/tp/tp-0001/` (read-only for all
follow-ups; do not modify; credentials inside `runtime/` — do not read or
copy `agent300-keys.json`, `agent300-postgres.env`).

### R100-02 (funnel)

- `artifacts/vibe100-funnel.json` — per-repo funnel rows (primary).
- `artifacts/vibe100-tp-review.json` + `artifacts/vibe100-triage.json` — the
  505-row reviewed funnel with final verdicts.
- `artifacts/vibe100-benchmark.json`, `vibe100fix-benchmark.json` — per-run
  stats (`runs[]` arrays) for wall-time/protocol analysis.
- Optional master-side cross-check: pg1 dump at `/home/animage/projects/tp-0001/pg1/`
  (partial, 70/100 keys) + `runtime/*/sync/outbox.ndjson` for edge-side truth.
- Dedup-vs-truncation split remains unmeasurable retroactively (REPORT
  §7 limitation stands).

### R100-03 (quality)

- `artifacts/vibe100-triage.json` — per-finding final verdicts, scanner,
  severity, explanations (confusion matrices, per-rule quality).
- `artifacts/oss20-ground-truth.json` + `oss20-f1-scores.json` +
  `oss20-benchmark*.json` — per-model quality on the 63-position set.
- `artifacts/vibe100-findings-analysis.json` + `findings_report.py` +
  `repos/` clones — regeneration and SCA age archaeology.
- `artifacts/vibe100-all.sarif(.sarifexplorer)` — human annotation trail.

### R100-04 (cost/optimization)

- `artifacts/cost-system-baseline.json`, `decode-tps-baseline.json` — frozen
  cost model and decode baselines.
- `artifacts/oss20-benchmark*.json`, `vibe100-benchmark.json`,
  `vibe100fix-benchmark.json` — wall times, throughput, token usage per run.
- `artifacts/gate23-live-results.json` — Prometheus GPU window sample.
- `benchmark_parallel.py`, `collect_funnel_cost.py` (checkout) — measurement
  methodology. Raw power series not in tree (Prometheus on LLM VM) — ask
  owner before any sensitivity analysis.

## 8. Notes

- The owner tree is evidence, not part of this repository; nothing was copied
  into git. This file references paths only.
- If the owner tree moves, update the single default path in
  `r100_analysis/recompute_headline.py` (argv[1] override supported).
