# R100-05 — Corpus-100 synthesis: closing the research arc (offline)

Date: 2026-11-29. Author: docs subagent (R100-05). Mode: synthesis of existing
R100-01…04 digests and their machine-readable outputs only. **No new LLM
calls, no new scans, no corpus reruns, no `runtime/` or credential access**
were performed for this report. Every metric below is backed by an artifact
already audited by R100-01 (45/45 reproduction checks) and recomputed by
R100-02…04; where a number is not reproducible, it is marked as such.

Inputs:

- `R100-01-artifact-inventory.md` (provenance, 45/45 recompute)
- `R100-02-funnel-analysis.md` + `r100_analysis/funnel_analysis_results.json`
- `R100-03-quality-analysis.md` + `r100_analysis/quality_*.json`
- `R100-04-cost-optimization.md` + `r100_analysis/cost_tables.json`
- `docs/test-plans/bi-corpus100.md` §10 (BI validation execution record)

Public repositories named in the underlying reports are workload fixtures,
not security assessments (ADR-0019 §2.2).

## 1. What was measured (confirmed numbers)

### 1.1 Detection funnel (corpus-100, vibe100 cohort, 114 runs)

| Stage | n | Status |
|---|---|---|
| Files scanned / lines | 58,446 / 13,485,009 | reproduced |
| Raw findings | 4,931 | reproduced |
| Shown to agent (top-10 cap) | 574 | reproduced |
| Model verdicts | 564 (TP 435 / NR 70 / FP 59) | reproduced |
| Shown without verdict | 10 | reproduced (574−564) |
| Reviewed rows (model TP + NR) | 505 | reproduced |
| Final triage | TP 389 / FP 116 | reproduced |
| Raw→shown loss (top-10 truncation, upper bound) | 4,357 (88.3% of raw) | measured; dedup loss outside capped repos is exactly 0 |

Model→triage transition matrix on the 505 reviewed rows:

| model ↓ / final → | TP | FP |
|---|---|---|
| TRUE_POSITIVE (435) | 342 | 93 |
| NEEDS_REVIEW (70) | 47 | 23 |

Kept-TP rate by scanner (505 reviewed rows):

| Scanner | kept TP / rows | rate |
|---|---|---|
| trivy (SCA/IaC) | 384/407 | 0.943 |
| gitleaks (secrets) | 4/79 | 0.051 |
| semgrep (code) | 1/19 | 0.053 |

### 1.2 Cost / throughput (corpus-100 reference configuration)

- Combined LLM stage: **3,000 s wall** (2,380 s first pass 86/100 + 620 s fix
  pass 14/14), **697,027 metered tokens**, **≈ 0.43 RUB** electricity — a
  **lower bound**: metering covers only `gate_block` runs; scan/gate/CI energy
  is outside the per-token model.
- Frozen model gemmaq3: 4.404 rpm, 0.61 RUB/1M tok (3.56 RUB/kWh tariff),
  20/20 on oss20.
- Gate stability: gate21 8/8, gate23 live 3/3, gate30–39 80/80 deterministic
  cycles; sustained-load telemetry shows no thermal/clock drift.

### 1.3 Optimization registry (22 rows, R100-04 §3)

| Verdict | Count | Rows |
|---|---|---|
| adopted | 12 | O1 p4 fleet, O2 arm-E scheduling, O3 mode_major sort, O8 severity escalation (neutral), O9 ctx 4096, O12 KV q4_0, O14 4×36,864 layout, O15 Q3 quantization, O18 fuzzy-ID remap + per-finding NR, O19 timeout 300 s, O20 protocol retry, O21 resume of failed repos |
| rejected | 5 | O4 no-sort, O6 variant prompt V, O7 read_project_file arm, O13 large ctx 65k/262k, O16 GPU power-limit unlock |
| deferred | 3 | O5 external p8, O11 prefix-cache batching (llama.cpp probes), O17 llama.cpp stack |
| unknown | 2 | O10 ctx 4k vs 8k (neutral), O22 verdict reuse across reruns (never measured on) |

## 2. What the synthesis concludes

1. **The funnel is truncation-bound, not dedup-bound.** Measured dedup loss is
   exactly 0 outside capped repos; 88.3% of raw signal is discarded by the
   top-10 cap before the LLM sees anything. All quality numbers are
   conditional on that sample. Remediation proposals (per-scanner quotas,
   severity-aware cap ordering, three explicit counters) are recorded in
   R100-02 §3 and are roadmap inputs, not shipped changes.
2. **Precision is a secrets/SAST problem, not a general one.** Trivy SCA is
   near ceiling (5.7% FP rate [95% CI 3.8–8.3]); gitleaks 94.9% and semgrep
   94.7% FP rates concentrate in 4 rules (2 gitleaks + 2 opengrep-community)
   that carry 80% of all final FPs. Error mass: non-production paths (39) +
   naming-not-material (17) = 60% of TP→FP rejections.
3. **NEEDS_REVIEW was a high-value queue, not a junk bin:** 47/70 (67%)
   promoted to TP, driven by deterministic lockfile evidence — argues for
   evidence prefetch into the context package (R100-03 §7.5).
4. **Vibe-vs-contrast:** raw density differs significantly (2.2×, contrast
   higher, driven by a few very large contrast repos); final-TP density
   difference (2.66 vs 3.54/100k lines) is **not significant** — CIs nearly
   touch. Per-line gradients are dominated by repo size, not cohort.
5. **Human labels on secrets are unstable single-pass:** 7/23 sarif-explorer
   adjudications overturned a first-pass human TP label. Any future ground
   truth on secret findings needs the two-phase blind→revealed protocol.
6. **Cost is not the constraint; human review is.** LLM electricity for the
   whole corpus-100 stage is ≈0.43 RUB (lower bound); per-row review
   timestamps do not exist in the artifacts, so review-hours are unmeasured
   — the dominant unmeasured cost (R100-04 §5).
7. **Protocol robustness shipped as fixes, not as conclusions:** 14 first-pass
   `llm_error` exits were all recovered by the fix pass after the agent
   robustness fix (O18/O20); 10 unverdicted shown findings remain an
   unexplained completeness leak.

## 3. Explicitly NOT concluded (no claims made)

- **Model recall is unknown, not zero.** The 59 findings the model rejected
  as FALSE_POSITIVE were never human-reviewed. The blind review pack
  (`r100_analysis/quality_review_pack.json`, 59 entries, deterministic
  `blind_id`, secrets masked, two-phase protocol) exists and is ready to
  label, but **no recall number is claimed anywhere**. Blind human review of
  these 59 model-FPs remains an external acceptance blocker for release
  0.2.0 (see `docs/open-tasks.md` release blockers).
- **Human recall is not proven.** No human-side recall measurement exists;
  R100-03 §5 oss20 recall is uninformative (3 TPs, 1/3 granularity).
- **Corpus-300 generalization is not claimed.** The corpus-300 (agent300)
  run was cancelled by the owner on cost grounds; nothing in R100-01…05
  extrapolates corpus-100 results to it.
- **Master-side reconciliation beyond safe counters was not attempted**
  (pg1 dump covers 70/100 keys; `runtime/` edge DBs are credential-adjacent
  and were never read). Within the safe subset: 70/70 synced repos
  edge==master, 0 duplicates.
- **BI validation:** SQL-level validation on corpus-100 (pg1) passed
  (18 checks, 17 exact + 1 explained delta; `bi-corpus100.md` §10). Grafana
  UI screenshot acceptance on pg1-backed data is owner-pending and is NOT
  claimed here.

## 4. Research arc disposition

The research arc (TP-0001 → guided redesign GD-1…17 → corpus-100 vibe100 →
R100-01…04) is **closed as of this synthesis**. Open observations are
transferred to the roadmap as explicitly-labeled follow-ups (see
`docs/open-tasks.md`):

- R100-F1: top-10 cap redesign inputs (quotas, severity ordering, 3-counter
  instrumentation) — from R100-02 §3.
- R100-F2: secret/SAST rule precision (2 gitleaks + 2 semgrep rules; pre-filters
  for docs/tests/fixtures paths, placeholders, naming-only) — R100-03 §7.1.
- R100-F3: evidence prefetch (lockfile presence + parsed ranges) to convert
  NR→direct TP — R100-03 §7.5.
- R100-F4: blind review of 59 model-FPs (recall measurement; pack ready) —
  **release blocker, external (human) task**.
- R100-F5: review-cost instrumentation (per-row timestamps) — R100-04 §5.
- R100-F6: deferred levers ranked by measured upside — prefix-cache batching
  (O11), arm-E scheduling (O2), verdict reuse (O22, unmeasured) — R100-04 §7.

None of F1–F3, F5–F6 requires new expensive corpus runs to start; F4 requires
human labeling time only, zero LLM spend.

## 5. Reproduction

All numbers recompute offline from the canonical owner tree
(`/home/animage/projects/tp-0001/tp/tp-0001/`, read-only):

```
python3 experiments/tp-0001/r100_analysis/recompute_headline.py   # 45/45
python3 experiments/tp-0001/r100_analysis/funnel_analysis.py
python3 experiments/tp-0001/r100_analysis/quality_confusion.py    # + annotations/protocol/models/blind_pack
python3 experiments/tp-0001/r100_analysis/cost_tables.py          # 5/5 checks
```

If the owner tree moves, update the default path in
`r100_analysis/recompute_headline.py` (argv[1] override supported).
