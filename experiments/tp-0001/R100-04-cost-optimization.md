# R100-04 — Corpus-100 cost, performance and optimization registry

Date: 2026-11-29. Author: subagent R100-04. Mode: **offline analysis only** — no
new LLM calls, no rescans, no load runs. Canonical read-only source:
`/home/animage/projects/tp-0001/tp/tp-0001/` (artifact tree preserved by the
owner; `runtime/` and credentials never read). Corpus-300/pg2 not mixed in.
Builds on R100-01 (`R100-01-artifact-inventory.md`, 45/45 reproduction checks).

## 1. How to reproduce

```bash
cd experiments/tp-0001/r100_analysis
python3 cost_tables.py        # -> cost_tables.json + built-in checks
```

`cost_tables.py` parses the canonical artifacts, emits every table below as
structured JSON (`cost_tables.json`), and asserts five headline invariants
(gemmaq3 rpm 4.404, cost 0.61 RUB/1M tok, vibe100 86+14 split, gates 8/8+3/3+80/80,
sort-ablation gate string). All checks pass on this tree.

## 2. Throughput / latency / token / cost tables

### 2.1 Model comparison — oss20 benchmark, p4, ctx 4096 (measured)

Source: `artifacts/oss20-benchmark*.json`, `oss20-f1-scores.json`,
`cost-system-baseline.json`, `decode-tps-baseline.json`.
Cost = system-level (measured GPU W + 150 W constant system) at 3.56 RUB/kWh.
`rub/repo` uses the average metered tokens per run (~7.7k; `report_generated`
runs have no token meter).

| Model | Success | rpm | p50 s | p95 s | RUB/1M tok | tok/run avg | RUB/repo | F1 | Precision |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| deepseek (external) | 20/20 | 6.446 | 32.3 | 57.4 | n/a | 10,604 | n/a | 0.375 | 0.231 |
| qwen35-4b | 18/20 | 5.393 | 33.4 | 111.7 | 0.63 | 6,926 | 0.0044 | 0.250 | 0.143 |
| **gemmaq3 (frozen)** | **20/20** | **4.404** | **35.8** | **126.4** | **0.61** | 7,748 | 0.0047 | 0.143 | 0.077 |
| gemma4-12b | 20/20 | 4.007 | 35.0 | 148.0 | 0.72 | 7,780 | 0.0056 | 0.115 | 0.061 |
| qwen35-9b | 16/20 | 3.451 | 43.7 | 180.2 | 1.38 | 6,872 | 0.0095 | 0.000 | 0.000 |
| gemma4 (26B QAT) | 20/20 | 2.317 | 64.9 | 265.2 | 1.00 | 7,719 | 0.0077 | 0.146 | 0.079 |
| qwengsq | 20/20 | 2.055 | 67.1 | 316.7 | 1.59 | 7,753 | 0.0123 | 0.194 | 0.107 |
| qwenq3 | 20/20 | 1.855 | 79.2 | 346.7 | 1.85 | 7,754 | 0.0143 | 0.261 | 0.150 |
| glm | 18/20 | 1.601 | 75.0 | 329.3 | 2.36 | 5,735 | 0.0135 | 0.300 | 0.176 |
| qwenmtp | 20/20 | 0.899 | 168.1 | 700.9 | 2.68 | 7,822 | 0.0210 | 0.231 | 0.130 |
| qwen (27b Q4) | 20/20 | 0.850 | 157.6 | 725.8 | 2.82 | 7,798 | 0.0220 | 0.214 | 0.120 |

Fleet decode baselines (litellm counters, `decode-tps-baseline.json`): gemmaq3
35.6 busy-decode tok/s at busy fraction 0.63; fastest fleet decode is qwen35-9b
42.9 — disqualified on quality (0 TP recall). Throughput does not track raw
decode speed: qwen (9.3 tok/s) vs gemmaq3 (35.6 tok/s) ≈ 3.8×, matching the
rpm ratio 4.4/0.85 ≈ 5.2× only coarsely — latency is protocol/tool-call bound,
not purely decode bound.

### 2.2 Throughput-first model selection (as executed)

Selection rule recorded in `artifacts/stage2-freeze.json`: **throughput-first
among candidates with complete successful runs; F1/precision secondary**.
Applied to the table: eligible set = {gemmaq3, gemma4-12b, gemma4, qwengsq,
qwenq3, qwenmtp, qwen} (20/20). Max rpm → gemmaq3 (4.404). Secondary check:
F1 0.143 / recall 1.0 on the 3-TP critical set — no TP lost vs the best local
F1 (glm 0.300 at 1.6 rpm, 18/20). Cheapest local cost (0.61) coincides with
fastest. qwen35-4b is faster (5.39) but incomplete (18/20) — excluded by the
rule itself. Decision is reproducible from data alone; **adopted**.

### 2.3 Stage-3 corpus-100 run (vibe100)

Source: `artifacts/vibe100-benchmark.json`, `vibe100fix-benchmark.json`.

| Pass | Success | Wall | rpm | p50 s | p95 s | Protocol retries | Metered tokens |
|---|---|---:|---:|---:|---:|---:|---:|
| First (p4, gemmaq3) | 86/100 | 2,380 s | 2.52 | 72.9 | 222.9 | 1 | ~644k (subset) |
| Fix pass (after agent robustness fix) | 14/14 | 620 s | 1.35 | 168.2 | 270.1 | 28 | ~53k (subset) |
| **Combined** | **100/100** | **3,000 s (0.83 h)** | 2.00 eff | — | — | 29 | 697,027 |

LLM electricity cost of the whole corpus-100 LLM stage, metered tokens only:
**≈ 0.43 RUB** (697k tok × 0.61 RUB/1M). This is a lower bound: token metering
covers only `gate_block` runs, and scanning/gate/CI energy is outside the
per-token model. Even at tariff 7.12 RUB/kWh the metered cost doubles to
0.86 RUB — LLM energy is negligible next to human review time (§5).

### 2.4 Gate stability cycles

Source: `artifacts/gate21-gate-results.json`, `gate23-live-results.json`,
`gate30…39-gate-results.json`.

| Suite | Result | Notes |
|---|---|---|
| gate21 (deterministic mock LLM, T-01…T-08) | 8/8 | correctness baseline |
| gate23 (live gemmaq3, T-01/T-04/T-07) | 3/3 | Prometheus window: GPU util avg 0.45, power avg 67.4 W, temp ≤ 56 °C |
| gate30–gate39 (ten serial deterministic cycles) | 80/80 | serial by design to isolate correctness from GPU contention |

Stability evidence under sustained load: `sustained-load-clock.json` — SM clock
≥ 2,595 MHz (84% of spec) under load, memory clock pinned 9,001 MHz, zero
thermal/hw throttle samples, brief `sw_power_cap` excursions only (28/231
samples); 14-day Prometheus history agrees. No clock-related throughput drift
to correct for.

## 3. Optimization registry

Classification: **adopted** (in production defaults / frozen config),
**rejected** (measured, decided against), **deferred** (measured, not wired
in), **unknown** (artifact insufficient). Exact artifact per row.

### 3.1 Concurrency / batching / sorting

| # | Optimization | Verdict | Evidence |
|---|---|---|---|
| O1 | External parallelism p4 for fleet runs (oss20, vibe100) | **adopted** | `oss20-benchmark.json` (all p4), `vibe100-benchmark.json` (p4); corpus-100 reference configuration |
| O2 | Guided tuning sweep of internal×external parallelism (arms A–F, E_sustained) | **adopted → arm E (internal 4 × external 1) is the per-repo latency winner** | `guided-tuning-summary.json`: G1 pass (D vs B speedup 1.363), G2 winners E/E_sustained per repo (atopile 713.9 s vs B 1867.5 s), G4 winner ≤ 0.74× of arm A, G5 zero verdict drift |
| O3 | Batch sorting `mode_major` | **adopted (kept)** | `sort-ablation-same-session.json`: same session/inventory/prompt hash; sort = −17.2% wall (737.8 vs 891.5 s), −19% tokens (433k vs 533k), 0 vs 3 batch retries, verdict drift 5/167 (2.99%); gate `confound_confirmed_keep_mode_major`. GD-7 G3 wall-only rule also kept sorting (D vs D2 delta 36.7%) |
| O4 | Removing sorting (D2 arm) | **rejected** | same as O3 |
| O5 | External parallelism 8 at inference server | **deferred** | `kv-probe-par8clean.json`: 8-way parallel holds per-request eval ≥ 57 tok/s but agg eval drops to 35–48 tok/s at ctx≥16k vs 4-way 49–64; agent-side p8 never benchmarked end-to-end |
| O6 | Variant prompt arm V | **rejected** | `guided-tuning-summary.json` arm V: atopile 1,891.9 s, 1.86M tokens (3.5× of E), 2 llm_error — strictly worse |
| O7 | read_project_file availability for NR reduction (mode B on) | **rejected (off kept)** | `read-project-file-ablation.json`: NR 2.99% on vs 1.20% off (−1.8 pp when **off**), wall 605.9 vs 583.8 s, drift 2.99% — extra tool calls bought nothing; gate `rejected` |
| O8 | Severity escalation of secret/sast to critical | **adopted-neutral (no CI impact)** | `severity-escalation-impact.json`: 24 escalated, 0 newly blocked, 0 gate flips — safe, monotonic |

### 3.2 Context size, KV cache, quantization, server stack

| # | Optimization | Verdict | Evidence |
|---|---|---|---|
| O9 | ctx 4096 for fleet benchmark runs | **adopted (corpus-100 reference)** | `stage2-freeze.json` run_params `num_ctx=4096`; all oss20/vibe100 at ctx4k |
| O10 | ctx 4k vs 8k tuning (tune-ctx4k/ctx8k) | **neutral → 4k default** | `tuning-ctx4k.json` vs `tuning-ctx8k.json`: rpm 1.44 vs 1.41 (gemma4 arm), identical F1 0.824, identical token counts — larger ctx buys no quality, costs KV |
| O11 | KV cache reuse / prefix cache (llama.cpp server) | **measured, large effect; deferred (ollama was the frozen stack)** | `kv-probe-baseline.json`: repeated same-prefix prompts at p2/p4 reach 35k–280k prompt tok/s (cached) vs ~3.1k cold; effect grows with ctx (65k ctx: 2638 cold → 722k cached). Prefix-cache-aware batching is the largest unharvested lever |
| O12 | KV q4_0 quantization | **adopted-neutral** | `kv-probe-q4.json` vs baseline: same eval tok/s within noise (66.7 vs 66.8 at 4k/p1), higher cached prompt tok/s; `sustained-load-clock.json` stack records `KV q4_0` in production smoke stack |
| O13 | Large contexts 65k/262k | **rejected for triage** | `kv-probe-bigctx.json`, `kv-probe-maxctx.json`: cold prompt 2,638 tok/s at 65k, 1,088 tok/s at 262k; eval drops to 49 / 20.5 tok/s — 131k-token prompts take 8 min to ingest |
| O14 | 4 slots × 36,864 ctx server layout | **adopted (smoke stack)** | `sustained-load-clock.json` stack string; `acceptance-guided-gd6.json` num_ctx 36,864 |
| O15 | Model quantization gemma-4-26B QAT → UD-Q3_K_M (gemmaq3) | **adopted** | §2.1: 2.317 → 4.404 rpm (1.9×), 1.00 → 0.61 RUB/1M, F1 0.146→0.143 (within noise), all 3 critical TPs preserved (`oss20-f1-scores.json`) |
| O16 | GPU power-limit unlock | **rejected (rolled back)** | `unlock1-benchmark.json`: 0/20 successful, all `infrastructure_error`; REPORT §2: WPR2 reset failed; no speed/efficiency point exists |
| O17 | llama.cpp server as inference stack replacement | **deferred (smoke failed)** | `llama-smoke.json`: 0/3 (infrastructure_error, sync_error); KV probes (O11) show the upside is real but the agent/stack integration was never made green |

### 3.3 Protocol robustness / timeouts / resume

| # | Optimization | Verdict | Evidence |
|---|---|---|---|
| O18 | Verdict-ID fuzzy remap + per-finding NEEDS_REVIEW degradation (agent robustness fix) | **adopted** | REPORT §5; `vibe100fix-benchmark.json`: 14/14 in 620 s with 0 run aborts after fix (28 protocol retries absorbed); before fix one malformed verdict killed a whole repo (14 aborted, `vibe100-failed14.json`) |
| O19 | Timeout 600 s provisional → 300 s derived | **adopted (300 s)** | `timeout-calibration.json` (arm accd, 63 calls): p50 96.9, p99 198.5, only 1.6% calls > 180 s → `derived_timeout_s=300`; GD-6 acceptance at 600 s recorded `timed_out_calls: 0` in all cells (`acceptance-guided-gd6.json`) — 300 s keeps ~0-timeout risk |
| O20 | Protocol retry (1 retry per finding) + `protocol_failures` usage counter | **adopted** | `improvements_log.json` (RO-agent LLM protocol entry, stability 72.2% → 100% across 30 acceptance runs, `progress.json` A8); retries visible but absorbed in vibe100fix |
| O21 | Resume/re-run of only failed repos (fix pass) | **adopted (manual orchestration)** | vibe100 86 + vibe100fix 14 = 100/100; no re-scan of the 86 (`vibe100-benchmark.json` + `vibe100fix-benchmark.json` disjoint project sets) |
| O22 | Verdict reuse across reruns | **unknown/deferred** | `funnel-cost-accb.json` run_totals show `reused_verdicts: 0`; GD-6 ran with `reuse: off` (`acceptance-guided-gd6.json`). No measured reuse-on arm in the tree |

### 3.4 Production defaults vs experiment-only

- **Production defaults (implied by adopted rows):** gemmaq3 frozen model
  (`stage2-freeze.json`, digest-pinned), p4 external fleet parallelism,
  ctx 4096, sort `mode_major`, read_project_file NR arm off, timeout 300 s,
  one protocol retry + fuzzy ID remap + per-finding NEEDS_REVIEW, severity
  escalation mapping, KV q4_0.
- **Corpus-100 reference configuration:** ollama + LiteLLM, p4, ctx 4096,
  think=false, 86+14 two-pass completion (`vibe100*benchmark.json`).
- **Experiment-only (never shipped):** arm E/E_sustained internal×external
  tuning grid, KV-probe layouts (par8/slots4/scale16k/65k/262k), llama.cpp
  stack, GPU unlock, variant prompt V, GD-6 600 s timeout (acceptance-only).

## 4. Cost sensitivity (available points only)

Raw GPU power time series live **outside** the artifact tree; per-run energy
reconstruction is impossible. Honest points:

- Cost model: measured GPU W + 150 W system constant, 3.56 RUB/kWh
  (`cost-system-baseline.json` note).
- Tariff sweep for gemmaq3: 1.78 → 0.31, 3.56 → **0.61**, 5.34 → 0.92,
  7.12 → 1.22 RUB/1M tok (pure linear rescale of the measured point).
- gate23 live window: (67.4 W GPU + 150 W) × 180 s ≈ **0.039 RUB** for a
  3-test live gate run (`gate23-live-results.json` Prometheus window).
- Sustained-load power envelope: 115–166 W GPU, limit 165 W
  (`sustained-load-clock.json`); gpu-per-arm acceptance telemetry avg 94–107 W.
- Ranking is tariff-invariant: relative RUB/1M tok between models does not
  change with tariff; gemmaq3 stays cheapest at any tariff.
- No power/performance trade-off point for the GPU unlock exists (O16, 0/20).

## 5. Human review workload

Data: `vibe100-triage.json` (505 model TP/NR verdicts reviewed), final 389 TP /
116 FP; 23 rows carry `human_reviewed`; 24 SARIF Explorer annotations were
mapped back, 7 automated TPs corrected to FP (REPORT §6). Model TP share of
shown findings: 435/574 = 0.758.

- Review load = 505 verdicts + funnel metadata; **per-row review timestamps do
  not exist in the artifacts**, so review-hours and RUB/review cannot be
  derived without inventing numbers. This is the dominant unmeasured cost —
  at any plausible per-finding review time it dwarfs the 0.43 RUB LLM energy.
- Precision is the human-cost lever: model precision on shown TP verdicts
  ≈ 348/435 = 0.80 pre-correction; each FP verdict costs one human review.
  oss20 precision ranking (deepseek 0.231 → gemmaq3 0.077) is the proxy for
  review workload per TP, and it argues for a second-stage filter, not for a
  more expensive first-stage model.

## 6. Limitations

- Cost is system-level electricity only; no amortized hardware, no human time.
- Token metering misses `report_generated` (no-gate) runs; corpus LLM cost is
  a lower bound.
- KV/prefix-cache gains measured on llama.cpp probes, not on the frozen
  ollama stack; transfer is plausible but unmeasured.
- Sort-ablation is single-project (atopile, 167 findings); drift 3% noted.
- unlock1/llamacpp failures are infrastructure failures — they reject the
  configuration as-is, not the idea.
- The 3-TP oss20 ground truth cannot rank general triage quality (REPORT §7).

## 7. Inputs for R100-05

- `r100_analysis/cost_tables.json` — all tables as structured JSON, 5/5 checks.
- Optimization registry §3 with per-row artifact references and verdicts.
- Open levers ranked by measured upside: (1) prefix-cache-aware batching
  (O11, up to ~100× prompt-ingest on repeats), (2) arm-E scheduling for
  per-repo latency (O2, −26..−31% wall vs arm A), (3) verdict reuse on
  rerun (O22, unmeasured), (4) human-review cost instrumentation (§5, data
  gap). None requires a corpus-100 rerun to evaluate further; all can be
  probed on 1–3 repos if ever needed.
