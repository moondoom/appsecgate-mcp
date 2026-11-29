# R100-02 — Corpus-100 detection funnel and coverage analysis (offline)

Date: 2026-11-29. Analyst: subagent R100-02. Scope: offline re-analysis of
primary artifacts only; no new scans, no LLM, no network, no `runtime/` access
(credentials there), no modification of the owner tree.

Canonical source (read-only): `/home/animage/projects/tp-0001/tp/tp-0001/`.
Inputs: `artifacts/vibe100-funnel.json`, `vibe100-triage.json`,
`vibe100-tp-review.json` (via triage), `vibe100-benchmark.json`,
`vibe100fix-benchmark.json`, `vibe100-final.json`,
`vibe100-findings-analysis.json`, plus per-repo `vibe100*/report.json` and
`vibe100*/master-checks.json` (safe artifact JSON, no credentials).

Reproduction: `python3 experiments/tp-0001/r100_analysis/funnel_analysis.py`
→ `r100_analysis/funnel_analysis_results.json` (all numbers below).

Repository names, where shown, refer to public OSS projects used strictly as a
**workload fixture, not a security assessment** (ADR-0019 §2.2).

## 1. Computed results

### 1.1 Funnel stages (sums over 100 repos)

| Stage | n | Source |
|---|---|---|
| Files scanned | 58,446 | funnel |
| Lines | 13,485,009 | funnel |
| Raw findings | 4,931 | funnel |
| Shown to agent (`deduped`, top-10 cap) | 574 | funnel |
| Model verdicts (TP 435 / NR 70 / FP 59) | 564 | funnel |
| Shown without verdict | 10 | funnel (574−564) |
| Reviewed rows (model TP + NR only) | 505 | triage |
| Final triage (TP 389 / FP 116) | 505 | triage |

Cross-checks (new, not in R100-01):

- Per-repo `report.json` `findings[]` (114 run dirs, fix-pass overriding the
  14 re-runs) sum to **574 = funnel shown, 0 mismatches** across all 100 repos.
- The 59 model-FP shown findings were never sent to review (505 = 435 TP + 70
  NR). So 69 of 574 shown (12.0%) have no final triage verdict: 59 model-FP +
  10 unverdicted.
- Unverdicted shown findings sit in 4 repos: CloddsBot (1), whiteboard (2),
  open-claude-cowork (4), next-shadcn-admin-dashboard (3 of 3 — repo produced
  no verdicts at all).
- 70 of 100 repos ended with `GateSummary.should_fail = true` in report.json.

### 1.2 Dedup vs truncation — first measurement

Model: `shown = min(10, raw − dedup_removed)`. For any repo with `shown < 10`
or `raw ≤ 10`, dedup loss is exactly `raw − shown`; where `shown == 10` and
`raw > 10` the split is not identifiable retroactively.

Computed:

- Repo classes: **50 repos `raw > 10` (all shown exactly 10)**, 50 repos
  `raw ≤ 10` (shown == raw in every case).
- **Exact dedup loss across the whole corpus: 0.** No repo was left below the
  cap by dedup; every repo that could fill the top-10 did.
- All 4,357 raw→shown losses (88.3% of raw) sit in the 50 capped repos, i.e.
  are **top-10 truncation up to an unidentifiable dedup component inside those
  repos**. Truncation upper bound = 4,357; dedup contribution ≥ 0 with no
  observable evidence of being > 0.
- Cap saturation: 51 repos shown at cap (one had raw == 10); 88.9% of all
  shown findings (510/574) come from capped repos.

Interpretation is in §2; the measured fact is that the funnel is
**truncation-bound, not dedup-bound**, at this corpus.

### 1.3 Concentration of raw findings (capped repos)

Top raw producers (workload fixture, not security assessment): bitcore 904,
dr-claw 609, zep 256, WuKongIM 224, babysitter 168, atopile 162, WindsurfAPI
136, overseerr 132, saas-starter-kit 125, PilotDeck 121. Top-10 repos hold
2,806/4,931 raw (56.9%); each contributed exactly 10 shown.

### 1.4 Scanner / severity / rule distributions (505 reviewed rows)

| Scanner | n | TP | FP | FP rate [95% CI, Wilson] |
|---|---|---|---|---|
| trivy | 407 | 384 | 23 | 5.7% [3.8–8.3] |
| gitleaks | 79 | 4 | 75 | **94.9% [87.7–98.0]** |
| semgrep | 19 | 1 | 18 | **94.7% [75.4–99.1]** |

| Severity | n | TP | FP | FP rate [95% CI] |
|---|---|---|---|---|
| critical | 164 | 158 | 6 | 3.7% [1.7–7.8] |
| high | 340 | 231 | 109 | 32.1% [27.3–37.2] |
| medium | 1 | 0 | 1 | n=1 |

Repeated rules with both TP and FP (reviewed): `generic-api-key` 52 rows,
**4 TP / 48 FP (92.3%)**; `DS-0002` 14 rows, 6 TP / 8 FP; CVE rules are
mostly clean (e.g. CVE-2026-90711 15/15 TP). Rules that are 100% FP:
`appsecgate-generic-password-assignment` (20/20), opengrep-community
`yaml-deserialize` (9/9), `node-ssrf` (8/8).

Files: 14 repos have all 10 reviewed rows in a single lockfile/manifest
(package-lock.json 165 rows, pnpm-lock.yaml 62, requirements.txt 42,
uv.lock 40, yarn.lock 35, bun.lock 21 — 365/505 = 72.3% of reviewed findings
are dependency-manifest rows; Dockerfile 19, go.mod 11).

Coverage: only **67 of 100 repos have any reviewed finding**; 33 repos
contributed zero rows to triage.

### 1.5 Cohort normalization (vibe 70 repos / 10.10M lines; contrast 30 / 3.39M)

| Metric per 100k lines | vibe [Poisson 95% CI] | contrast [95% CI] |
|---|---|---|
| raw | 28.1 [27.1–29.2] | **61.7 [59.1–64.4]** |
| shown | 4.03 [3.65–4.44] | 4.93 [4.21–5.74] |
| model TP | 3.05 [2.72–3.41] | 3.75 [3.12–4.46] |
| triage TP (final) | 2.66 [2.36–3.00] | 3.54 [2.94–4.24] |

Reviewed TP rate (precision of the reviewed funnel): vibe 75.4% [70.6–79.5],
contrast 81.1% [74.0–86.6] — CIs overlap.

Note: `vibe100-clusters.json` reports 3.9 vs 3.8 "TP/100k"; that used model
verdicts and a different line denominator. The final-triage densities above
(2.66 vs 3.54) are the defensible post-review numbers; their CIs nearly touch,
so **no significant vibe-vs-contrast difference in final TP density** can be
claimed from corpus-100. Raw density *is* significantly higher in contrast
(2.2×), driven by a few very large contrast repos (bitcore, zep, WuKongIM,
overseerr are all contrast and all top-10 raw producers).

### 1.6 Language / size / stars / contributors (raw and shown per 100k lines)

| Bucket | repos | lines | raw/100k | shown/100k |
|---|---|---|---|---|
| lang python | 42 | 1.57M | 56.3 | 9.34 |
| lang javascript | 23 | 3.37M | 37.0 | 4.21 |
| lang typescript | 28 | 6.34M | 36.8 | 3.61 |
| lang go | 5 | 1.97M | 20.5 | 1.83 |
| lang java / php | 1+1 | 0.23M | 72.3 / 8.3 | 16.8 / 6.0 (n=1 each) |
| size <10k lines | 44 | 0.15M | 223.0 | 91.2 |
| size 10k–50k | 20 | 0.48M | 154.7 | 25.6 |
| size 50k–200k | 21 | 2.34M | 71.3 | 7.3 |
| size ≥200k | 15 | 10.52M | 20.9 | 1.4 |
| stars <100 | 2 | 0.03M | 230.8 | 34.8 |
| stars 100–1k | 18 | 0.99M | 44.6 | 7.6 |
| stars ≥1k | 80 | 12.46M | 35.4 | 3.9 |
| contributors ≤5 | 27 | 0.58M | 70.7 | 18.3 |
| contributors 6–50 | 24 | 6.99M | 26.0 | 2.7 |
| contributors >50 | 9 | 1.77M | 19.3 | 3.4 |
| contributors unknown | 40 | 4.14M | 57.1 | 5.3 |

The dominant gradient is **repo size**: small repos produce ~10× more raw and
~65× more shown findings per line than ≥200k-line repos (small repos hit the
cap almost surely). Stars/contributors gradients largely re-express size
(small vibe repos have few contributors and, in this corpus, few stars).
The earlier headline "34.8 TP/100k for <100 stars" is a **shown-findings
density on 2 repos**, not a robust cohort estimate (CI 17.3–62.2).

### 1.7 Verdict changes and master consistency

- Model→triage changes: 93 TP→FP, 47 NR→TP, 23 NR→FP (net −46 TP). 23 rows
  carry `human_reviewed=true`. `auto_assessment` never used the literal
  "TRUE_POSITIVE" label (different vocabulary), so auto-vs-human agreement
  needs the R100-03 qualitative pass.
- `master-checks.json` (100 files, safe artifacts): 70 repos have
  `edge_count == master_count > 0` (sum 4,554 events, **0 duplicates**, all
  equal), 30 repos have `master_count = 0` — exactly the owner-documented
  pg1 70/100 key coverage. No inconsistency found within this safe subset;
  deeper master reconciliation was not attempted (runtime/ DBs and pg dumps
  are out of scope/credential-adjacent).

## 2. Interpretation (separated from computation)

1. **The top-10 cap, not dedup, is the funnel's bottleneck.** Measured dedup
   loss is exactly zero; the REPORT §7 limitation ("dedup vs truncation not
   separable") can now be tightened: whatever dedup does inside capped repos,
   it never changed what the agent saw anywhere in the corpus. All quality
   numbers are conditional on a 10-findings-per-repo sample that truncates
   88% of raw signal.
2. **The shown sample is heavily SCA/lockfile-skewed** (72% of reviewed rows
   are manifests; trivy is 81% of reviewed findings with a 5.7% FP rate).
   Precision looks good *because* trivy dominates. The secret/SAST lanes
   (gitleaks ~95% FP, semgrep ~95% FP on reviewed rows) are where triage cost
   concentrates.
3. **Vibe-vs-contrast claims should be limited to raw-findings density**
   (2.2× higher in contrast, significant). After the cap and review, final
   TP densities (2.66 vs 3.54/100k) do not support a difference; the corpus
   is underpowered once truncated, and contrast is 3 of the top-5 raw repos.
4. **Small-repo saturation inflates per-line densities.** Per-100k-line
   cohort comparisons mix a size effect (small repos always hit the cap) with
   any vibe effect. Future cohort analysis should stratify by size first.
5. **Two rules are pure noise in this corpus**
   (`appsecgate-generic-password-assignment` 20/20 FP, `generic-api-key`
   48/52 FP) and two opengrep-community SAST rules 17/17 FP combined.

## 3. Actionable improvements

Scanner/rules:
- Demote or auto-suppress `generic-api-key` and
  `appsecgate-generic-password-assignment` below the top-10 priority lane
  (they consumed 72 shown/reviewed slots for 4 TP).
- Review the two opengrep-community JS rules (yaml-deserialize, node-ssrf):
  17 reviewed rows, 0 TP.

Dedup/output:
- Instrument the scanner pipeline to **log `raw`, `after_dedup`, and
  `after_cap` as three separate counters** per repo (one line in the scan
  summary). This makes the §1.2 decomposition exactly identifiable next run
  at zero cost.
- Add **per-scanner/per-category quotas or round-robin within the top-10**
  so a lockfile flood cannot take all 10 slots (14 repos had all 10 rows in
  one manifest file).
- Consider severity-aware ordering into the cap: critical rows had a 3.7% FP
  rate vs 32.1% for high; criticals should never be truncated away by highs.

Evaluation:
- Stratify cohort comparisons by repo size bucket before claiming vibe
  effects; report shown-findings and final-TP densities with CIs (as here).
- Send model-FP rows (59) to triage sampling too, or the reviewed set is
  definitionally unable to measure model false-negative triage.

## 4. Limitations

- Dedup effect *inside* the 50 capped repos remains unidentifiable
  retroactively (only raw count + final shown list survive); the zero-dedup
  statement is exact only for the other 50 repos and is an inference (no
  evidence of dedup bites anywhere) for the capped half.
- Full raw inventory (per-finding pre-cap) exists only in `runtime/` edge
  DBs, which were not read (credentials in that tree). Raw-level
  rule/scanner distributions therefore cannot be computed; all
  distributions above are over shown/reviewed findings and inherit the
  truncation + priority-ordering bias.
- pg1 master dump covers 70/100 repos; master analysis used only the safe
  per-repo `master-checks.json` counters.
- n=1 buckets (java, php) and 2-repo buckets (<100 stars) are reported with
  CIs and should not drive decisions.
- `contributors` is unknown for 40 repos; that bucket mixes sizes.

## 5. Inputs for R100-05 (synthesis)

- Funnel with exact stage counts + report.json cross-validation (§1.1).
- First dedup-vs-truncation measurement: dedup_exact=0, truncation-bound
  funnel, 88.3% raw loss at the cap (§1.2) — tightens REPORT §7.
- Per-scanner FP rates with CIs (trivy 5.7% / gitleaks 94.9% / semgrep
  94.7%) and 4 zero-precision rules (§1.4).
- Size-stratified densities showing the per-100k gradient is a size
  artifact (§1.6); vibe/contrast final-TP difference not significant (§1.5).
- 69/574 shown findings (12%) have no final verdict; 33/100 repos have zero
  reviewed findings; 67 repos carry the entire reviewed funnel.
- Master-checks: 70/70 synced repos edge==master, 0 duplicates (§1.7).
- Machine-readable: `r100_analysis/funnel_analysis_results.json`.
