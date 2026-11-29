# R100-03 — Corpus-100 triage quality & error analysis (offline)

Date: 2026-11-29. Author: subagent R100-03. Scope: offline analysis of
primary data only — no new scans, no LLM runs, no downloads.
Canonical source (read-only): `/home/animage/projects/tp-0001/tp/tp-0001/`
(`artifacts/`, `repos/`). Nothing outside `experiments/tp-0001/` was modified;
no commits. Corpus-300 data not touched. Public repos below are workload
fixtures, not security assessments (ADR-0019 §2.2); no raw secrets quoted.

Reproduce (all read-only, each prints a summary and writes a JSON next to itself):

```
python3 experiments/tp-0001/r100_analysis/quality_confusion.py    [tree]
python3 experiments/tp-0001/r100_analysis/quality_annotations.py  [tree]
python3 experiments/tp-0001/r100_analysis/quality_protocol.py     [tree]
python3 experiments/tp-0001/r100_analysis/quality_models.py       [tree]
python3 experiments/tp-0001/r100_analysis/quality_blind_pack.py   [tree]
```

Outputs: `r100_analysis/quality_{confusion,annotations,protocol,models}.json`
and `quality_review_pack.json`. Tree defaults to the canonical path above.

Throughout: **Facts** = values computed deterministically from the artifacts;
**Interpretation** = labeled as such.

## 1. Model verdict vs adjusted verdict (505 reviewed findings)

Facts (`quality_confusion.json`). Model produced 435 TP + 70 NR; after
auto+human triage: 389 TP / 116 FP. Transition matrix:

| model ↓ / adjusted → | TP | FP |
|---|---|---|
| TRUE_POSITIVE (435) | 342 | **93** |
| NEEDS_REVIEW (70) | **47** | 23 |

- The 93 TP→FP rejections split by adjudicator: **66 auto, 21 human,
  6 human(sarif-explorer)**. The "87 TP→FP" figure seen in working notes =
  66 auto + 21 human, i.e. excluding the 6 sarif-explorer corrections.
- The 70 NR resolved as **47 TP promotions (67%)** / 23 FP. NR was a
  high-value queue, not a junk bin: promoting all 47 was driven by lockfile
  evidence (27 human policy "lockfile-находки считаем TP" + 20 auto
  "lockfile exists, trust trivy range-match").
- Adjusted precision per cohort: vibe 269/357 = 0.754, contrast 120/148 =
  0.811. The vibe/contrast gap (REPORT headline 3.9 vs 3.8 TP/100k density)
  is therefore NOT explained by triage leniency — contrast findings were
  rejected slightly *less* often.

### By scanner (the single most important cut)

| scanner | rows | kept TP | adjusted FP | kept-TP rate |
|---|---|---|---|---|
| trivy (SCA/IaC) | 407 | 384 | 23 | **0.943** |
| gitleaks (secrets) | 79 | 4 | 75 | **0.051** |
| semgrep (code) | 19 | 1 | 18 | **0.053** |

Facts: 75 of 116 adjusted FPs (65%) are gitleaks; 93 of 116 (80%) are
gitleaks+semgrep on 98 rows. All 4 surviving gitleaks TPs (3d-resources,
Rackula, awesome-vibecoded-apps, ntfy) needed human sarif-explorer
confirmation — no gitleaks finding survived on model+auto evidence alone.
Worst rules (kept TP / shown): `generic-api-key` 4/52,
`appsecgate-generic-password-assignment` 0/20, opengrep `eval` rule 0/9,
opengrep `ssrf` rule 0/8, `DS-0002` (no USER in Dockerfile) 6/14.
Interpretation: the corpus-100 quality problem is a *secret/rule-pattern
precision* problem concentrated in 2 gitleaks rules and 2 semgrep rules;
SCA triage is already near-ceiling.

## 2. Error taxonomy (116 adjusted FPs; cause buckets from triage_reason)

Facts (`quality_confusion.json`, `triage_reason_cause_taxonomy_all`,
`tp_to_fp.by_cause_bucket`). Observed buckets for the 93 TP→FP (the 23 NR→FP
fall in the same buckets, dominated by non-production-path):

| cause | TP→FP count | examples of reason strings |
|---|---|---|
| non-production path (docs/tests/fixtures) | 38+1 | `auto: docs/tests/fixtures`, `human: тестовый файл` |
| naming ≠ secret material | 17 | `human: имена переменных (*Key)`, `маппинг имён папок`, `ENV API_KEY= пустой дефолт` |
| non-production/archived code | 13 | `auto: непродакшн/архивный код` |
| placeholder | 9 | `auto: плейсхолдер рядом со строкой` |
| sarif-explorer overrides | 6 | secrets judged plausible by model+first human pass, FP on closer look |
| dependency scope (dev) | 5 | `auto: devDependency brace-expansion/tar` |
| by-design functionality | 2 | SSRF rules firing on the app's core fetch feature |
| fixed version not vulnerable | 1 | `next 16.2.7 не ниже fixed 15.5.24` |
| safe configuration | 1 | `ipv4_enabled=false` |

The buckets requested a priori (placeholder, non-production, dependency
scope, fixed version, insufficient evidence) all occur, but the actual mass
sits elsewhere: **non-production paths (39) + naming-not-material (17) =
60% of TP→FP**. "Insufficient evidence" as an explicit reason does not
occur — the failure mode is the opposite: the model asserted TP with
confident explanations on pattern matches it could not contextualize
(interpretation).

On the TP side, the strongest confirmation evidence class is explicit
fixed-version comparison (`auto: uv.lock/yarn.lock/Cargo.lock, X < fixed Y`
— 19 rows plus 6 go.mod direct-dependency rows), then lockfile range-match
trust (103 rows) and the human lockfile policy (65 rows).

## 3. SARIF Explorer annotation trail (full mapping)

Facts (`quality_annotations.json`).

- `vibe100-all.sarif.sarifexplorer` holds **25 notes** (6 status-1
  "useful", 19 status-2 "false-positive"), keys `<run>|<result>`.
- The current `vibe100-all.sarif` is a **later revision** (389 results =
  final TP export); 5 of 25 note keys (`3|1..3|3`, `15|1`, `38|1`) exceed
  current run lengths, so index-based mapping is lossy. The authoritative
  trail is instead the 23 triage rows with layered
  `human(sarif-explorer): <verdict>; было: <previous reason>` — recorded in
  full in `quality_annotations.json`.
- Those 23 rows: **16 confirmed TP, 7 corrected to FP** — the "7
  corrections". All 7 were *escalations of suspicion*: a first human pass
  had judged them TP ("секрет: правдоподобный материал" ×4, "дефолтный
  пароль MySQL", "нет USER — root", "хардкод API key + HMAC secret") and the
  explorer pass overturned them. Two rows show a second explorer round
  *confirming* a first-round TP (double-layered reason).
- Repos involved in corrections: AzuraCast (3), nodeterm (2),
  RedPajama-Data (1), claude-code-skills (1).

Interpretation: even human first-pass labels on secret findings were
unstable (7/23 overturned); the "plausible-looking material" judgment is
the hardest call in the corpus. Any future recall measurement must expect
label noise here and use two-phase review.

## 4. Protocol failures / retries

Facts (`quality_protocol.json`, from the two benchmark JSONs + 114 per-run
`report.json` files):

- First pass: 100 runs, 86 success, **14 `llm_error` exits**, only 1
  protocol retry total. p50 72.9 s, p95 222.9 s.
- Fix pass on those 14: all 14 completed (620 s wall) but needed **28
  protocol retries across 11 runs** (histogram: 1×6, 2×1, 3×1, 4×2, 9×1);
  worst `claude-tap` (9 retries). All 14 ended in `gate_block`, none in
  `report_generated` (they had findings by construction).
- Across all 114 reports: verdict counts 435 TP / 59 FP / 70 NR match the
  funnel exactly; **10 findings never received a verdict** (574 shown −
  564 verdicted) — a small completeness leak, cause not recorded in
  artifacts.
- Exit reasons overall: gate_block 70, report_generated 30, llm_error 14.

Interpretation: the first-pass 14% `llm_error` rate is a cold-cache / long
prompt phenomenon (fix pass with warm cache succeeds at cost of ~2 retries
per run). One repo (claude-tap) accounts for 32% of fix-pass retries.

## 5. Model comparison on oss20 (63 items, 3 human TP)

Facts (`quality_models.json`). 12 models (glmq3 present in items but absent
from the published f1 file). All numbers recomputed, published F1 matches.

- Every model except qwen35-9b found all 3 human TPs (recall 1.0);
  qwen35-9b rejected all 3 (recall 0) — with 3 TPs, recall resolution is
  1/3 and **recall is effectively uninformative on this set**.
- Ranking is therefore precision-only: deepseek fp=10 (prec 0.231),
  glm fp=14, qwenq3 fp=17, glmq3 fp=19, qwen35-4b fp=18(tn 21),
  qwenmtp fp=20, qwen fp=22, qwengsq fp=25, gemma4 fp=35, **gemmaq3 fp=36
  (prec 0.077, 2nd worst)**, gemma4-12b fp=46 (worst), qwen35-9b fp=0 by
  rejecting everything.
- NR usage is rare and not calibrated: gemmaq3 NR=6, gemma4-12b NR=8,
  gemma4 NR=3, everyone else 0.
- **Selection effect (fact + interpretation)**: 58 of 63 oss20 items are
  model-disputed positions — an adversarial sample. gemmaq3's oss20
  precision 0.077 vs corpus-100 adjusted precision 0.770 (10× gap) is
  exactly what an adversarial selection produces; the two numbers answer
  different questions and must not be mixed. oss20 ranks *discrimination on
  hard cases*; corpus-100 measures *field precision on a random corpus*.
- Caveat for R100-05: with 3 TPs, per-model pairwise differences in fp
  counts (10 vs 36) are meaningful, but any metric involving FN/TP (recall,
  F1 numerator) has ±33% granularity.

## 6. Unknown recall: blind-review pack for the 59 model FPs

Facts: the headline 389/116 covers only the 505 findings the model kept.
The **59 findings the model rejected as FALSE_POSITIVE were never
human-reviewed** (triage file contains TP/NR rows only), so corpus-100
recall is *unmeasured, not zero*. All 59 were recovered from per-run
`report.json` (verified: sum equals funnel `fp` total 59; 31 gitleaks /
27 trivy / 1 semgrep; zero missing finding records).

Deliverable: `r100_analysis/quality_review_pack.json` — deterministic,
regenerable by `quality_blind_pack.py`:

- 59 entries, stable `blind_id` = sha1(repo|file|line|rule)[:12], sorted by
  id (no verdict ordering signal).
- Phase-1 fields only: scanner, rule, severity, ±5-line code window from
  the frozen clone; the flagged line of every gitleaks entry is replaced by
  `*** REDACTED (secret material, sha256:<hash12>) ***`, and token-shaped
  strings in the surrounding context lines are masked
  (`<masked:prefix…hash8>`) — verified 0 token-shaped strings remain in
  gitleaks windows (all 59 windows resolved; none missing).
- Model explanation is sealed in `sealed_phase2` for a two-phase protocol:
  record phase-1 verdict blind, then optionally revise after reveal.
- The pack assigns no human verdicts and declares no recall number; it is
  the input a human needs to measure the model-FP error rate offline.

## 7. Improvements, tied to numbers

Facts → proposals (each is Interpretation/recommendation):

1. **Scanner/rule config (biggest win).** 2 gitleaks rules produced 52 of
   75 gitleaks FPs: `generic-api-key` (38/52 shown were FP) and
   `appsecgate-generic-password-assignment` (14/20). Add a deterministic
   pre-filter: (a) path classifier for docs/tests/fixtures/examples —
   would have caught 39 TP→FP mechanically; (b) placeholder/entropy check
   around the match (9 placeholder FPs); (c) "name-only, no material"
   heuristic for `*Key`/`*_MODE` variable names and empty `ENV X=`
   defaults (17 naming FPs). Combined mechanical coverage: ≥65 of 93
   TP→FP (70%) without touching the model.
2. **Prompt: require production-context judgment for secrets.** All
   naming/placeholder FPs are cases where the model pattern-matched
   "looks like a key" without checking whether material exists. Prompt
   should demand an explicit `secret_material_present` judgment
   (yes/no/unclear) verified against the quote — mirrors the AGENTS.md
   "judgment vs computation" rule; unclear → NR, not TP. Targets the
   17 naming + 9 placeholder + part of the 6 explorer-overturned rows.
3. **Prompt/validator: demote by-design SSRF/eval.** 2 semgrep rules went
   0/17 kept. Validator should require the model to state *why the code
   path is not the app's intended functionality*; absence → NR.
4. **SCA: keep, don't fix.** Trivy kept-TP rate 0.943; the pipeline's
   lockfile range-match + explicit fixed-version comparison is the best
   evidence class in the corpus. Port the same "state the fixed version
   and compare" pattern into the *prompt contract* for SCA NR (27 of 70
   NR were exactly this, all promoted).
5. **Evidence prefetch.** 47/70 NR promotions were decided by lockfile
   existence/range-match — deterministic facts the agent had to fetch.
   Prefetching lockfile presence + parsed version ranges into the context
   package would convert most NR into direct TP and cut a tool round-trip
   per finding (NR rate was 12% of verdicts).
6. **Protocol.** 14% first-pass `llm_error` with ~0 retries, then 28
   retries concentrated in the fix pass → add bounded in-run retry (2–3)
   on llm_error before aborting; and log *why* 10 findings never got
   verdicts (currently invisible).
7. **Human review protocol.** 7/23 explorer adjudications overturned a
   first-pass human label on secrets → future human labeling of secret
   findings needs the same two-phase (blind → revealed) protocol as the
   recall pack, else ground truth inherits the instability.

## 8. Limitations

- `triage_reason` free text was bucketed by keyword rules
  (`cause_bucket` in `quality_confusion.py`); buckets are reproducible but
  the taxonomy labels are ours. 23 sarif-explorer rows fall in an "other"
  bucket and are enumerated individually in `quality_annotations.json`.
- 5 of 25 sarifexplorer notes cannot be index-mapped to the current SARIF
  revision (file was re-exported after corrections); the triage
  layered-reason trail is the authoritative record and covers 23
  adjudications.
- The 59-FP pack enables but does not perform the recall measurement;
  no recall number is claimed anywhere in this report.
- oss20 ground truth has 3 TP; model ranking beyond precision is
  underpowered. oss20 precision and corpus-100 precision are not
  commensurable (adversarial vs random selection).
- SCA age archaeology (`git log -S` in clones) was not needed for the
  error taxonomy and remains available offline.
- 10 unverdicted findings have no recorded cause.

## 9. Inputs for R100-05 (and later)

- `quality_review_pack.json` + `quality_blind_pack.py` — ready-to-label
  blind pack; measuring the 59-FP error rate converts "unknown recall"
  into a number with zero new LLM spend.
- `quality_confusion.json` — per-rule/scanner adjusted confusion for the
  improvements roadmap (§7.1 identifies 2 gitleaks + 2 semgrep rules
  carrying 80% of FPs).
- `quality_annotations.json` — full 25-annotation + 23-adjudication trail;
  evidence that human single-pass labels on secrets are unstable (7/23),
  relevant to any future ground-truth construction.
- `quality_models.json` — recomputed 12-model oss20 table incl. glmq3
  (missing from published F1 file) + NR usage; selection-effect analysis.
- `quality_protocol.py` output — retry/exit stats; claude-tap outlier
  (9 retries); 10 unverdicted findings leak.
- Open question handed over: does the 70-NR promotion recipe (lockfile
  prefetch, §7.5) hold on corpus-300, or does the larger corpus shift the
  NR mix?
