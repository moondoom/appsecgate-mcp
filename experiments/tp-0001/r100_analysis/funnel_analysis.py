#!/usr/bin/env python3
"""R100-02: offline detection-funnel and coverage analysis for corpus-100 (vibe100).

Read-only against the owner tree /home/animage/projects/tp-0001/tp/tp-0001/.
No scans, no LLM, no network, no runtime/ access (credentials there).

Outputs experiments/tp-0001/r100_analysis/funnel_analysis_results.json.
"""

from __future__ import annotations

import json
import math
import sys
from collections import Counter, defaultdict
from pathlib import Path

TREE = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/home/animage/projects/tp-0001/tp/tp-0001")
ART = TREE / "artifacts"
OUT = Path(__file__).with_name("funnel_analysis_results.json")
TOP_N = 10  # shown cap per repo, per REPORT


def load(name):
    with open(ART / name) as f:
        return json.load(f)


def wilson(k, n, z=1.959964):
    if n == 0:
        return [None, None]
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    m = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return [round((c - m) / d, 4), round((c + m) / d, 4)]


def poisson_ci(k, z=1.959964):
    """Approx 95% CI for a Poisson count (exact via chi2 would need scipy)."""
    if k == 0:
        return [0.0, round(0.5 * z * z, 2)]
    lo = k * (1 - 1 / (9 * k) - z / (3 * math.sqrt(k))) ** 3
    hi = (k + 1) * (1 - 1 / (9 * (k + 1)) + z / (3 * math.sqrt(k + 1))) ** 3
    return [round(lo, 2), round(hi, 2)]


def rate_ci(count, denom_lines):
    """Rate per 100k lines with Poisson CI."""
    if denom_lines == 0:
        return {"n": count, "per_100k": None, "ci": [None, None]}
    lo, hi = poisson_ci(count)
    f = 100000 / denom_lines
    return {
        "n": count,
        "per_100k": round(count * f, 2),
        "ci": [round(lo * f, 2), round(hi * f, 2)],
    }


res = {"source_tree": str(TREE), "generated_by": "funnel_analysis.py (R100-02)"}

# ---------- 1. Funnel stages ----------
funnel = load("vibe100-funnel.json")
triage = load("vibe100-triage.json")
final = load("vibe100-final.json")

sums = {
    "repos": len(funnel),
    "files": sum(r["files"] for r in funnel),
    "lines": sum(r["lines"] for r in funnel),
    "raw": sum(r["raw_findings"] for r in funnel),
    "shown": sum(r["deduped"] for r in funnel),
    "verdict_tp": sum(r["tp"] for r in funnel),
    "verdict_nr": sum(r["nr"] for r in funnel),
    "verdict_fp": sum(r["fp"] for r in funnel),
}
sums["verdicted"] = sums["verdict_tp"] + sums["verdict_nr"] + sums["verdict_fp"]
sums["unverdicted_shown"] = sums["shown"] - sums["verdicted"]
sums["reviewed_rows"] = len(triage)
sums["raw_to_shown_loss"] = sums["raw"] - sums["shown"]
res["funnel_stages"] = sums

# unverdicted repos
res["unverdicted_repos"] = [
    {"repo": r["repo"], "shown": r["deduped"], "verdicted": r["tp"] + r["nr"] + r["fp"]}
    for r in funnel
    if r["tp"] + r["nr"] + r["fp"] != r["deduped"]
]

# ---------- 2. Dedup vs truncation decomposition ----------
# For each repo: raw -> (dedup, then top-10 cap) -> shown.
# If shown < 10: all loss (raw - shown) is dedup/filtering, truncation = 0.
# If shown == 10 and raw > 10: loss raw-10 is a mix; dedup d in [0, raw-10],
#   truncation = raw - 10 - d. Exact split not identifiable retroactively.
dedup_exact = 0
ambiguous_loss = 0
trunc_max = 0
per_repo_class = Counter()
trunc_repos = []
for r in funnel:
    raw, shown = r["raw_findings"], r["deduped"]
    if raw <= TOP_N:
        dedup_exact += raw - shown
        per_repo_class["raw<=10_pure_dedup"] += 1
    elif shown < TOP_N:
        dedup_exact += raw - shown
        per_repo_class["raw>10_deduped_below_cap"] += 1
    else:  # shown == 10, raw > 10
        ambiguous_loss += raw - TOP_N
        trunc_max += raw - TOP_N
        per_repo_class["raw>10_capped"] += 1
        trunc_repos.append({"repo": r["repo"], "raw": raw, "contrast": r["contrast"]})
res["dedup_vs_truncation"] = {
    "note": "shown = min(10, raw - dedup_removed). Exact split unidentifiable where shown==10.",
    "dedup_removed_exact": dedup_exact,
    "ambiguous_loss_capped_repos": ambiguous_loss,
    "truncation_upper_bound": trunc_max,
    "total_loss_check": dedup_exact + ambiguous_loss,
    "repo_classes": dict(per_repo_class),
    "capped_repos_n": len(trunc_repos),
    "capped_repos": sorted(trunc_repos, key=lambda x: -x["raw"]),
}

# ---------- 3. Cross-check: per-repo report.json findings vs funnel ----------
report_dirs = sorted(
    d for d in ART.iterdir() if d.is_dir() and d.name.startswith(("vibe100-gemmaq3", "vibe100fix-gemmaq3"))
)
shown_by_repo = {}
gate_blocks = 0
for d in report_dirs:
    rp = d / "report.json"
    if not rp.exists():
        continue
    try:
        rep = json.loads(rp.read_text())
    except Exception as e:  # noqa: BLE001
        res.setdefault("report_parse_errors", []).append({d.name: str(e)})
        continue
    proj = d.name.split("-p4-", 1)[1]
    # fix pass overrides first pass for the same repo
    if proj in shown_by_repo and d.name.startswith("vibe100-"):
        continue
    shown_by_repo[proj] = len(rep.get("findings", []))
    if rep.get("GateSummary", {}).get("should_fail"):
        gate_blocks += 1
funnel_shown = {r["repo"]: r["deduped"] for r in funnel}
mism = [
    {"repo": k, "report_findings": v, "funnel_shown": funnel_shown.get(k)}
    for k, v in shown_by_repo.items()
    if funnel_shown.get(k) != v
]
res["report_crosscheck"] = {
    "report_dirs": len(report_dirs),
    "repos_with_report": len(shown_by_repo),
    "sum_report_findings": sum(shown_by_repo.values()),
    "funnel_shown": sums["shown"],
    "mismatches": mism,
    "gate_should_fail_repos": gate_blocks,
}

# ---------- 4. Distributions: scanner / rule / severity / file / repo ----------
tri_tv = Counter(r["triage_verdict"] for r in triage)
res["triage_verdicts"] = dict(tri_tv)


def dist(key, rows=triage):
    c = Counter(r[key] for r in rows)
    tp = Counter(r[key] for r in rows if r["triage_verdict"] == "TRUE_POSITIVE")
    fp = Counter(r[key] for r in rows if r["triage_verdict"] == "FALSE_POSITIVE")
    out = {}
    for k in c:
        n = c[k]
        out[k] = {
            "n": n,
            "tp": tp[k],
            "fp": fp[k],
            "fp_rate": round(fp[k] / n, 3),
            "fp_rate_ci95": wilson(fp[k], n),
        }
    return dict(sorted(out.items(), key=lambda kv: -kv[1]["n"]))


res["by_scanner"] = dist("scanner")
res["by_severity"] = dist("severity")
res["by_rule"] = dist("rule")

res["top_files"] = [
    {"file": f, "n": n}
    for f, n in Counter(f"{r['repo']}:{r['file']}" for r in triage).most_common(15)
]
res["top_basenames"] = [
    {"file": f, "n": n} for f, n in Counter(Path(r["file"]).name for r in triage).most_common(15)
]

# findings per repo (reviewed rows)
per_repo_tri = Counter(r["repo"] for r in triage)
res["reviewed_per_repo"] = {
    "repos_with_reviewed": len(per_repo_tri),
    "max": max(per_repo_tri.values()),
    "top10_repos": per_repo_tri.most_common(10),
}

# ---------- 5. Cohort normalization: vibe vs contrast ----------
def cohort(rows):
    out = {}
    for label, sel in (("vibe", [r for r in rows if not r["contrast"]]),
                       ("contrast", [r for r in rows if r["contrast"]])):
        lines = sum(r["lines"] for r in sel)
        out[label] = {
            "repos": len(sel),
            "lines": lines,
            "raw": rate_ci(sum(r["raw_findings"] for r in sel), lines),
            "shown": rate_ci(sum(r["deduped"] for r in sel), lines),
            "model_tp": rate_ci(sum(r["tp"] for r in sel), lines),
            "shown_per_repo_mean": round(sum(r["deduped"] for r in sel) / max(len(sel), 1), 2),
            "raw_per_repo_mean": round(sum(r["raw_findings"] for r in sel) / max(len(sel), 1), 2),
        }
    return out

res["cohort_density"] = cohort(funnel)

# triage TP density per cohort
tri_lines = defaultdict(int)
for r in funnel:
    tri_lines[r["repo"]] = r["lines"]
    tri_lines[r["repo"] + "|contrast"] = r["contrast"]
coh_tp = defaultdict(int)
coh_lines = defaultdict(int)
repos_in_coh = defaultdict(set)
for r in triage:
    coh = "contrast" if r["contrast"] else "vibe"
    if r["triage_verdict"] == "TRUE_POSITIVE":
        coh_tp[coh] += 1
for r in funnel:
    coh = "contrast" if r["contrast"] else "vibe"
    coh_lines[coh] += r["lines"]
    repos_in_coh[coh].add(r["repo"])
res["triage_tp_density"] = {
    coh: rate_ci(coh_tp[coh], coh_lines[coh]) for coh in ("vibe", "contrast")
}

# TP rate among reviewed per cohort (Wilson)
for coh in ("vibe", "contrast"):
    sel = [r for r in triage if (r["contrast"] if coh == "contrast" else not r["contrast"])]
    tp = sum(1 for r in sel if r["triage_verdict"] == "TRUE_POSITIVE")
    res.setdefault("reviewed_tp_rate", {})[coh] = {
        "n": len(sel),
        "tp": tp,
        "rate": round(tp / len(sel), 4) if sel else None,
        "ci95": wilson(tp, len(sel)),
    }

# ---------- 6. Language / size / contributors / stars ----------
def bucket_rows(key_fn, rows=funnel):
    groups = defaultdict(list)
    for r in rows:
        groups[key_fn(r)].append(r)
    out = {}
    for k, sel in sorted(groups.items()):
        lines = sum(x["lines"] for x in sel)
        out[str(k)] = {
            "repos": len(sel),
            "lines": lines,
            "raw": rate_ci(sum(x["raw_findings"] for x in sel), lines),
            "shown": rate_ci(sum(x["deduped"] for x in sel), lines),
        }
    return out

res["by_lang"] = bucket_rows(lambda r: r["lang"])
res["by_size_lines"] = bucket_rows(
    lambda r: "<10k" if r["lines"] < 10_000 else "10k-50k" if r["lines"] < 50_000
    else "50k-200k" if r["lines"] < 200_000 else ">=200k"
)
res["by_stars"] = bucket_rows(
    lambda r: "<100" if (r["stars"] or 0) < 100 else "100-1k" if (r["stars"] or 0) < 1000 else ">=1k"
)
res["by_contributors"] = bucket_rows(
    lambda r: "unknown" if r.get("contributors") is None
    else "<=5" if r["contributors"] <= 5 else "6-50" if r["contributors"] <= 50 else ">50"
)

# ---------- 7. Saturation: how much of the corpus hit the cap ----------
res["cap_saturation"] = {
    "repos_at_cap": sum(1 for r in funnel if r["deduped"] == TOP_N),
    "repos_raw_gt_cap": sum(1 for r in funnel if r["raw_findings"] > TOP_N),
    "share_shown_from_capped": round(
        sum(TOP_N for r in funnel if r["deduped"] == TOP_N) / sums["shown"], 3
    ),
}

# ---------- 8. Triage changes vs model verdict ----------
changed = Counter(
    (r["verdict"], r["triage_verdict"]) for r in triage if r["verdict"] != r["triage_verdict"]
)
res["verdict_changes"] = [
    {"from": a, "to": b, "n": n} for (a, b), n in changed.most_common()
]
res["auto_vs_human"] = {
    "human_reviewed_rows": sum(1 for r in triage if r.get("human_reviewed")),
    "auto_tp_confirmed": sum(
        1 for r in triage
        if r.get("auto_assessment") == "TRUE_POSITIVE" and r["triage_verdict"] == "TRUE_POSITIVE"
    ),
}

# ---------- 9. Master-checks consistency (safe artifacts only; no runtime/, no pg) ----------
mc = []
for d in ART.glob("vibe100*/master-checks.json"):
    try:
        j = json.loads(d.read_text())
    except Exception:  # noqa: BLE001
        continue
    mc.append(j)
synced = [j for j in mc if j.get("master_count")]
res["master_checks"] = {
    "files": len(mc),
    "repos_with_master_events": len(synced),
    "repos_without_master_events": len(mc) - len(synced),
    "edge_eq_master_all": all(j.get("edge_count") == j.get("master_count") for j in synced),
    "duplicates_total": sum(j.get("duplicates") or 0 for j in mc),
    "sum_master_events": sum(j.get("master_count") or 0 for j in mc),
    "note": "30 repos with master_count=0 matches owner-documented pg1 70/100 key coverage",
}

# ---------- 10. Repeated rules TP vs FP (reviewed) ----------
res["rules_with_both_tp_fp"] = {
    k: v for k, v in res["by_rule"].items() if v["tp"] > 0 and v["fp"] > 0
}

OUT.write_text(json.dumps(res, indent=1, default=str))
print(f"wrote {OUT}")
print(json.dumps({k: v for k, v in res.items() if k in
      ("funnel_stages", "dedup_vs_truncation", "cap_saturation")}, indent=1)[:2500])
