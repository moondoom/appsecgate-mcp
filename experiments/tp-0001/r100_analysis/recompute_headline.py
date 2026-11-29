"""R100-01 (continuation): recompute TP-0001 headline numbers from primary data.

Reads the owner's preserved experiment tree (default:
/home/animage/projects/tp-0001/tp/tp-0001, override with argv[1]).
Read-only; writes r100_analysis/recompute_headline_results.json next to this
script. Each check compares a value recomputed from primary artifacts against
the number published in REPORT.md / FINDINGS.md.
"""

from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

TP_ROOT = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/home/animage/projects/tp-0001/tp/tp-0001")
ART = TP_ROOT / "artifacts"
CHECKS: list[dict] = []


def check(name: str, source: str, computed, expected, tol: float = 0.051) -> None:
    if isinstance(expected, float):
        ok = abs(computed - expected) <= tol
    else:
        ok = computed == expected
    CHECKS.append(
        {"check": name, "artifact": source, "computed": computed, "expected": expected,
         "status": "ok" if ok else "MISMATCH"}
    )


def load(name: str):
    return json.loads((ART / name).read_text())


def main() -> None:
    fun = load("vibe100-funnel.json")
    check("funnel_repos", "vibe100-funnel.json", len(fun), 100)
    check("funnel_files", "vibe100-funnel.json", sum(r["files"] for r in fun), 58446)
    check("funnel_lines", "vibe100-funnel.json", sum(r["lines"] for r in fun), 13485009)
    check("funnel_raw_findings", "vibe100-funnel.json", sum(r["raw_findings"] for r in fun), 4931)
    check("funnel_shown_deduped", "vibe100-funnel.json", sum(r["deduped"] for r in fun), 574)
    check("funnel_model_tp", "vibe100-funnel.json", sum(r["tp"] for r in fun), 435)
    check("funnel_model_nr", "vibe100-funnel.json", sum(r["nr"] for r in fun), 70)
    check("funnel_model_fp", "vibe100-funnel.json", sum(r["fp"] for r in fun), 59)
    check("funnel_unverdicted", "derived", 574 - (435 + 70 + 59), 10)

    final = load("vibe100-final.json")
    check("corpus_size", "vibe100-final.json", len(final), 100)
    check("corpus_contrast_split", "vibe100-final.json",
          (sum(1 for r in final if not r["contrast"]), sum(1 for r in final if r["contrast"])), (70, 30))

    bench = load("vibe100-benchmark.json")[0]
    check("stage3_first_pass", "vibe100-benchmark.json",
          (bench["successful_runs"], bench["total_runs"]), (86, 100))
    fix = load("vibe100fix-benchmark.json")[0]
    check("stage3_fix_pass", "vibe100fix-benchmark.json",
          (fix["successful_runs"], fix["total_runs"]), (14, 14))
    check("stage3_fix_wall_sec", "vibe100fix-benchmark.json", round(fix["wall_sec"]), 620, tol=1.0)
    check("stage3_failed14_list", "vibe100-failed14.json", len(load("vibe100-failed14.json")), 14)

    tri = load("vibe100-triage.json")
    check("triage_rows", "vibe100-triage.json", len(tri), 505)
    final_counts = Counter(r["triage_verdict"] for r in tri)
    check("final_tp", "vibe100-triage.json triage_verdict", final_counts["TRUE_POSITIVE"], 389)
    check("final_fp", "vibe100-triage.json triage_verdict", final_counts["FALSE_POSITIVE"], 116)

    fa = load("vibe100-findings-analysis.json")
    check("analysis_total_tp", "vibe100-findings-analysis.json", fa["total_tp"], 389)
    check("analysis_categories", "vibe100-findings-analysis.json",
          fa["categories"], {"sca": 371, "iac": 13, "secrets": 4, "sast": 1})
    check("analysis_sca_severity", "vibe100-findings-analysis.json",
          (fa["sca"]["critical"], fa["sca"]["high"]), (157, 214))
    check("analysis_sca_ecosystems", "vibe100-findings-analysis.json",
          fa["sca"]["ecosystems"], {"npm": 276, "PyPI": 82, "Go": 11, "crates.io": 2})
    check("analysis_iac_rules", "vibe100-findings-analysis.json",
          dict(Counter(i["rule"] for i in fa["iac"])), {"DS-0002": 6, "DS-0029": 6, "AWS-0104": 1})

    cl = load("vibe100-clusters.json")
    check("cluster_vibe_density", "vibe100-clusters.json",
          cl["by_contrast"]["vibe"]["tp_per_100k_lines"], 3.9)
    check("cluster_contrast_density", "vibe100-clusters.json",
          cl["by_contrast"]["contrast"]["tp_per_100k_lines"], 3.8)
    check("cluster_low_stars_density", "vibe100-clusters.json",
          cl["by_stars"]["<100"]["tp_per_100k_lines"], 34.8)
    check("cluster_small_team_density", "vibe100-clusters.json",
          cl["by_contributors"]["<=5"]["tp_per_100k_lines"], 21.4)

    f1 = load("oss20-f1-scores.json")
    expected_f1 = {"gemmaq3": (0.143, 0.077), "deepseek": (0.375, 0.231), "gemma4-12b": (0.115, 0.061),
                   "qwen35-4b": (0.25, 0.143), "glm": (0.3, 0.176), "qwen": (0.214, 0.12)}
    for model, (ef1, eprec) in expected_f1.items():
        check(f"oss20_f1_{model}", "oss20-f1-scores.json",
              (round(f1[model]["f1"], 3), round(f1[model]["precision"], 3)), (ef1, eprec))
    gt = load("oss20-ground-truth.json")
    items = gt["items"]
    n_tp = sum(1 for p in items if p.get("human_verdict") == "TRUE_POSITIVE")
    check("oss20_ground_truth_size", "oss20-ground-truth.json", len(items), 63)
    check("oss20_ground_truth_tp", "oss20-ground-truth.json", n_tp, 3)

    bq3 = load("oss20-benchmark-gemmaq3.json")[0]
    check("oss20_gemmaq3_rpm", "oss20-benchmark-gemmaq3.json",
          round(bq3["throughput_repositories_per_min"], 2), 4.40, tol=0.005)
    check("oss20_gemmaq3_p50", "oss20-benchmark-gemmaq3.json", round(bq3["p50_sec"], 1), 35.8, tol=0.05)
    check("oss20_gemmaq3_p95", "oss20-benchmark-gemmaq3.json", round(bq3["p95_sec"], 1), 126.4, tol=0.05)
    check("oss20_gemmaq3_runs", "oss20-benchmark-gemmaq3.json",
          (bq3["successful_runs"], bq3["total_runs"]), (20, 20))

    cost = load("cost-system-baseline.json")["rub_per_1m_tokens"]
    gq3_cost = cost.get("gemmaq3") or next((v for k, v in cost.items() if "gemmaq3" in k), None)
    if isinstance(gq3_cost, dict):
        gq3_cost = gq3_cost.get("rub_per_1m_tokens", next(iter(gq3_cost.values())))
    check("cost_gemmaq3_rub_per_1m", "cost-system-baseline.json", round(float(gq3_cost), 2), 0.61, tol=0.005)

    gate21 = load("gate21-gate-results.json")["gemmaq3"]
    check("gate21_8of8", "gate21-gate-results.json", sum(gate21.values()), 8)
    gate23 = load("gate23-live-results.json")["results"]
    check("gate23_3of3", "gate23-live-results.json", sum(gate23.values()), 3)
    passed = 0
    for i in range(30, 40):
        res = load(f"gate{i}-gate-results.json")
        passed += sum(next(iter(res.values())).values())
    check("gate30_39_80of80", "gate3{0..9}-gate-results.json", passed, 80)

    freeze = json.loads((ART / "stage2-freeze.json").read_text())
    model = freeze.get("model", {})
    check("freeze_model", "artifacts/stage2-freeze.json",
          (model.get("name"), model.get("ollama_ref")),
          ("gemmaq3", "hf.co/unsloth/gemma-4-26B-A4B-it-GGUF:UD-Q3_K_M"))
    check("freeze_digest_present", "artifacts/stage2-freeze.json",
          len(model.get("digest_sha256", "")), 64)

    out = Path(__file__).with_name("recompute_headline_results.json")
    failed = [c for c in CHECKS if c["status"] != "ok"]
    out.write_text(json.dumps({
        "tp_root": str(TP_ROOT),
        "scope": "headline recomputation from primary artifacts (read-only)",
        "total_checks": len(CHECKS), "failed_count": len(failed), "failed": failed,
        "checks": CHECKS,
    }, indent=2) + "\n")
    print(json.dumps({"total": len(CHECKS), "failed": len(failed),
                      "mismatches": [c["check"] for c in failed]}, indent=2))


if __name__ == "__main__":
    main()
