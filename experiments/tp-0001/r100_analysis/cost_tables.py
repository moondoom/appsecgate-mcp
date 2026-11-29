#!/usr/bin/env python3
"""R100-04: offline cost/performance/optimization tables for corpus-100 (TP-0001).

Reads the canonical read-only tree /home/animage/projects/tp-0001/tp/tp-0001/
(artifacts only; never runtime/ or credentials). No LLM, no scans, no network.
Writes cost_tables.json next to this script and prints a markdown summary.
"""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path("/home/animage/projects/tp-0001/tp/tp-0001")
ART = ROOT / "artifacts"
OUT = Path(__file__).parent / "cost_tables.json"

TARIFF = 3.56  # RUB/kWh, from cost-system-baseline.json
SYSTEM_OVERHEAD_W = 150  # constant non-GPU system power per baseline note


def load(name, base=ART):
    with open(base / name) as f:
        return json.load(f)


def bench_rows(files):
    """Collect per-model rows from oss20-style benchmark files."""
    rows = {}
    for fname in files:
        for b in load(fname):
            m = b["model"]
            toks = [r["total_tokens"] for r in b["runs"] if r.get("total_tokens")]
            rows[m] = {
                "parallelism": b["parallelism"],
                "success": f"{b['successful_runs']}/{b['total_runs']}",
                "ok": b["successful_runs"] == b["total_runs"],
                "rpm": round(b["throughput_repositories_per_min"], 3),
                "p50_sec": b.get("p50_sec"),
                "p95_sec": b.get("p95_sec"),
                "wall_sec": round(b["wall_sec"], 1),
                "protocol_retries": b.get("protocol_retries"),
                "tokens_measured_runs": len(toks),
                "tokens_sum": sum(toks),
                "tokens_per_run_avg": round(sum(toks) / len(toks), 0) if toks else None,
            }
    return rows


def main() -> None:
    out: dict = {}

    # 1. Model comparison (oss20, p4, ctx4096)
    oss20_files = [
        "oss20-benchmark.json", "oss20-benchmark-gemmaq3.json",
        "oss20-benchmark-glm.json", "oss20-benchmark-deepseek.json",
        "oss20-benchmark-newmodels.json", "oss20-benchmark-qwenmtp.json",
        "oss20-benchmark-qwenq3.json",
    ]
    models = bench_rows(oss20_files)
    f1 = load("oss20-f1-scores.json")
    cost = load("cost-system-baseline.json")["rub_per_1m_tokens"]
    decode = load("decode-tps-baseline.json")["models"]
    for m, r in models.items():
        r["f1"] = f1.get(m, {}).get("f1")
        r["precision"] = f1.get(m, {}).get("precision")
        r["rub_per_1m_tok"] = cost.get(m)
        d = decode.get(m)
        if d:
            r["busy_decode_tps_fleet"] = d["busy_decode_tps_fleet"]
            r["busy_fraction"] = d["busy_fraction"]
        if cost.get(m) and r["tokens_per_run_avg"]:
            r["rub_per_repo_est"] = round(cost[m] * r["tokens_per_run_avg"] / 1e6, 4)
    out["model_comparison_oss20"] = models

    # 2. Stage-3 vibe100 corpus runs
    v100 = load("vibe100-benchmark.json")[0]
    vfix = load("vibe100fix-benchmark.json")[0]
    toks = [r["total_tokens"] for r in v100["runs"] if r.get("total_tokens")]
    toks_fix = [r["total_tokens"] for r in vfix["runs"] if r.get("total_tokens")]
    c100 = cost["gemmaq3"]
    vibe = {
        "pass1": {
            "success": f"{v100['successful_runs']}/{v100['total_runs']}",
            "wall_sec": round(v100["wall_sec"], 1),
            "rpm": round(v100["throughput_repositories_per_min"], 3),
            "p50_sec": v100["p50_sec"], "p95_sec": v100["p95_sec"],
            "protocol_retries": v100["protocol_retries"],
            "tokens_measured_runs": len(toks), "tokens_sum": sum(toks),
        },
        "fix_pass": {
            "success": f"{vfix['successful_runs']}/{vfix['total_runs']}",
            "wall_sec": round(vfix["wall_sec"], 1),
            "rpm": round(vfix["throughput_repositories_per_min"], 3),
            "p50_sec": vfix["p50_sec"], "p95_sec": vfix["p95_sec"],
            "protocol_retries": vfix["protocol_retries"],
            "tokens_measured_runs": len(toks_fix), "tokens_sum": sum(toks_fix),
        },
    }
    tot_tok = sum(toks) + sum(toks_fix)
    tot_wall = v100["wall_sec"] + vfix["wall_sec"]
    vibe["combined"] = {
        "repos_completed": 100,
        "wall_sec_total": round(tot_wall, 1),
        "wall_hours": round(tot_wall / 3600, 2),
        "tokens_measured_total": tot_tok,
        "cost_rub_measured_tokens": round(c100 * tot_tok / 1e6, 2),
        "note": "tokens only for gate_block runs (report_generated runs have no token meter)",
    }
    out["vibe100_stage3"] = vibe

    # 3. Gate stability cycles
    gates = {}
    g21 = load("gate21-gate-results.json")
    gates["gate21_deterministic_mock"] = {"pass": sum(sum(v.values()) for v in g21.values()),
                                          "total": sum(len(v) for v in g21.values())}
    g23 = load("gate23-live-results.json")
    gates["gate23_live_gemmaq3"] = {"pass": sum(g23["results"].values()),
                                    "total": len(g23["results"]),
                                    "gpu_avg_util": g23["prometheus"]["gpu_util_ratio"]["avg"],
                                    "gpu_avg_power_w": g23["prometheus"]["gpu_power_w"]["avg"]}
    n_pass = n_tot = 0
    for i in range(30, 40):
        g = load(f"gate{i}-gate-results.json")
        n_pass += sum(sum(v.values()) for v in g.values())
        n_tot += sum(len(v) for v in g.values())
    gates["gate30_39_ten_cycles_serial"] = {"pass": n_pass, "total": n_tot}
    out["gate_stability"] = gates

    # 4. KV / prefix-cache probe (llama.cpp server, gemma-4-26B UD-Q3_K_M)
    kv = {}
    for name in ["kv-probe-baseline", "kv-probe-par8", "kv-probe-par8clean",
                 "kv-probe-slots4", "kv-probe-q4", "kv-probe-bigctx",
                 "kv-probe-maxctx", "kv-probe-scale16k"]:
        try:
            d = load(f"{name}.json")
        except FileNotFoundError:
            continue
        cells = []
        for c in d["cells"]:
            cells.append({
                "ctx": c["ctx"], "parallel": c["parallel"], "ok": c["ok"],
                "wall_sec": c["wall_sec"],
                "agg_eval_tok_s": c["agg_eval_tok_s"],
                "min_eval_tok_s": c["min_eval_tok_s"],
                "avg_prompt_tok_s": c["avg_prompt_tok_s"],
                "n_errors": len(c.get("errors", [])),
            })
        kv[name] = {"model": d.get("model"), "cells": cells}
    out["kv_probe"] = kv

    # 5. Guided tuning arms (GD-6/GD-7 sweep): internal x external parallelism
    gt = load("guided-tuning-summary.json")
    arms = {}
    for a, v in gt["arms"].items():
        projs = {p: {"wall_avg_s": x["wall_sec_avg"], "tokens": x["total_tokens"],
                     "model_failed": x.get("model_failed")}
                 for p, x in v["projects"].items()}
        arms[a] = {"spec": v["spec"], "projects": projs}
    out["guided_tuning_arms"] = {"arms": arms, "gates": gt.get("gates")}

    # 6. Ablations (same-session, atopile, p1)
    out["ablation_sort_mode_major_vs_none"] = load("sort-ablation-same-session.json")
    arf = load("read-project-file-ablation.json")
    out["ablation_read_project_file"] = {
        "delta_nr_pp_off_minus_on": arf["delta_nr_pp_off_minus_on"],
        "verdict_parity": arf["verdict_parity"],
        "gate": arf["gate"],
        "wall_on_s": arf["cells"]["mode_b_on"]["duration_sec"],
        "wall_off_s": arf["cells"]["mode_b_off"]["duration_sec"],
    }

    # 7. Timeout calibration + severity escalation + acceptance GD-6
    out["timeout_calibration_accd"] = load("timeout-calibration.json")
    out["severity_escalation_impact"] = load("severity-escalation-impact.json")["totals"]
    gd6 = load("acceptance-guided-gd6.json")
    out["acceptance_gd6"] = {"run_id": gd6["run_id"], "wall_total_s": gd6["wall_total_s"],
                             "timeout_s": gd6["timeout_s"], "reuse": gd6["reuse"],
                             "cells": {k: {"wall_s": v["wall_s"], "findings": v["findings"],
                                           "calls": v["calls"], "p50_s": v["p50_s"],
                                           "p99_s": v["p99_s"], "coverage": v["coverage"],
                                           "batch_retries": v["batch_retries"],
                                           "timed_out_calls": v["timed_out_calls"]}
                                       for k, v in gd6["cells"].items()}}

    # 8. Rejected infrastructure experiments
    unl = load("unlock1-benchmark.json")
    out["gpu_unlock1"] = [
        {"model": b["model"], "success": f"{b['successful_runs']}/{b['total_runs']}",
         "exit_reasons": sorted({r["exit_reason"] for r in b["runs"]})}
        for b in unl
    ]
    lsm = load("llama-smoke.json")
    out["llamacpp_smoke"] = [
        {"model": b["model"], "success": f"{b['successful_runs']}/{b['total_runs']}",
         "exit_reasons": sorted({r["exit_reason"] for r in b["runs"]})}
        for b in lsm
    ]

    # 9. Human review workload (vibe100)
    triage = load("vibe100-triage.json")
    funnel = load("vibe100-funnel.json")
    out["human_review"] = {
        "model_verdicts_tp_nr": len(triage),
        "final_tp": sum(1 for x in triage if x.get("triage_verdict") == "TRUE_POSITIVE"),
        "final_fp": sum(1 for x in triage if x.get("triage_verdict") == "FALSE_POSITIVE"),
        "human_reviewed_flags": sum(1 for x in triage if x.get("human_reviewed")),
        "shown_findings_deduped": sum(r["deduped"] for r in funnel),
        "model_tp_share_of_shown": round(435 / 574, 3),
        "note": "no per-row review timestamps in artifacts; review-hours cannot be derived",
    }

    # 10. Cost sensitivity (only measured points; no fabricated power series)
    sens = {"basis": "measured GPU W + 150W system, tariff 3.56 RUB/kWh",
            "gemmaq3_rub_per_1m_tok": c100,
            "vibe100_measured_token_cost_rub": round(c100 * tot_tok / 1e6, 2),
            "tariff_sweep_rub_per_1m_tok": {
                str(t): round(c100 * t / TARIFF, 3) for t in (1.78, 3.56, 5.34, 7.12)},
            "gate23_window_cost_rub": round(
                (67.352 + SYSTEM_OVERHEAD_W) / 1000 * TARIFF * 180 / 3600, 3),
            "limitations": [
                "raw power time series live outside the artifact tree; only aggregate "
                "points (gate23 prometheus window, sustained-load-clock, gpu-per-arm) "
                "are available, so no per-run energy reconstruction",
                "unlock1 (higher power limit) produced 0 successful runs; no speed/eff "
                "trade-off point exists",
            ]}
    out["cost_sensitivity"] = sens

    # 11. Sustained-load / clock stability evidence
    sl = load("sustained-load-clock.json")
    out["sustained_load_clock"] = {
        "sm_clock_mhz": sl["sm_clock_mhz"], "power_w": sl["power_w"],
        "throttle_active_samples": sl["throttle_active_samples"],
        "verdict": sl["verdict"][:200]}

    # 12. Freeze record
    fz = load("stage2-freeze.json")
    out["stage2_freeze"] = {"model": fz["model"], "run_params": fz["run_params"],
                            "selection_rule": fz["selection_rule"],
                            "cost_rub_per_1m_tok": fz["cost_rub_per_1m_tok"]}

    # Checks
    checks = {
        "gemmaq3_rpm_4.40": abs(models["gemmaq3"]["rpm"] - 4.404) < 0.01,
        "gemmaq3_cost_0.61": c100 == 0.61,
        "vibe100_86_then_14": v100["successful_runs"] == 86 and vfix["successful_runs"] == 14,
        "gates_8_3_80": (gates["gate21_deterministic_mock"]["pass"] == 8
                         and gates["gate23_live_gemmaq3"]["pass"] == 3 and n_pass == 80),
        "sort_ablation_gate": out["ablation_sort_mode_major_vs_none"]["gate"]
        == "confound_confirmed_keep_mode_major",
    }
    out["checks"] = checks
    OUT.write_text(json.dumps(out, indent=1, ensure_ascii=False))
    print("checks:", checks)
    print("wrote", OUT)


if __name__ == "__main__":
    main()
