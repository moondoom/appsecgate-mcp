#!/usr/bin/env python3
"""R100-03: protocol failures / retries and NEEDS_REVIEW economics, corpus-100.

Inputs (owner tree, read-only):
  artifacts/vibe100-benchmark.json      (first pass, 86/100)
  artifacts/vibe100fix-benchmark.json   (fix pass, 14/14)
  artifacts/vibe100-failed14.json
  artifacts/vibe100-gemmaq3-p4-*/report.json   (per-run exit_reason, verdicts)
  artifacts/vibe100fix-gemmaq3-p4-*/report.json
  artifacts/vibe100-triage.json         (NR promotions)

Outputs quality_protocol.json + printed summary.
"""
from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

TREE = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/home/animage/projects/tp-0001/tp/tp-0001")
ART = TREE / "artifacts"
OUT = Path(__file__).resolve().parent / "quality_protocol.json"


def load_benchmark(name):
    b = json.loads((ART / name).read_text())
    return b[0] if isinstance(b, list) else b


def main() -> None:
    b1 = load_benchmark("vibe100-benchmark.json")
    b2 = load_benchmark("vibe100fix-benchmark.json")

    def run_stats(b):
        runs = b["runs"]
        return {
            "total_runs": b["total_runs"],
            "successful_runs": b["successful_runs"],
            "protocol_retries_total": b["protocol_retries"],
            "runs_with_retries": sum(1 for r in runs if r.get("protocol_retries")),
            "retries_histogram": dict(Counter(r.get("protocol_retries", 0) for r in runs)),
            "exit_reasons": dict(Counter(r.get("exit_reason") for r in runs)),
            "exit_codes": dict(Counter(str(r.get("exit")) for r in runs)),
            "duration_p50": b.get("p50_sec"),
            "duration_p95": b.get("p95_sec"),
            "wall_sec": b.get("wall_sec"),
            "top_retry_runs": sorted(
                ((r["run_id"], r["protocol_retries"], r.get("exit_reason")) for r in runs if r.get("protocol_retries")),
                key=lambda x: -x[1],
            )[:15],
        }

    out = {"first_pass": run_stats(b1), "fix_pass": run_stats(b2)}

    # per-run report.json: exit_reason + verdict completeness (offline walk)
    reports = sorted(ART.glob("vibe100-gemmaq3-p4-*/report.json")) + sorted(
        ART.glob("vibe100fix-gemmaq3-p4-*/report.json")
    )
    exit_reasons = Counter()
    verdict_counts = Counter()
    findings_no_verdict = 0
    n_reports = 0
    for p in reports:
        try:
            rep = json.loads(p.read_text())
        except (OSError, json.JSONDecodeError):
            continue
        n_reports += 1
        exit_reasons[rep.get("exit_reason")] += 1
        fids = {f.get("finding_id") for f in rep.get("findings", [])}
        vids = {v.get("finding_id") for v in rep.get("verdicts", [])}
        findings_no_verdict += len(fids - vids)
        for v in rep.get("verdicts", []):
            verdict_counts[v.get("verdict")] += 1
    out["per_run_reports"] = {
        "n_reports": n_reports,
        "exit_reasons": dict(exit_reasons),
        "verdict_counts": dict(verdict_counts),
        "findings_without_verdict": findings_no_verdict,
    }

    # NR economics from triage
    triage = json.loads((ART / "vibe100-triage.json").read_text())
    nr = [r for r in triage if r["verdict"] == "NEEDS_REVIEW"]
    out["needs_review"] = {
        "n": len(nr),
        "promoted_to_tp": sum(1 for r in nr if r["triage_verdict"] == "TRUE_POSITIVE"),
        "resolved_fp": sum(1 for r in nr if r["triage_verdict"] == "FALSE_POSITIVE"),
        "by_rule": Counter(r["rule"] for r in nr).most_common(15),
        "by_scanner": dict(Counter(r["scanner"] for r in nr)),
        "by_auto_assessment": dict(Counter(str(r.get("auto_assessment")) for r in nr)),
        "by_auto_reason": Counter(str(r.get("auto_reason")) for r in nr).most_common(10),
        "promotion_reasons": Counter(
            r["triage_reason"].split(";")[0] for r in nr if r["triage_verdict"] == "TRUE_POSITIVE"
        ).most_common(15),
    }

    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2))
    print(f"wrote {OUT}")
    print("first pass:", {k: v for k, v in out["first_pass"].items() if k != "top_retry_runs"})
    print("fix pass:", {k: v for k, v in out["fix_pass"].items() if k != "top_retry_runs"})
    print("per-run reports:", out["per_run_reports"])
    print("NR:", {k: v for k, v in out["needs_review"].items() if not isinstance(v, (list, dict))})


if __name__ == "__main__":
    main()
