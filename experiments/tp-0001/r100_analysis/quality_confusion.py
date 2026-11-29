#!/usr/bin/env python3
"""R100-03: per-finding model-vs-adjusted confusion analysis for corpus-100.

Read-only against the owner tree. Inputs:
  artifacts/vibe100-triage.json  (505 rows: model verdict TP/NR + final triage_verdict)

Outputs quality_confusion.json next to this script and prints a summary.
No LLM, no scans, no network.
"""
from __future__ import annotations

import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

TREE = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/home/animage/projects/tp-0001/tp/tp-0001")
OUT = Path(__file__).resolve().parent / "quality_confusion.json"


def cause_bucket(reason: str) -> str:
    """Map a free-form triage_reason to a cause bucket (facts: the reason string;
    the bucket itself is our taxonomy)."""
    r = reason.lower()
    src = "auto"
    if r.startswith("human(sarif-explorer)"):
        src = "human-sarif-explorer"
    elif r.startswith("human"):
        src = "human"
    if "плейсхолдер" in r or "placeholder" in r:
        return f"{src}:placeholder"
    if "docs/tests/fixtures" in r or "тестовый файл" in r or "tests/fixtures" in r:
        return f"{src}:non-production-path"
    if "непродакшн" in r or "архивный" in r:
        return f"{src}:non-production-code"
    if "devdependency" in r:
        return f"{src}:dependency-scope-dev"
    if "не ниже fixed" in r or "fixed-верси" in r:
        return f"{src}:fixed-version-not-vulnerable"
    if "имена переменных" in r or "маппинг имён" in r or "пример ключа" in r or "без материала" in r:
        return f"{src}:naming-not-secret-material"
    if "назначение приложения" in r:
        return f"{src}:by-design-functionality"
    if "безопасная конфигурация" in r or "ipv4_enabled=false" in r:
        return f"{src}:safe-configuration"
    if "lockfile" in r and "policy" in r:
        return f"{src}:policy-lockfile-tp"
    if "range-match" in r or "в lockfile" in r or "запинен" in r or "(pnpm)" in r:
        return f"{src}:sca-lockfile-evidence"
    if "нет очевидных признаков fp" in r:
        return f"{src}:no-fp-signals"
    return f"{src}:other"


def short_reason(reason: str) -> str:
    return reason.split(";")[0].strip()


def main() -> None:
    rows = json.loads((TREE / "artifacts/vibe100-triage.json").read_text())
    out: dict = {"n_rows": len(rows)}

    conf = Counter((r["verdict"], r["triage_verdict"]) for r in rows)
    out["confusion_model_vs_adjusted"] = {f"{a} -> {b}": n for (a, b), n in sorted(conf.items())}

    def group_conf(key: str):
        g: dict[str, Counter] = defaultdict(Counter)
        for r in rows:
            g[str(r.get(key))][(r["verdict"], r["triage_verdict"])] += 1
        return {
            k: {f"{a}->{b}": n for (a, b), n in sorted(c.items())}
            for k, c in sorted(g.items(), key=lambda kv: -sum(kv[1].values()))
        }

    out["by_scanner"] = group_conf("scanner")
    out["by_severity"] = group_conf("severity")
    out["by_auto_assessment"] = group_conf("auto_assessment")
    out["by_contrast"] = group_conf("contrast")
    out["by_rule"] = group_conf("rule")

    # --- transitions ---
    tp_fp = [r for r in rows if r["verdict"] == "TRUE_POSITIVE" and r["triage_verdict"] == "FALSE_POSITIVE"]
    nr_tp = [r for r in rows if r["verdict"] == "NEEDS_REVIEW" and r["triage_verdict"] == "TRUE_POSITIVE"]
    nr_fp = [r for r in rows if r["verdict"] == "NEEDS_REVIEW" and r["triage_verdict"] == "FALSE_POSITIVE"]

    def transition_detail(items):
        return {
            "n": len(items),
            "by_reason": Counter(short_reason(r["triage_reason"]) for r in items).most_common(),
            "by_cause_bucket": Counter(cause_bucket(r["triage_reason"]) for r in items).most_common(),
            "by_rule": Counter(r["rule"] for r in items).most_common(),
            "by_scanner": Counter(r["scanner"] for r in items).most_common(),
            "by_severity": Counter(r["severity"] for r in items).most_common(),
        }

    out["tp_to_fp"] = transition_detail(tp_fp)
    out["nr_to_tp_promotions"] = transition_detail(nr_tp)
    out["nr_to_fp"] = transition_detail(nr_fp)

    # split TP->FP by adjudicator
    adjud = Counter(
        "human-sarif-explorer"
        if r["triage_reason"].startswith("human(sarif-explorer)")
        else ("human" if r["triage_reason"].startswith("human") else "auto")
        for r in tp_fp
    )
    out["tp_to_fp_by_adjudicator"] = dict(adjud)

    # full taxonomy over all 505 rows
    out["triage_reason_cause_taxonomy_all"] = Counter(
        cause_bucket(r["triage_reason"]) for r in rows
    ).most_common()
    out["triage_reason_top40_all"] = Counter(short_reason(r["triage_reason"]) for r in rows).most_common(40)

    # human_reviewed coverage
    out["human_reviewed_rows"] = sum(1 for r in rows if r.get("human_reviewed"))
    out["sarif_explorer_rows"] = sum(1 for r in rows if r["triage_reason"].startswith("human(sarif-explorer)"))

    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2))
    print(f"wrote {OUT}")
    print("confusion:", dict(conf))
    print("TP->FP by adjudicator:", dict(adjud))
    print("NR->TP promotions:", len(nr_tp), "NR->FP:", len(nr_fp))
    print("top FP causes (TP->FP):")
    for k, v in out["tp_to_fp"]["by_cause_bucket"][:12]:
        print(f"  {v:3d}  {k}")


if __name__ == "__main__":
    main()
