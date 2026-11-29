#!/usr/bin/env python3
"""R100-03: model comparison on oss20 ground truth (63 items, 3 human TP).

Inputs (owner tree, read-only):
  artifacts/oss20-ground-truth.json
  artifacts/oss20-f1-scores.json
  artifacts/vibe100-triage.json   (corpus-100 gemmaq3 adjusted precision)

Outputs quality_models.json + printed summary.
Facts only; recall caveat: ground truth has 3 TP, so recall resolution is 1/3.
"""
from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

TREE = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/home/animage/projects/tp-0001/tp/tp-0001")
ART = TREE / "artifacts"
OUT = Path(__file__).resolve().parent / "quality_models.json"


def main() -> None:
    gt = json.loads((ART / "oss20-ground-truth.json").read_text())
    f1 = json.loads((ART / "oss20-f1-scores.json").read_text())
    items = gt["items"]

    models = sorted({m for it in items for m in it["model_verdicts"]})
    per_model = {}
    for m in models:
        c = Counter()
        for it in items:
            mv = it["model_verdicts"].get(m)
            hv = it["human_verdict"]
            if mv is None:
                c["missing"] += 1
                continue
            positive = mv == "TRUE_POSITIVE"
            actual = hv == "TRUE_POSITIVE"
            c[("tp" if positive and actual else "fp" if positive else "fn" if actual else "tn")] += 1
            if mv == "NEEDS_REVIEW":
                c["nr"] += 1
        tp, fp, fn, tn = c["tp"], c["fp"], c["fn"], c["tn"]
        per_model[m] = {
            **{k: c[k] for k in ("tp", "fp", "fn", "tn", "nr", "missing")},
            "precision": round(tp / (tp + fp), 4) if tp + fp else None,
            "recall": round(tp / (tp + fn), 4) if tp + fn else None,
            "nr_rate": round(c["nr"] / len(items), 4),
            "published_f1": f1.get(m, {}).get("f1"),
        }

    tp_items = [it for it in items if it["human_verdict"] == "TRUE_POSITIVE"]
    tp_detail = [
        {
            "project": it["project"],
            "rule": it["rule"],
            "file": it["file"],
            "line": it["line"],
            "model_verdicts": it["model_verdicts"],
        }
        for it in tp_items
    ]

    # pairwise verdict agreement (all 63 items)
    agree = {}
    for i, m1 in enumerate(models):
        for m2 in models[i + 1 :]:
            both = [
                (it["model_verdicts"][m1], it["model_verdicts"][m2])
                for it in items
                if m1 in it["model_verdicts"] and m2 in it["model_verdicts"]
            ]
            if both:
                agree[f"{m1} vs {m2}"] = round(sum(a == b for a, b in both) / len(both), 4)

    # corpus-100 gemmaq3 adjusted precision for contrast
    triage = json.loads((ART / "vibe100-triage.json").read_text())
    tc = Counter(r["triage_verdict"] for r in triage)
    corpus100 = {
        "model": "gemmaq3",
        "adjusted_tp": tc["TRUE_POSITIVE"],
        "adjusted_fp": tc["FALSE_POSITIVE"],
        "adjusted_precision": round(tc["TRUE_POSITIVE"] / (tc["TRUE_POSITIVE"] + tc["FALSE_POSITIVE"]), 4),
    }

    out = {
        "ground_truth": {
            "n_items": len(items),
            "human_tp": len(tp_items),
            "human_fp": len(items) - len(tp_items),
            "disputed": gt["disputed"],
            "consensus_sampled": gt["consensus_sampled"],
            "selection_note": "58 of 63 items are model-disputed positions; the set is "
            "adversarially selected, so oss20 precision is NOT comparable to "
            "random-corpus precision (corpus-100 adjusted precision below).",
        },
        "per_model": per_model,
        "human_tp_items": tp_detail,
        "pairwise_agreement": dict(sorted(agree.items(), key=lambda kv: kv[1])),
        "corpus100_gemmaq3": corpus100,
    }
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2))
    print(f"wrote {OUT}")
    hdr = f"{'model':<13} {'tp':>3} {'fp':>3} {'fn':>3} {'tn':>3} {'nr':>3} {'prec':>7} {'rec':>5} {'f1(pub)':>8}"
    print(hdr)
    for m, d in sorted(per_model.items(), key=lambda kv: -(kv[1]["published_f1"] or 0)):
        print(
            f"{m:<13} {d['tp']:>3} {d['fp']:>3} {d['fn']:>3} {d['tn']:>3} {d['nr']:>3} "
            f"{d['precision']!s:>7} {d['recall']!s:>5} {d['published_f1']!s:>8}"
        )
    print("corpus-100 gemmaq3 adjusted precision:", corpus100["adjusted_precision"])


if __name__ == "__main__":
    main()
