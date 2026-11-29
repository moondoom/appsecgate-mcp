"""R100-01: internal consistency re-check of TP-0001 published aggregate numbers.

Primary artifacts (experiments/tp-0001/artifacts/, progress.json, repo clones)
are absent from the working tree, so the only reproducible computation is
arithmetic consistency between the numbers published in REPORT.md and
FINDINGS.md. All inputs below are transcribed from those two documents
(commit state as of this audit); no external data is used.
"""

from __future__ import annotations

import json
from pathlib import Path

CHECKS: list[dict] = []


def check(name: str, source: str, computed, expected, tol: float = 0.051) -> None:
    ok = abs(computed - expected) <= tol if isinstance(computed, float) else computed == expected
    CHECKS.append(
        {
            "check": name,
            "source": source,
            "computed": computed,
            "expected": expected,
            "status": "ok" if ok else "MISMATCH",
        }
    )


def main() -> None:
    # Funnel (REPORT.md section 6 / FINDINGS.md section 1)
    check("verdicts_total", "REPORT funnel: 435 TP + 70 NR + 59 FP", 435 + 70 + 59, 564)
    check("shown_minus_verdicts", "REPORT: 574 shown - 564 verdicts = 10 without verdict", 574 - 564, 10)
    check("reviewed_pool", "REPORT: reviewed TP/NR = 435 + 70", 435 + 70, 505)
    check("final_split", "REPORT: final 389 TP + 116 FP = reviewed pool", 389 + 116, 505)
    check(
        "model_tp_precision",
        "REPORT sec.4: 80.0% of 435 model TP stayed TP (348)",
        round(348 / 435 * 100, 1),
        80.0,
    )
    check(
        "nr_promotion_closure",
        "derived: 348 kept TP + (389-348) promoted NR; NR remainder 70-41=29 FP; 87 flips + 29 = 116",
        (435 - 348) + (70 - (389 - 348)),
        116,
    )

    # Category breakdown (FINDINGS.md section 1)
    check("category_sum", "FINDINGS: 371 SCA + 13 IaC + 4 secrets + 1 SAST", 371 + 13 + 4 + 1, 389)
    for label, n, share in [("SCA", 371, 95.4), ("IaC", 13, 3.3), ("secrets", 4, 1.0), ("SAST", 1, 0.3)]:
        check(f"share_{label}", f"FINDINGS: {n}/389", round(n / 389 * 100, 1), share)

    # SCA internal sums (FINDINGS.md section 4)
    check("sca_severity_sum", "FINDINGS: 157 critical + 214 high", 157 + 214, 371)
    check("sca_ecosystem_sum", "FINDINGS: 276 npm + 82 PyPI + 11 Go + 2 crates.io", 276 + 82 + 11 + 2, 371)

    # Docker/IaC rules (FINDINGS.md section 5)
    check("iac_rule_sum", "FINDINGS: DS-0002 6 + DS-0029 6 + AWS-0104 1", 6 + 6 + 1, 13)

    # Gate cycles (REPORT.md sections 1, 3)
    check("gate_repeat_cycles", "REPORT: 10 cycles x 8 tests", 10 * 8, 80)

    out = Path(__file__).with_name("consistency_check_results.json")
    payload = {
        "scope": "arithmetic consistency of published aggregates only; primary artifacts absent",
        "total_checks": len(CHECKS),
        "failed": [c for c in CHECKS if c["status"] != "ok"],
        "checks": CHECKS,
    }
    out.write_text(json.dumps(payload, indent=2) + "\n")
    print(json.dumps({"total": len(CHECKS), "failed": len(payload["failed"])}, indent=2))


if __name__ == "__main__":
    main()
