#!/usr/bin/env python3
"""R100-03: deterministic blind-review pack for model FALSE_POSITIVE verdicts.

Purpose: corpus-100 headline numbers cover only the 505 findings the model
kept (TP/NR). The 59 findings the model rejected as FALSE_POSITIVE were never
human-reviewed, so recall on corpus-100 is unmeasured. This pack lets a human
review that rejection set WITHOUT any new LLM run.

Design (blindness):
  - Each entry has a stable blind_id = sha1(repo|file|line|rule)[:12].
  - Phase-1 fields: scanner, rule, severity, redacted code window from the
    frozen clone. No model verdict, no model text.
  - Phase-2 (sealed) field: model_explanation, to be revealed only after the
    phase-1 verdict is recorded. Keeps a two-phase protocol possible.
  - No human/triage verdict exists for these rows (verified: triage covers
    only model TP/NR), so the pack leaks no labels.

Redaction: for secret scanners (gitleaks) the flagged line is replaced by
"*** REDACTED (secret material, sha256:<hash12>) ***"; other lines are kept
verbatim. Workload fixtures only — public repos are workload fixtures, not
security assessments (ADR-0019 §2.2).

Inputs (owner tree, read-only): artifacts/vibe100{,fix}-gemmaq3-p4-*/report.json,
repos/<repo>/. Output: quality_review_pack.json next to this script.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path

# token-shaped strings (known prefixes or 32+ char runs) are masked in context
# lines of secret-scanner windows: even documented fakes are not republished.
TOKEN_RE = re.compile(r"(github_pat_[A-Za-z0-9_]+|sk-[A-Za-z0-9_\-]+|AKIA[A-Z0-9]+|[A-Za-z0-9_\-+/=]{32,})")

TREE = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/home/animage/projects/tp-0001/tp/tp-0001")
ART = TREE / "artifacts"
OUT = Path(__file__).resolve().parent / "quality_review_pack.json"
WINDOW = 5  # context lines each side


def _mask_tokens(text: str) -> str:
    def repl(m: re.Match) -> str:
        h = hashlib.sha256(m.group(0).encode()).hexdigest()[:8]
        return f"<masked:{m.group(0)[:4]}…{h}>"

    return TOKEN_RE.sub(repl, text)


def code_window(repo: str, rel_path: str, line: int, redact_lines: set[int]):
    f = TREE / "repos" / repo / rel_path
    if not f.is_file():
        return None
    try:
        lines = f.read_text(errors="replace").splitlines()
    except OSError:
        return None
    lo, hi = max(0, line - 1 - WINDOW), min(len(lines), line + WINDOW)
    out = []
    for i in range(lo, hi):
        text = lines[i]
        if i + 1 in redact_lines:
            h = hashlib.sha256(text.encode()).hexdigest()[:12]
            text = f"*** REDACTED (secret material, sha256:{h}) ***"
        elif redact_lines:  # secret-scanner window: mask token-shaped context
            text = _mask_tokens(text)
        out.append({"line": i + 1, "text": text})
    return out


def main() -> None:
    entries = []
    skipped_missing_finding = 0
    reports = sorted(ART.glob("vibe100-gemmaq3-p4-*/report.json")) + sorted(
        ART.glob("vibe100fix-gemmaq3-p4-*/report.json")
    )
    for p in reports:
        try:
            rep = json.loads(p.read_text())
        except (OSError, json.JSONDecodeError):
            continue
        repo = rep["run_id"].split("-p4-")[-1]
        fmap = {f.get("finding_id"): f for f in rep.get("findings", [])}
        for v in rep.get("verdicts", []):
            if v.get("verdict") != "FALSE_POSITIVE":
                continue
            f = fmap.get(v["finding_id"])
            if not f:
                skipped_missing_finding += 1
                continue
            rel = f.get("file_path", "")
            line = int(f.get("line_start") or 1)
            scanner = f.get("scanner", "")
            rule = f.get("rule_id") or f.get("rule") or ""
            blind_id = hashlib.sha1(f"{repo}|{rel}|{line}|{rule}".encode()).hexdigest()[:12]
            entries.append(
                {
                    "blind_id": blind_id,
                    "repo": repo,
                    "file": rel,
                    "line": line,
                    "scanner": scanner,
                    "rule": rule,
                    "severity": f.get("severity"),
                    "evidence": {
                        "code_window": code_window(
                            repo, rel, line, redact_lines={line} if scanner == "gitleaks" else set()
                        ),
                        "window_unavailable": None,
                    },
                    "sealed_phase2": {
                        "model_verdict": "FALSE_POSITIVE",
                        "model_explanation": v.get("explanation"),
                    },
                    "review": {
                        "phase1_human_verdict": None,
                        "phase1_reason": None,
                        "phase2_human_verdict": None,
                        "phase2_reason": None,
                    },
                }
            )
    for e in entries:
        if e["evidence"]["code_window"] is None:
            e["evidence"] = {"code_window": None, "window_unavailable": "file not found in frozen clone"}

    entries.sort(key=lambda e: e["blind_id"])
    out = {
        "protocol": {
            "purpose": "estimate unknown recall of the corpus-100 model funnel: "
            "human-review the 59 findings the model rejected as FALSE_POSITIVE",
            "phase1": "review blind_id entries using scanner/rule/severity + redacted "
            "code window; record phase1_human_verdict (TRUE_POSITIVE / FALSE_POSITIVE / "
            "NEEDS_EVIDENCE) and reason",
            "phase2": "only after all phase-1 verdicts are recorded, reveal "
            "sealed_phase2.model_explanation and optionally revise into "
            "phase2_human_verdict with reason",
            "rules": "no new LLM calls; verdicts are human judgment; repos are "
            "workload fixtures, not security assessments (ADR-0019 §2.2)",
        },
        "n_entries": len(entries),
        "skipped_verdicts_without_finding": skipped_missing_finding,
        "by_scanner": dict(Counter(e["scanner"] for e in entries)),
        "by_rule": Counter(e["rule"] for e in entries).most_common(),
        "entries": entries,
    }
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2))
    print(f"wrote {OUT}")
    print("entries:", len(entries), "skipped:", skipped_missing_finding)
    print("by scanner:", out["by_scanner"])
    missing = sum(1 for e in entries if e["evidence"]["code_window"] is None)
    print("entries without code window:", missing)
    # funnel cross-check
    funnel = json.loads((ART / "vibe100-funnel.json").read_text())
    print("funnel fp sum:", sum(r["fp"] for r in funnel), "(expect == entries)")


if __name__ == "__main__":
    main()
