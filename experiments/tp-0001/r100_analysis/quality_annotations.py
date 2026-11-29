#!/usr/bin/env python3
"""R100-03: full mapping of SARIF Explorer annotations + auto TP->FP corrections.

Inputs (owner tree, read-only):
  artifacts/vibe100-all.sarif
  artifacts/vibe100-all.sarif.sarifexplorer
  artifacts/vibe100-triage.json

The .sarifexplorer note keys ("<run>|<result>") were recorded against an
earlier revision of vibe100-all.sarif: some result indices no longer exist
(e.g. run 3 has 1 result but keys 3|1..3|3). We therefore map each
annotation to (a) the run's repo via current results and (b) the
authoritative layered triage_reason trail in vibe100-triage.json, which
records every sarif-explorer adjudication ("human(sarif-explorer): ...;
было: ...").

Outputs quality_annotations.json + printed summary.
"""
from __future__ import annotations

import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

TREE = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/home/animage/projects/tp-0001/tp/tp-0001")
OUT = Path(__file__).resolve().parent / "quality_annotations.json"

# SARIF Explorer note status codes (extension convention)
STATUS = {1: "marked-useful(TP)", 2: "marked-false-positive"}


def main() -> None:
    sarif = json.loads((TREE / "artifacts/vibe100-all.sarif").read_text())
    notes = json.loads((TREE / "artifacts/vibe100-all.sarif.sarifexplorer").read_text())
    triage = json.loads((TREE / "artifacts/vibe100-triage.json").read_text())
    notes = notes["resultIdToNotes"]

    # repo per run (current file revision)
    run_repos: dict[int, set[str]] = {}
    for ri, run in enumerate(sarif["runs"]):
        repos = set()
        for res in run["results"]:
            uri = res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            repos.add(uri.split("repos/")[-1].split("/")[0])
        run_repos[ri] = repos

    # authoritative adjudication trail from triage rows
    se_rows = [r for r in triage if r["triage_reason"].startswith("human(sarif-explorer)")]
    trail_by_repo: dict[str, list[dict]] = defaultdict(list)
    for r in se_rows:
        trail_by_repo[r["repo"]].append(
            {
                "rule": r["rule"],
                "file": r["file"],
                "line": r["line"],
                "model_verdict": r["verdict"],
                "final": r["triage_verdict"],
                "reason": r["triage_reason"],
            }
        )

    annotations = []
    unmatched = []
    for key, note in sorted(notes.items(), key=lambda kv: tuple(int(x) for x in kv[0].split("|"))):
        ri, ii = (int(x) for x in key.split("|"))
        entry = {
            "key": key,
            "status_code": note["status"],
            "status": STATUS.get(note["status"], str(note["status"])),
            "comment": note.get("comment", ""),
        }
        results = sarif["runs"][ri]["results"] if ri < len(sarif["runs"]) else []
        if ii < len(results):
            res = results[ii]
            entry["current_result"] = {
                "rule": res["ruleId"],
                "uri": res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
                "line": res["locations"][0]["physicalLocation"]["region"].get("startLine"),
                "triage": res["properties"].get("appsecgate/triage"),
                "triage_reason": res["properties"].get("appsecgate/triage_reason"),
            }
            entry["index_valid_in_current_sarif"] = True
        else:
            entry["index_valid_in_current_sarif"] = False
            entry["run_repos"] = sorted(run_repos.get(ri, []))
            unmatched.append(key)
        repos = run_repos.get(ri, set())
        entry["candidate_trail_rows"] = [t for repo in repos for t in trail_by_repo.get(repo, [])]
        annotations.append(entry)

    # the 7 corrections: sarif-explorer rows whose final verdict is FP
    corrections = [r for r in se_rows if r["triage_verdict"] == "FALSE_POSITIVE"]
    tp_confirms = [r for r in se_rows if r["triage_verdict"] == "TRUE_POSITIVE"]

    out = {
        "n_annotations_in_file": len(notes),
        "status_distribution": dict(Counter(STATUS.get(n["status"]) for n in notes.values())),
        "annotations": annotations,
        "annotation_keys_invalid_in_current_sarif": unmatched,
        "triage_sarif_explorer_rows": {
            "n": len(se_rows),
            "final_tp": len(tp_confirms),
            "final_fp": len(corrections),
            "corrections_tp_to_fp": [
                {
                    "repo": r["repo"],
                    "rule": r["rule"],
                    "file": r["file"],
                    "line": r["line"],
                    "model_verdict": r["verdict"],
                    "reason": r["triage_reason"],
                }
                for r in corrections
            ],
            "all_rows": [t for rows in trail_by_repo.values() for t in rows],
        },
        "notes": [
            "status codes follow the SARIF Viewer extension convention (1=useful, 2=false-positive)",
            "triage_reason chains are layered: 'human(sarif-explorer): X; было: <previous reason>' "
            "records the verdict applied at each round; two rows show a second sarif-explorer round "
            "confirming a first-round TP",
        ],
    }
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2))
    print(f"wrote {OUT}")
    print("annotations:", len(notes), dict(Counter(STATUS.get(n['status']) for n in notes.values())))
    print("invalid keys:", unmatched)
    print("triage sarif-explorer rows:", len(se_rows), "TP:", len(tp_confirms), "FP:", len(corrections))
    for c in out["triage_sarif_explorer_rows"]["corrections_tp_to_fp"]:
        print("  FP:", c["repo"], c["rule"], c["file"], "|", c["reason"][:90])


if __name__ == "__main__":
    main()
