"""Scenario-driven MCP stdio fixture for the canonical protocol replay.

Behavior is controlled by a JSON scenario file (env FIXTURE_SCENARIO) that
the harness may rewrite between calls — the file is re-read per call, which
models content changes after a scan (stale_scan). Every tool call is logged
as JSONL to FIXTURE_LOG so scenarios can prove, for example, that
suppress_finding was never invoked.

Scenario fields:
  findings      list of finding ids returned by scan_diff
  fixed_ids     ids for which verify_fix_batch reports verified_status=fixed
  scan_error    scan_diff returns an RPC error (scanner failure)
  revision      integer; a change after a scan makes the next gate stale
"""

from __future__ import annotations

import json
import os
import sys

SCENARIO_PATH = os.environ.get("FIXTURE_SCENARIO", "")
LOG_PATH = os.environ.get("FIXTURE_LOG", "")

_state = {"scanned": False, "revision": None, "scan_failed": False}


def _scenario() -> dict:
    try:
        return json.loads(open(SCENARIO_PATH, encoding="utf-8").read())
    except (OSError, json.JSONDecodeError):
        return {}


def _log(name: str) -> None:
    if LOG_PATH:
        with open(LOG_PATH, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"tool": name}) + "\n")


def _reply(rid, result=None, error=None):
    msg = {"jsonrpc": "2.0", "id": rid}
    if error is not None:
        msg["error"] = error
    else:
        msg["result"] = result
    sys.stdout.write(json.dumps(msg) + "\n")
    sys.stdout.flush()


def _text(obj) -> dict:
    return {"content": [{"type": "text", "text": json.dumps(obj)}]}


def _scan(sc: dict) -> dict:
    _state["scanned"] = True
    _state["revision"] = sc.get("revision", 1)
    _state["scan_failed"] = False
    findings = [
        {"finding_id": fid, "severity": "HIGH", "rule_id": "fixture-rule", "file_path": "app.py"}
        for fid in sc.get("findings", [])
    ]
    return {"status": "ok", "total": len(findings), "findings": findings}


def _gate(sc: dict) -> dict:
    base = {"should_fail": False, "by_reason": {}, "blocked_fps": [], "warned_fps": []}
    if not _state["scanned"] or _state["scan_failed"]:
        incomplete = {
            "type": "no_scan",
            "reason": "no diff scan was registered in this session",
            "action": 'run scan_diff and then check_gate(scope="diff") again',
        }
    elif _state["revision"] != sc.get("revision", 1):
        incomplete = {
            "type": "stale_scan",
            "reason": "covered files or git state changed since the last diff scan",
            "action": 'run scan_diff and then check_gate(scope="diff") again',
        }
    else:
        incomplete = None
    base["recommended_action"] = "rescan" if incomplete else "proceed"
    base["can_complete"] = incomplete is None
    base["incomplete"] = incomplete
    base["meta"] = {"scope": "diff", "warnings": []}
    return base


def _verify(sc: dict, arguments: dict) -> dict:
    fixed = set(sc.get("fixed_ids", []))
    results = []
    for attempt in arguments.get("attempts", []):
        fid = attempt.get("finding_id", "")
        status = "fixed" if fid in fixed else "not_fixed"
        results.append(
            {
                "finding_id": fid,
                "verified_status": status,
                "verified": status == attempt.get("status"),
                "match": "logical_id",
                "new_fingerprints": [] if status == "fixed" else ["fp-" + fid],
            }
        )
    summary: dict[str, int] = {}
    for r in results:
        summary[r["verified_status"]] = summary.get(r["verified_status"], 0) + 1
    return {"status": "ok", "results": results, "summary": summary}


TOOLS = [
    "get_config",
    "scan_diff",
    "scan_file",
    "scan_project",
    "get_fix_context_batch",
    "verify_fix_batch",
    "check_gate",
    "get_scan_findings",
    "suppress_finding",
    "submit_feedback",
]


def _call(name: str, arguments: dict, sc: dict):
    _log(name)
    if name == "get_config":
        return _text({"server_version": "0.2.0", "mcp_contract_version": "1.0.0"})
    if name == "scan_diff":
        if sc.get("scan_error"):
            _state["scan_failed"] = True
            return None, {"code": -32000, "message": "scanner failed"}
        return _text(_scan(sc)), None
    if name == "check_gate":
        return _text(_gate(sc)), None
    if name == "get_fix_context_batch":
        packs = [
            {"finding_id": fid, "code_window": "...", "rule_doc": "fixture rule doc"}
            for fid in arguments.get("finding_ids", [])
        ]
        return _text({"packs": packs}), None
    if name == "verify_fix_batch":
        return _text(_verify(sc, arguments)), None
    if name == "get_scan_findings":
        return _text({"findings": [], "cursor": 0, "has_more": False}), None
    if name == "suppress_finding":
        return _text({"status": "suppressed"}), None
    if name == "submit_feedback":
        return _text({"status": "recorded"}), None
    return None, {"code": -32601, "message": f"unknown tool {name}"}


def main() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        method, rid = msg.get("method"), msg.get("id")
        if method == "initialize":
            _reply(rid, {"protocolVersion": "2024-11-05", "capabilities": {}})
        elif method == "tools/list":
            _reply(rid, {"tools": [{"name": t} for t in TOOLS]})
        elif method == "tools/call":
            params = msg.get("params", {})
            result, error = _call(params.get("name", ""), params.get("arguments", {}), _scenario())
            _reply(rid, result=result, error=error)
        elif rid is not None:
            _reply(rid, error={"code": -32601, "message": "unknown method"})


if __name__ == "__main__":
    main()
