"""Deterministic fake MCP server for conformance scenarios (stdlib only).

Separate from the AP-0 doctor fixture: this one speaks the nine core tools,
tracks scan state inside the session, and emulates the AP-0B gate contract
(additive ``no_scan`` / ``stale_scan`` incomplete results, never a clean pass
without a fresh scan). Modes via FAKE_MCP_MODE:

- "ok"               — full protocol; verify_fix_batch reports fixed
- "scan_error"       — scan_diff returns an RPC error
- "verify_not_fixed" — verify_fix_batch returns verified=true + not_fixed
- "gate_stale"       — check_gate always reports stale_scan after a scan
- "no_versions"      — get_config lacks server_version/mcp_contract_version
"""
import json
import os
import sys

MODE = os.environ.get("FAKE_MCP_MODE", "ok")
scan_done = False

TOOLS = [
    "scan_diff", "scan_file", "scan_project", "get_fix_context_batch",
    "verify_fix_batch", "check_gate", "get_scan_findings", "suppress_finding",
    "submit_feedback", "get_config",
]


def reply(rid, result=None, error=None):
    msg = {"jsonrpc": "2.0", "id": rid}
    if error is not None:
        msg["error"] = error
    else:
        msg["result"] = result
    sys.stdout.write(json.dumps(msg) + "\n")
    sys.stdout.flush()


def text_payload(obj):
    return {"content": [{"type": "text", "text": json.dumps(obj)}]}


def gate_payload(scope):
    if not scan_done:
        return {
            "can_complete": False,
            "recommended_action": "rescan",
            "incomplete": [{"reason": "no_scan", "scope": scope, "action": "rescan"}],
        }
    if MODE == "gate_stale":
        return {
            "can_complete": False,
            "recommended_action": "rescan",
            "incomplete": [{"reason": "stale_scan", "scope": scope, "action": "rescan"}],
        }
    return {"can_complete": True, "recommended_action": "none", "incomplete": []}


def handle_call(rid, params):
    global scan_done
    name = params.get("name")
    args = params.get("arguments", {})
    if name == "get_config":
        payload = {"network": {"mode": "offline"}}
        if MODE != "no_versions":
            payload["server_version"] = "0.2.0"
            payload["mcp_contract_version"] = "1.0.0"
        reply(rid, text_payload(payload))
    elif name in ("scan_diff", "scan_file", "scan_project"):
        if MODE == "scan_error":
            reply(rid, error={"code": -32000, "message": "scanner failed"})
            return
        scan_done = True
        reply(rid, text_payload({"status": "ok", "total": 0, "findings": []}))
    elif name == "verify_fix_batch":
        status = "not_fixed" if MODE == "verify_not_fixed" else "fixed"
        results = [
            {"finding_id": a.get("finding_id", "?"), "verified": True,
             "verified_status": status}
            for a in args.get("attempts", [])
        ]
        reply(rid, text_payload({"status": "ok", "results": results}))
    elif name == "check_gate":
        reply(rid, text_payload(gate_payload(args.get("scope", "diff"))))
    elif name == "get_scan_findings":
        reply(rid, text_payload({"findings": [], "cursor": 0, "next_cursor": None}))
    elif name == "get_fix_context_batch":
        reply(rid, text_payload({"contexts": []}))
    elif name == "suppress_finding":
        reply(rid, text_payload({"status": "ok"}))
    elif name == "submit_feedback":
        reply(rid, text_payload({"status": "ok"}))
    else:
        reply(rid, error={"code": -32601, "message": f"unknown tool {name}"})


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        method = msg.get("method")
        rid = msg.get("id")
        if method == "initialize":
            reply(rid, {"protocolVersion": "2024-11-05", "capabilities": {}})
        elif method == "notifications/initialized":
            continue
        elif method == "tools/list":
            reply(rid, {"tools": [{"name": t} for t in TOOLS]})
        elif method == "tools/call":
            handle_call(rid, msg.get("params", {}))
        elif rid is not None:
            reply(rid, error={"code": -32601, "message": f"unknown method {method}"})


if __name__ == "__main__":
    main()
