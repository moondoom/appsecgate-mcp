"""Fake newline-delimited JSON-RPC MCP server for doctor/mcpclient tests.

Behavior is driven by FAKE_MCP_MODE env var:
- "ok": full protocol, get_config returns versions, scan_diff + check_gate ok
- "no_versions": get_config lacks server_version/mcp_contract_version
- "scan_error": scan_diff returns an RPC error
- "stale_gate": check_gate answers but reports stale_scan (can_complete=false)
- "no_tools": tools/list returns empty
"""
import json
import os
import sys

MODE = os.environ.get("FAKE_MCP_MODE", "ok")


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
            tools = [] if MODE == "no_tools" else [{"name": "get_config"},
                                                    {"name": "scan_diff"},
                                                    {"name": "check_gate"}]
            reply(rid, {"tools": tools})
        elif method == "tools/call":
            name = msg.get("params", {}).get("name")
            if name == "get_config":
                payload = {"network": {"mode": "offline"}}
                if MODE != "no_versions":
                    payload["server_version"] = "0.2.0"
                    payload["mcp_contract_version"] = "1.0.0"
                reply(rid, text_payload(payload))
            elif name == "scan_diff":
                if MODE == "scan_error":
                    reply(rid, error={"code": -32000, "message": "scanner failed"})
                elif MODE == "scan_embedded_error":
                    reply(rid, text_payload({"error": "scanner crashed"}))
                else:
                    reply(rid, text_payload({"status": "ok", "total": 0}))
            elif name == "check_gate":
                if MODE == "stale_gate":
                    reply(rid, text_payload({
                        "should_fail": False,
                        "can_complete": False,
                        "recommended_action": "rescan",
                        "incomplete": {
                            "type": "stale_scan",
                            "reason": "covered files changed since the last diff scan",
                        },
                    }))
                else:
                    reply(rid, text_payload({
                        "should_fail": False,
                        "can_complete": True,
                        "recommended_action": "proceed",
                        "incomplete": None,
                    }))
            else:
                reply(rid, error={"code": -32601, "message": "unknown tool"})
        else:
            if rid is not None:
                reply(rid, error={"code": -32601, "message": "unknown method"})


if __name__ == "__main__":
    main()
