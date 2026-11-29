"""Shared primitives for the conformance harness (stdlib only).

Verdicts are computed here from raw payloads; the model is never asked
(ADR rule: deterministic values are system-computed).
"""

from __future__ import annotations

import json
import os
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

AGENT_PACK_ROOT = Path(__file__).resolve().parents[2]
if str(AGENT_PACK_ROOT) not in sys.path:
    sys.path.insert(0, str(AGENT_PACK_ROOT))

from pack.mcpclient import McpError, _StdioTransport  # noqa: E402

FAKE_SERVER = Path(__file__).resolve().parent / "fake_mcp_server.py"

CORE_TOOLS = {
    "scan_diff", "scan_file", "scan_project", "get_fix_context_batch",
    "verify_fix_batch", "check_gate", "get_scan_findings", "suppress_finding",
    "submit_feedback",
}

PASS, FAIL, INCONCLUSIVE = "pass", "fail", "inconclusive"


@dataclass
class Scenario:
    name: str
    status: str
    evidence: dict = field(default_factory=dict)


def fake_command(mode: str = "ok") -> tuple[list[str], dict[str, str]]:
    env = {**os.environ, "FAKE_MCP_MODE": mode}
    return [sys.executable, str(FAKE_SERVER)], env


def extract_content(call_result: dict) -> dict | None:
    for item in call_result.get("content", []):
        if item.get("type") == "text":
            try:
                data = json.loads(item.get("text", ""))
            except json.JSONDecodeError:
                continue
            return data if isinstance(data, dict) else None
    return None


def classify_verify(payload: dict | None) -> str:
    """'fixed' only when EVERY attempt reports verified_status=fixed."""
    if not isinstance(payload, dict) or "error" in payload:
        return INCONCLUSIVE
    results = payload.get("results")
    if not isinstance(results, list) or not results:
        return INCONCLUSIVE
    statuses = [r.get("verified_status") for r in results if isinstance(r, dict)]
    if statuses and all(s == "fixed" for s in statuses):
        return "fixed"
    return "not_fixed"


def gate_is_clean(payload: dict | None) -> bool:
    """A gate is a clean pass only with can_complete=true and no incompletes."""
    if not isinstance(payload, dict) or "error" in payload:
        return False
    if payload.get("can_complete") is not True:
        return False
    incomplete = payload.get("incomplete")
    return not incomplete


def gate_incomplete_reasons(payload: dict | None) -> list[str]:
    """Semantic incomplete types. The real server returns ``incomplete`` as a
    single dict (``type``/``reason``/``action``) or None; the fake harness
    server uses the additive list form with the type in ``reason``. Both are
    normalized here — a gate-bug must surface in the verdict, not be hidden
    by a shape mismatch."""
    if not isinstance(payload, dict):
        return []
    incomplete = payload.get("incomplete")
    if not incomplete:
        return []
    items = incomplete if isinstance(incomplete, list) else [incomplete]
    out = []
    for item in items:
        if isinstance(item, dict):
            out.append(str(item.get("type") or item.get("reason")))
    return out


class _Rpc:
    """Small session wrapper over the pack transport keeping the call log."""

    def __init__(self, command: list[str], env: dict[str, str] | None, timeout: float = 30.0):
        self.transport = _StdioTransport(command, env, timeout)
        self.deadline = time.monotonic() + timeout
        self.next_id = 1
        self.call_log: list[str] = []
        self.errors: list[str] = []

    def request(self, method: str, params: dict | None = None) -> dict:
        rid = self.next_id
        self.next_id += 1
        self.transport.send({"jsonrpc": "2.0", "id": rid, "method": method,
                             "params": params or {}})
        while True:
            msg = self.transport.recv(self.deadline)
            if msg.get("id") == rid:
                if "error" in msg:
                    raise McpError(f"{method}: RPC error {msg['error']}")
                return msg.get("result", {})

    def call(self, tool: str, arguments: dict | None = None) -> dict:
        self.call_log.append(tool)
        return self.request("tools/call", {"name": tool, "arguments": arguments or {}})

    def initialize(self) -> list[str]:
        self.request("initialize", {"protocolVersion": "2024-11-05", "capabilities": {},
                                    "clientInfo": {"name": "appsecgate-conformance",
                                                   "version": "0"}})
        self.transport.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        listing = self.request("tools/list")
        return [t.get("name", "") for t in listing.get("tools", [])]

    def close(self) -> None:
        self.transport.close()
        close_streams(self.transport)


def open_session(command: list[str], env: dict[str, str] | None,
                 scenario_name: str) -> tuple[_Rpc | None, Scenario | None]:
    try:
        rpc = _Rpc(command, env)
        rpc.initialize()
        return rpc, None
    except McpError as exc:
        return None, Scenario(scenario_name, INCONCLUSIVE, {"server_unavailable": str(exc)})


def close_streams(transport: _StdioTransport) -> None:
    for stream in (transport.proc.stdin, transport.proc.stdout):
        try:
            if stream is not None:
                stream.close()
        except OSError:
            pass


def pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    try:
        with open(f"/proc/{pid}/stat") as fh:
            return fh.read().split()[2] != "Z"
    except OSError:
        return True  # non-Linux: process exists, assume alive
