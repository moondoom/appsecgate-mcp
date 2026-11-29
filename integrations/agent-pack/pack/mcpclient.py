"""Minimal MCP stdio JSON-RPC client (stdlib only).

MCP stdio transport is newline-delimited JSON-RPC 2.0. Used by doctor for the
real execution path: initialize -> tools/call get_config -> scan_diff ->
check_gate(scope="diff"). Ordering is enforced: the gate call is issued only
after the scan response arrives, so a gate-before-scan is impossible here.
"""

from __future__ import annotations

import json
import select
import subprocess
import time
from dataclasses import dataclass, field


class McpError(Exception):
    pass


@dataclass
class McpSessionResult:
    tools: list[str] = field(default_factory=list)
    calls: dict[str, dict] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)


class _StdioTransport:
    def __init__(self, command: list[str], env: dict[str, str] | None, timeout: float):
        self.timeout = timeout
        try:
            self.proc = subprocess.Popen(
                command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env=env,
            )
        except (OSError, FileNotFoundError) as exc:
            raise McpError(f"cannot start MCP server {command[0]!r}: {exc}") from exc

    def close(self) -> None:
        try:
            self.proc.kill()
        except OSError:
            pass
        self.proc.wait(timeout=5)

    def send(self, message: dict) -> None:
        assert self.proc.stdin is not None
        line = json.dumps(message).encode("utf-8") + b"\n"
        try:
            self.proc.stdin.write(line)
            self.proc.stdin.flush()
        except (BrokenPipeError, OSError) as exc:
            raise McpError(f"MCP transport write failed: {exc}") from exc

    def recv(self, deadline: float) -> dict:
        assert self.proc.stdout is not None
        fd = self.proc.stdout.fileno()
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise McpError("MCP response timeout")
            ready, _, _ = select.select([fd], [], [], remaining)
            if not ready:
                raise McpError("MCP response timeout")
            line = self.proc.stdout.readline()
            if not line:
                raise McpError("MCP server closed stdout")
            line = line.strip()
            if not line:
                continue
            try:
                return json.loads(line)
            except json.JSONDecodeError:
                continue  # skip non-RPC noise lines


def run_mcp_session(
    command: list[str],
    env: dict[str, str] | None = None,
    timeout: float = 60.0,
    tools_to_call: tuple[str, ...] = ("get_config", "scan_diff", "check_gate"),
) -> McpSessionResult:
    """Run initialize + tools/list + sequential tool calls over MCP stdio."""
    result = McpSessionResult()
    transport = _StdioTransport(command, env, timeout)
    deadline = time.monotonic() + timeout
    next_id = 1

    def request(method: str, params: dict | None = None) -> dict:
        nonlocal next_id
        rid = next_id
        next_id += 1
        transport.send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}})
        while True:
            msg = transport.recv(deadline)
            if msg.get("id") == rid:
                if "error" in msg:
                    raise McpError(f"{method}: RPC error {msg['error']}")
                return msg.get("result", {})
            # notifications/other ids are ignored

    try:
        request(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "appsecgate-agent-pack-doctor", "version": "0"},
            },
        )
        transport.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        listing = request("tools/list")
        result.tools = [t.get("name", "") for t in listing.get("tools", [])]
        for name in tools_to_call:
            args = {"scope": "diff"} if name == "check_gate" else {}
            try:
                result.calls[name] = request("tools/call", {"name": name, "arguments": args})
            except McpError as exc:
                result.errors.append(f"{name}: {exc}")
                if name == "scan_diff":
                    break  # no gate call without a completed scan
    except McpError as exc:
        result.errors.append(str(exc))
    finally:
        transport.close()
    return result
