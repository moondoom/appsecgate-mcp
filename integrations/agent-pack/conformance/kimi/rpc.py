"""Minimal MCP stdio client for the protocol replay (stdlib only).

Unlike pack.mcpclient (fixed doctor call sequence), this client passes real
arguments, which the canonical scan/fix/verify/gate workflow needs.
"""

from __future__ import annotations

import json
import select
import subprocess
import time


class RpcError(Exception):
    pass


class FixtureClient:
    def __init__(self, command: list[str], env: dict[str, str], timeout: float = 30.0):
        self.proc = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=env,
        )
        self.timeout = timeout
        self._next_id = 1
        self.call("initialize", {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "kimi-conformance", "version": "0"},
        })
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def close(self) -> None:
        try:
            self.proc.kill()
        except OSError:
            pass
        self.proc.wait(timeout=5)

    def __enter__(self) -> "FixtureClient":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def _send(self, message: dict) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write(json.dumps(message).encode() + b"\n")
        self.proc.stdin.flush()

    def call(self, method: str, params: dict) -> dict:
        rid = self._next_id
        self._next_id += 1
        self._send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        deadline = time.monotonic() + self.timeout
        assert self.proc.stdout is not None
        while True:
            ready, _, _ = select.select([self.proc.stdout.fileno()], [], [],
                                        max(0.0, deadline - time.monotonic()))
            if not ready:
                raise RpcError(f"{method}: timeout")
            line = self.proc.stdout.readline()
            if not line:
                raise RpcError(f"{method}: server closed stdout")
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            if msg.get("id") != rid:
                continue
            if "error" in msg:
                raise RpcError(f"{method}: {msg['error']}")
            return msg.get("result", {})

    def tool(self, name: str, arguments: dict | None = None) -> dict:
        """Call a tool and unwrap the first JSON text payload."""
        result = self.call("tools/call", {"name": name, "arguments": arguments or {}})
        for item in result.get("content", []):
            if item.get("type") == "text":
                return json.loads(item.get("text", "{}"))
        raise RpcError(f"{name}: no JSON payload")
