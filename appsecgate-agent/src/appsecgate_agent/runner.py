"""Детерминированный runner: scan → check_gate → report (+ action log, AG-9)."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol

from appsecgate_agent.action_log import ActionLog

Scope = Literal["diff", "full"]
Policy = Literal["warn", "block", "escalate"]


class Client(Protocol):
    async def call(self, tool: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]: ...


@dataclass(slots=True)
class AgentResult:
    scan: dict[str, Any]
    gate: dict[str, Any]
    action_log: ActionLog = field(default_factory=lambda: ActionLog(scope="diff", policy="block"))


async def _timed(
    client: Client, log: ActionLog, tool: str, arguments: dict[str, Any] | None = None
) -> dict:
    started = time.monotonic()
    result = await client.call(tool, arguments)
    log.record(tool, "error" if "error" in result else "ok", time.monotonic() - started)
    return result


async def run_report(client: Client, *, scope: Scope, policy: Policy) -> AgentResult:
    log = ActionLog(scope=scope, policy=policy)
    scan_tool = "scan_project" if scope == "full" else "scan_diff"
    scan = await _timed(client, log, scan_tool)
    if "error" in scan:
        raise RuntimeError(f"{scan_tool} failed: {scan['error']}")
    gate = await _timed(client, log, "check_gate", {"scope": scope, "policy": policy})
    return AgentResult(scan=scan, gate=gate, action_log=log)
