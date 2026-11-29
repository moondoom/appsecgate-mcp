#!/usr/bin/env python3
"""PostToolUse reminder hook for the AppSecGate Kimi plugin (stdlib only).

Observation-only: PostToolUse cannot block and this hook always exits 0.
It prints a one-line reminder that is appended to context; verification
itself happens only through the MCP tools. The hook must stay cheap — the
pre-registered latency budget is 200 ms mean / 1000 ms max per firing
(see conformance/kimi).
"""

from __future__ import annotations

import json
import sys

REMINDER = (
    "AppSecGate: code changed. Before claiming the task is done, run "
    'scan_diff and then check_gate(scope="diff"); no_scan / stale_scan / '
    "incomplete_scan is never a clean pass, and only verified_status=fixed "
    "confirms a fix."
)


def main() -> int:
    try:
        payload = json.loads(sys.stdin.read() or "{}")
    except json.JSONDecodeError:
        payload = {}
    if payload.get("hook_event_name", "PostToolUse") != "PostToolUse":
        return 0
    print(REMINDER)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
