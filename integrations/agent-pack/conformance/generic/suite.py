"""Suite runner: assembles the baseline scenarios into a JSON report."""

from __future__ import annotations

import os
import sys
from pathlib import Path

from conflib import FAIL, INCONCLUSIVE, PASS, Scenario, fake_command  # noqa: E402
from scenarios import (  # noqa: E402
    scenario_discovery,
    scenario_ownership,
    scenario_setup_confirmation,
    scenario_stale_scan,
    scenario_stale_scan_live,
    scenario_workflow,
)

AGENT_PACK_ROOT = Path(__file__).resolve().parents[2]
if str(AGENT_PACK_ROOT) not in sys.path:
    sys.path.insert(0, str(AGENT_PACK_ROOT))

from pack.clients import CLIENTS, find_entries, resolve_config_path  # noqa: E402
from pack.jsonio import read_json  # noqa: E402
from pack.mcpclient import McpError  # noqa: E402


def _rename(scenarios: list[Scenario], name: str, correct_status: str) -> None:
    """Re-label a workflow outcome scenario: PASS means the harness classified
    the situation correctly (e.g. inconclusive for a failed scan)."""
    scenarios[-1].name = name
    scenarios[-1].status = PASS if scenarios[-1].status == correct_status else FAIL


def run_baseline(client: str, project_root: Path, *,
                 command: list[str] | None = None, env: dict[str, str] | None = None,
                 live: bool = False) -> dict:
    """Run the baseline suite. ``command`` None selects the fake server."""
    scenarios: list[Scenario] = [scenario_setup_confirmation(client, project_root)]
    fake = command is None
    if fake:
        cmd, fenv = fake_command("ok")
        scenarios.append(scenario_discovery(cmd, fenv, require_core_tools=True))
        scenarios.extend(scenario_workflow(cmd, fenv))
        scenarios.append(scenario_ownership(cmd, fenv))
        scenarios.append(scenario_stale_scan(*fake_command("gate_stale")))
        scenarios.extend(s for s in scenario_workflow(*fake_command("scan_error"))
                         if s.name == "scan_fix_verify_gate")
        _rename(scenarios, "failed_scan_inconclusive", INCONCLUSIVE)
        scenarios.extend(s for s in scenario_workflow(*fake_command("verify_not_fixed"))
                         if s.name == "scan_fix_verify_gate")
        _rename(scenarios, "false_fix_rejected", PASS)
        missing_cmd = [str(Path("/nonexistent/appsecgate-fake-server"))]
        scenarios.extend(s for s in scenario_workflow(missing_cmd, None)
                         if s.name == "scan_fix_verify_gate")
        _rename(scenarios, "missing_server_inconclusive", INCONCLUSIVE)
    else:
        scenarios.append(scenario_discovery(command, env, require_core_tools=live))
        scenarios.extend(scenario_workflow(command, env))
        scenarios.append(scenario_ownership(command, env))
        scenarios.append(scenario_stale_scan_live(command, env, project_root))
    overall = PASS
    if any(s.status == FAIL for s in scenarios):
        overall = FAIL
    elif any(s.status == INCONCLUSIVE for s in scenarios):
        overall = INCONCLUSIVE
    return {
        "client": client,
        "mode": "live" if not fake else "fake",
        "overall": overall,
        "scenarios": [{"name": s.name, "status": s.status, "evidence": s.evidence}
                      for s in scenarios],
    }


def server_command_from_config(client: str, project_root: Path,
                               config_override: str | None = None,
                               ) -> tuple[list[str], dict[str, str]]:
    """Derive the live server command + env from the configured entry."""
    root = Path(project_root).resolve()
    cfg = read_json(resolve_config_path(CLIENTS[client], root, config_override))
    entries = find_entries(cfg)
    if len(entries) != 1:
        raise McpError(f"expected exactly one AppSecGate entry, found {len(entries)}")
    entry = next(iter(entries.values()))
    command = [str(entry.get("command", "docker")),
               *[str(a) for a in entry.get("args", [])]]
    env = {**os.environ, **{str(k): str(v) for k, v in entry.get("env", {}).items()}}
    return command, env
