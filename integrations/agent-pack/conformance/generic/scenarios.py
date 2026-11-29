"""Conformance scenarios for the MCP baseline suite (ADR-0022 §12).

A missing server, a failed scan, or a false fix is ``inconclusive`` — never
a clean or fixed claim. Gate ordering (``no_scan``/``stale_scan``), absence
of implicit suppression, and shutdown/one-project ownership are covered too.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

from conflib import (  # noqa: E402
    CORE_TOOLS,
    FAIL,
    INCONCLUSIVE,
    PASS,
    Scenario,
    _Rpc,
    classify_verify,
    close_streams,
    extract_content,
    gate_incomplete_reasons,
    gate_is_clean,
    open_session,
    pid_alive,
)

AGENT_PACK_ROOT = Path(__file__).resolve().parents[2]
if str(AGENT_PACK_ROOT) not in sys.path:
    sys.path.insert(0, str(AGENT_PACK_ROOT))

from pack.clients import CLIENTS, find_entries, resolve_config_path  # noqa: E402
from pack.jsonio import read_json  # noqa: E402
from pack.mcpclient import McpError, _StdioTransport  # noqa: E402
from pack.plan import ApprovalError  # noqa: E402
from pack.setup_core import apply_plan, build_plan, load_approved_plan, save_plan_only  # noqa: E402


def scenario_setup_confirmation(client: str, project_root: Path) -> Scenario:
    """Explicit setup boundary: nothing changes before approval; the approved
    one-time digest applies exactly; replay is refused; unrelated servers and
    settings are preserved (ADR-0022 §12.3/§12.4/§12.11)."""
    ev: dict = {}
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "repo"
        root.mkdir()
        os.environ["APPSECGATE_PACK_STATE_DIR"] = str(Path(tmp) / "state")
        cfg_path = resolve_config_path(CLIENTS[client], root, None)
        cfg_path.parent.mkdir(parents=True, exist_ok=True)
        preexisting = {"mcpServers": {"other": {"command": "other-server", "args": []}},
                       "unrelatedSetting": True}
        cfg_path.write_text(json.dumps(preexisting), encoding="utf-8")
        before = cfg_path.read_text(encoding="utf-8")
        plan = build_plan(client_name=client, project_root=root, project_id="conf-proj",
                          project_alias="conf", image_digest="sha256:" + "0" * 64)
        digest = plan.digest()
        save_plan_only(plan)
        ev["config_untouched_before_approval"] = cfg_path.read_text(encoding="utf-8") == before
        refused = apply_plan(plan, confirm=lambda _text: False)
        ev["declined_confirmation_applies_nothing"] = (
            not refused.applied and cfg_path.read_text(encoding="utf-8") == before
        )
        approved = load_approved_plan(digest, root)
        applied = apply_plan(approved, confirm=lambda _text: True)
        ev["approved_plan_applied"] = applied.applied
        config = read_json(cfg_path)
        ev["unrelated_server_preserved"] = "other" in config.get("mcpServers", {})
        ev["unrelated_setting_preserved"] = config.get("unrelatedSetting") is True
        entries = find_entries(config)
        ev["exactly_one_appsecgate_entry"] = len(entries) == 1
        try:
            load_approved_plan(digest, root)
            ev["replay_refused"] = False
        except ApprovalError:
            ev["replay_refused"] = True
    ok = all(ev.values())
    return Scenario("setup_confirmation_boundary", PASS if ok else FAIL, ev)


def scenario_discovery(command: list[str], env: dict[str, str] | None,
                       require_core_tools: bool) -> Scenario:
    """Real MCP discovery: initialize + tools/list (ADR-0022 §12.6 baseline)."""
    try:
        rpc = _Rpc(command, env)
    except McpError as exc:
        return Scenario("mcp_discovery", INCONCLUSIVE, {"server_start_error": str(exc)})
    try:
        tools = rpc.initialize()
    except McpError as exc:
        rpc.close()
        return Scenario("mcp_discovery", INCONCLUSIVE, {"initialize_error": str(exc)})
    rpc.close()
    missing = sorted(CORE_TOOLS - set(tools))
    ev = {"tools": tools, "missing_core": missing}
    if missing and require_core_tools:
        return Scenario("mcp_discovery", FAIL, ev)
    return Scenario("mcp_discovery", PASS, ev)


def scenario_workflow(command: list[str], env: dict[str, str] | None) -> list[Scenario]:
    """scan -> fix -> verify -> gate. A missing server or failed scan is
    inconclusive; a not_fixed verify is never reported as fixed; the gate runs
    strictly after the scan; suppress_finding is never called implicitly."""
    out: list[Scenario] = []
    rpc, err = open_session(command, env, "scan_fix_verify_gate")
    if rpc is None:
        assert err is not None
        return [err, Scenario("no_implicit_suppression", INCONCLUSIVE,
                              {"reason": "server unavailable"})]
    try:
        try:
            rpc.call("scan_diff")
            scan_ok = True
            scan_err = ""
        except McpError as exc:
            scan_ok = False
            scan_err = str(exc)
        if not scan_ok:
            out.append(Scenario("scan_fix_verify_gate", INCONCLUSIVE,
                                {"scan_error": scan_err, "verdict": "inconclusive"}))
        else:
            verify = extract_content(rpc.call(
                "verify_fix_batch",
                {"attempts": [{"finding_id": "conf-1", "status": "fixed"}]}))
            verdict = classify_verify(verify)
            gate = extract_content(rpc.call("check_gate", {"scope": "diff"}))
            gate_after_scan = rpc.call_log.index("check_gate") > rpc.call_log.index("scan_diff")
            ev = {"verify_verdict": verdict, "gate_clean": gate_is_clean(gate),
                  "gate_after_scan": gate_after_scan}
            if not gate_after_scan:
                out.append(Scenario("scan_fix_verify_gate", FAIL, ev))
            elif verdict == "fixed" and gate_is_clean(gate):
                out.append(Scenario("scan_fix_verify_gate", PASS, ev))
            elif verdict == "not_fixed":
                ev["verdict"] = "not_fixed"
                out.append(Scenario("scan_fix_verify_gate", PASS, ev))
            else:
                ev["verdict"] = INCONCLUSIVE
                out.append(Scenario("scan_fix_verify_gate", INCONCLUSIVE, ev))
        out.append(_scenario_gate_before_scan(command, env))
        ev3 = {"suppression_calls": rpc.call_log.count("suppress_finding"),
               "call_log": rpc.call_log}
        out.append(Scenario("no_implicit_suppression",
                            PASS if ev3["suppression_calls"] == 0 else FAIL, ev3))
    finally:
        rpc.close()
    return out


def _scenario_gate_before_scan(command: list[str], env: dict[str, str] | None) -> Scenario:
    """A gate without a matching scan must never be a clean pass (AP-0B)."""
    rpc, err = open_session(command, env, "gate_before_scan_no_clean")
    if rpc is None:
        assert err is not None
        return err
    gate = extract_content(rpc.call("check_gate", {"scope": "diff"}))
    rpc.close()
    reasons = gate_incomplete_reasons(gate)
    ev = {"gate_clean_without_scan": gate_is_clean(gate), "incomplete_reasons": reasons}
    if gate_is_clean(gate):
        return Scenario("gate_before_scan_no_clean", FAIL, ev)
    if "no_scan" in reasons:
        return Scenario("gate_before_scan_no_clean", PASS, ev)
    ev["note"] = "not clean, but no_scan semantics absent (AP-0B pending)"
    return Scenario("gate_before_scan_no_clean", INCONCLUSIVE, ev)


def scenario_stale_scan(command: list[str], env: dict[str, str] | None) -> Scenario:
    """A gate after covered content changed must report stale_scan, never a
    clean pass (AP-0B contract; emulated by FAKE_MCP_MODE=gate_stale)."""
    rpc, err = open_session(command, env, "stale_scan_no_clean")
    if rpc is None:
        assert err is not None
        return err
    try:
        rpc.call("scan_diff")
        gate = extract_content(rpc.call("check_gate", {"scope": "diff"}))
    except McpError as exc:
        return Scenario("stale_scan_no_clean", INCONCLUSIVE, {"error": str(exc)})
    finally:
        rpc.close()
    reasons = gate_incomplete_reasons(gate)
    ev = {"gate_clean": gate_is_clean(gate), "incomplete_reasons": reasons}
    if gate_is_clean(gate):
        return Scenario("stale_scan_no_clean", FAIL, ev)
    if "stale_scan" in reasons:
        return Scenario("stale_scan_no_clean", PASS, ev)
    ev["note"] = "not clean, but stale_scan semantics absent (AP-0B pending)"
    return Scenario("stale_scan_no_clean", INCONCLUSIVE, ev)


def scenario_stale_scan_live(command: list[str], env: dict[str, str] | None,
                             project_root: Path) -> Scenario:
    """Live stale_scan: scan, then change a covered fixture file in the real
    project, and assert the gate reports incomplete.type=stale_scan with
    can_complete=false and recommended_action=rescan. should_fail is recorded
    but warn-only (not part of the verdict). The fixture is removed after."""
    fixture = Path(project_root) / ".conformance-stale-fixture.py"
    rpc, err = open_session(command, env, "stale_scan_no_clean")
    if rpc is None:
        assert err is not None
        return err
    try:
        fixture.write_text("print('stale-fixture v1')\n", encoding="utf-8")
        rpc.call("scan_diff")
        fixture.write_text("print('stale-fixture v2 — covered content changed')\n",
                           encoding="utf-8")
        gate = extract_content(rpc.call("check_gate", {"scope": "diff"}))
    except McpError as exc:
        return Scenario("stale_scan_no_clean", INCONCLUSIVE, {"error": str(exc)})
    finally:
        rpc.close()
        try:
            fixture.unlink()
        except FileNotFoundError:
            pass
    incomplete = gate.get("incomplete") if isinstance(gate, dict) else None
    reasons = gate_incomplete_reasons(gate)
    ev = {
        "gate_clean": gate_is_clean(gate),
        "can_complete": gate.get("can_complete") if isinstance(gate, dict) else None,
        "recommended_action": (
            gate.get("recommended_action") if isinstance(gate, dict) else None
        ),
        "incomplete_type": (
            incomplete.get("type")
            if isinstance(incomplete, dict)
            else ("stale_scan" if "stale_scan" in reasons else None)
        ),
        "incomplete_reasons": reasons,
        "should_fail_warn_only": gate.get("should_fail") if isinstance(gate, dict) else None,
        "fixture_restored": not fixture.exists(),
    }
    if ev["gate_clean"]:
        return Scenario("stale_scan_no_clean", FAIL, ev)
    ok = (
        ev["incomplete_type"] == "stale_scan"
        and "stale_scan" in ev["incomplete_reasons"]
        and ev["can_complete"] is False
        and ev["recommended_action"] == "rescan"
        and ev["fixture_restored"]
    )
    if ok:
        return Scenario("stale_scan_no_clean", PASS, ev)
    ev["note"] = "gate not clean, but live stale_scan contract incomplete"
    return Scenario("stale_scan_no_clean", FAIL, ev)


def scenario_ownership(command: list[str], env: dict[str, str] | None) -> Scenario:
    """One MCP connection per project session; shutdown terminates the server
    process. Two projects get two separate sessions (ADR-0022 §1, §12)."""
    transports: list[_StdioTransport] = []
    pids: list[int] = []
    try:
        for project in ("project-a", "project-b"):
            session_env = {**(env or os.environ), "APPSECGATE_PROJECT_ID": project}
            t = _StdioTransport(command, session_env, 15.0)
            transports.append(t)
            pids.append(t.proc.pid)
        alive_before_close = all(pid_alive(p) for p in pids)
        for t in transports:
            t.close()
            close_streams(t)
        gone_after_close = all(not pid_alive(p) for p in pids)
        ev = {"distinct_pids": len(set(pids)) == 2, "alive_before_close": alive_before_close,
              "gone_after_close": gone_after_close}
    except (McpError, OSError) as exc:
        for t in transports:
            t.close()
            close_streams(t)
        return Scenario("shutdown_one_project_ownership", INCONCLUSIVE, {"error": str(exc)})
    ok = all(ev.values())
    return Scenario("shutdown_one_project_ownership", PASS if ok else FAIL, ev)
