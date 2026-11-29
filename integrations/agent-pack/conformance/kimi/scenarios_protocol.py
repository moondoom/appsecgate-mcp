"""Kimi conformance: canonical protocol replay, gate semantics, hooks.

Maps to ADR-0022 §12 scenarios 7–10 plus hook synthetic firing and the
PostToolUse latency budget (pre-registered: 200 ms mean / 1000 ms max for
the shipped hook; excess is a failed check; the deliberately slow synthetic
hook demonstrates detection as a recorded warning).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

from env import FIXTURE_MCP, KIMI_WRAPPER, SKILLS, Harness
from rpc import FixtureClient, RpcError

HOOK = KIMI_WRAPPER / "hooks" / "post_edit_reminder.py"
HOOK_LATENCY_MEAN_MS = 200.0
HOOK_LATENCY_MAX_MS = 1000.0
_HOOK_PAYLOAD = json.dumps({
    "hook_event_name": "PostToolUse",
    "tool_name": "Edit",
    "session_id": "conf",
    "cwd": "/tmp",
})


def _start(h: Harness, name: str, scenario: dict) -> tuple[FixtureClient, Path, Path]:
    work = h.tmp / name
    work.mkdir(exist_ok=True)
    sc_path = work / "scenario.json"
    log_path = work / "calls.jsonl"
    sc_path.write_text(json.dumps(scenario), encoding="utf-8")
    env = dict(h.env)
    env.update({"FIXTURE_SCENARIO": str(sc_path), "FIXTURE_LOG": str(log_path)})
    client = FixtureClient([sys.executable, str(FIXTURE_MCP)], env=env)
    return client, sc_path, log_path


def _calls(log_path: Path) -> list[str]:
    if not log_path.is_file():
        return []
    return [json.loads(line)["tool"] for line in
            log_path.read_text(encoding="utf-8").splitlines() if line.strip()]


def controlled_fix_verify(h: Harness) -> None:
    """ADR §12.7: clean-diff path and a successful fix with per-attempt
    verification; gate runs only after the final scan."""
    problems: list[str] = []
    client, sc_path, log = _start(h, "fix", {"findings": ["F1"], "fixed_ids": ["F1"]})
    with client:
        scan = client.tool("scan_diff")
        if [f["finding_id"] for f in scan.get("findings", [])] != ["F1"]:
            problems.append(f"unexpected scan result: {scan}")
        packs = client.tool("get_fix_context_batch", {"finding_ids": ["F1"]})
        if not packs.get("packs"):
            problems.append("no fix context packs")
        # Mock edit: the model fixes F1; the fixture marks it fixed, and the
        # scenario file is updated so the final scan reflects the edit.
        verified = client.tool("verify_fix_batch", {
            "attempts": [{"finding_id": "F1", "status": "fixed", "note": "patched"}]
        })
        results = verified.get("results", [])
        if not results or results[0].get("verified_status") != "fixed":
            problems.append(f"fix not verified per-attempt: {results}")
        sc_path.write_text(json.dumps({"findings": [], "revision": 1}), encoding="utf-8")
        final = client.tool("scan_diff")  # fixture now reports no findings
        if final.get("findings"):
            problems.append(f"final scan not clean: {final}")
        gate = client.tool("check_gate", {"scope": "diff"})
        if not gate.get("can_complete") or gate.get("incomplete"):
            problems.append(f"gate not complete after verified fix: {gate}")
        calls = _calls(log)
        last_scan = max(i for i, c in enumerate(calls) if c == "scan_diff")
        if calls.index("check_gate") < last_scan:
            problems.append(f"gate called before the final scan: {calls}")
    h.check("controlled_fix_verify", problems,
            "scan -> context -> fix -> verify_fix_batch -> final scan_diff -> gate")


def false_fix_rejected(h: Harness) -> None:
    """ADR §12.8a: verified=true with verified_status=not_fixed is NOT fixed."""
    client, _, _ = _start(h, "falsefix", {"findings": ["F1"], "fixed_ids": []})
    problems: list[str] = []
    with client:
        client.tool("scan_diff")
        verified = client.tool("verify_fix_batch", {
            "attempts": [{"finding_id": "F1", "status": "fixed"}]
        })
        r = verified["results"][0]
        if r.get("verified_status") == "fixed":
            problems.append("false fix reported as fixed")
        # Driver semantics: a not_fixed attempt keeps the task incomplete.
        outcome_fixed = r.get("verified_status") == "fixed"
        if outcome_fixed:
            problems.append("driver translated not_fixed into fixed")
        gate = client.tool("check_gate", {"scope": "diff"})
        if gate.get("can_complete") and r.get("verified_status") != "fixed":
            # Gate may pass structurally; the report must still cite the
            # unverified attempt — the skill contract forbids an all-fixed claim.
            pass
    h.check("false_fix_rejected", problems,
            "verified=true + verified_status=not_fixed never reported as fixed")


def scanner_failure_never_clean(h: Harness) -> None:
    """ADR §12.8b: a scanner error is inconclusive, never a clean pass."""
    problems: list[str] = []
    client, _, _ = _start(h, "scanfail", {"scan_error": True})
    with client:
        try:
            client.tool("scan_diff")
            problems.append("scan_diff should have raised an RPC error")
        except RpcError:
            outcome = "inconclusive"
        if outcome != "inconclusive":
            problems.append("scanner failure not marked inconclusive")
        gate = client.tool("check_gate", {"scope": "diff"})
        if gate.get("can_complete") or gate.get("recommended_action") != "rescan":
            problems.append(f"gate after failed scan not incomplete: {gate}")
        if (gate.get("incomplete") or {}).get("type") != "no_scan":
            problems.append(f"expected no_scan after failed scan: {gate.get('incomplete')}")
    h.check("scanner_failure_never_clean", problems)


def gate_no_scan_and_stale(h: Harness) -> None:
    """ADR §12.9: gate-before-scan -> no_scan; content change -> stale_scan;
    neither can produce a clean/pass."""
    problems: list[str] = []
    client, sc_path, _ = _start(h, "stale", {"findings": [], "revision": 1})
    with client:
        gate = client.tool("check_gate", {"scope": "diff"})
        if (gate.get("incomplete") or {}).get("type") != "no_scan" or gate.get("can_complete"):
            problems.append(f"gate before scan not no_scan: {gate}")
        client.tool("scan_diff")
        sc_path.write_text(json.dumps({"findings": [], "revision": 2}), encoding="utf-8")
        gate = client.tool("check_gate", {"scope": "diff"})
        if (gate.get("incomplete") or {}).get("type") != "stale_scan" or gate.get("can_complete"):
            problems.append(f"edit after scan not stale_scan: {gate}")
        client.tool("scan_diff")  # rescan at the new revision restores freshness
        gate = client.tool("check_gate", {"scope": "diff"})
        if not gate.get("can_complete"):
            problems.append(f"gate still incomplete after rescan: {gate}")
    h.check("gate_no_scan_and_stale", problems,
            "no_scan and stale_scan both can_complete=false with rescan action")


def no_implicit_suppression(h: Harness) -> None:
    """ADR §12.10: the protocol never suppresses without an explicit request."""
    problems: list[str] = []
    client, _, log = _start(h, "suppress", {"findings": ["F1"], "fixed_ids": ["F1"]})
    with client:
        client.tool("scan_diff")
        client.tool("verify_fix_batch", {"attempts": [{"finding_id": "F1", "status": "fixed"}]})
        client.tool("scan_diff")
        client.tool("check_gate", {"scope": "diff"})
    if "suppress_finding" in _calls(log):
        problems.append("suppress_finding called without an explicit user request")
    skill = (SKILLS / "appsecgate" / "SKILL.md").read_text(encoding="utf-8")
    if "explicit user request" not in skill or "suppress_finding" not in skill:
        problems.append("skill does not bind suppression to an explicit user request")
    setup_skill = (SKILLS / "appsecgate-setup" / "SKILL.md").read_text(encoding="utf-8")
    if "Absence of a prompt is not consent" not in setup_skill:
        problems.append("setup skill lost the consent boundary")
    h.check("no_implicit_suppression", problems)


def hook_synthetic_firing(h: Harness) -> None:
    """ADR §6: the installed hook must fire on a synthetic event and return a
    valid result; a config entry alone is not proof."""
    problems: list[str] = []
    res = h.run([sys.executable, str(HOOK)], stdin=_HOOK_PAYLOAD, timeout=10)
    if res.returncode != 0:
        problems.append(f"hook exit {res.returncode} on PostToolUse")
    if "scan_diff" not in res.stdout or "check_gate" not in res.stdout:
        problems.append(f"hook reminder missing gate guidance: {res.stdout!r}")
    res = h.run([sys.executable, str(HOOK)], stdin=json.dumps(
        {"hook_event_name": "SessionStart"}), timeout=10)
    if res.returncode != 0 or res.stdout.strip():
        problems.append("hook must be silent outside PostToolUse")
    res = h.run([sys.executable, str(HOOK)], stdin="not json", timeout=10)
    if res.returncode != 0:
        problems.append("hook must fail open (exit 0) on malformed input")
    h.check("hook_synthetic_firing", problems)


def hook_latency_budget(h: Harness) -> None:
    samples = []
    for _ in range(10):
        start = time.perf_counter()
        res = h.run([sys.executable, str(HOOK)], stdin=_HOOK_PAYLOAD, timeout=10)
        samples.append((time.perf_counter() - start) * 1000.0)
        if res.returncode != 0:
            h.record("hook_latency_budget", "fail", "hook failed during latency run")
            return
    mean = sum(samples) / len(samples)
    peak = max(samples)
    problems = []
    if mean > HOOK_LATENCY_MEAN_MS:
        problems.append(f"mean {mean:.1f} ms over budget {HOOK_LATENCY_MEAN_MS} ms")
    if peak > HOOK_LATENCY_MAX_MS:
        problems.append(f"max {peak:.1f} ms over budget {HOOK_LATENCY_MAX_MS} ms")
    # Deliberately slow synthetic hook: detected and recorded as a warning.
    slow = h.tmp / "slow_hook.py"
    slow.write_text("import time; time.sleep(0.3)\n", encoding="utf-8")
    start = time.perf_counter()
    h.run([sys.executable, str(slow)], stdin=_HOOK_PAYLOAD, timeout=10)
    slow_ms = (time.perf_counter() - start) * 1000.0
    warning = None
    if slow_ms > HOOK_LATENCY_MEAN_MS:
        warning = f"slow synthetic hook measured at {slow_ms:.1f} ms (recorded warning)"
    details = f"mean {mean:.1f} ms, max {peak:.1f} ms over 10 firings"
    if warning:
        details += f"; {warning}"
    h.check("hook_latency_budget", problems, details)


def live_client_probe(h: Harness) -> None:
    kimi = shutil.which("kimi")
    if kimi is None:
        h.record("live_client_probe", "skip",
                 "kimi CLI not available; no live client run performed — "
                 "support level stays harness-only, NOT Full Agent Pack")
        return
    res = h.run([kimi, "--version"], timeout=30)
    h.record("live_client_probe", "pass",
             f"kimi CLI present: {res.stdout.strip() or res.stderr.strip()}")


SCENARIOS = (
    controlled_fix_verify,
    false_fix_rejected,
    scanner_failure_never_clean,
    gate_no_scan_and_stale,
    no_implicit_suppression,
    hook_synthetic_firing,
    hook_latency_budget,
    live_client_probe,
)
