"""Kimi conformance: install boundary, confirmation, doctor, idempotence.

Maps to ADR-0022 §12 scenarios 1–6 and 11–12. All runs are harness/mock:
a docker shim plus the fake MCP server — no live Kimi CLI and no daemon.
"""

from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path

from env import DOCTOR, FAKE_MCP, KIMI_WRAPPER, MANIFEST, SETUP, Harness

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from pack import state as pack_state  # noqa: E402


def _plans_dir(h: Harness, project: Path) -> Path:
    """Resolve the pending-plans dir the way setup does, with the harness
    HOME (state lives outside the scanned project tree)."""
    old = dict(os.environ)
    os.environ.update(h.env)
    try:
        return pack_state.plans_dir(pack_state.state_dir(project))
    finally:
        os.environ.clear()
        os.environ.update(old)


def _kimi_config(project: Path) -> Path:
    return project / ".kimi-code" / "mcp.json"


def _setup_args(project: Path, *extra: str) -> list[str]:
    return [
        sys.executable,
        str(SETUP),
        "--client",
        "generic",
        "--config",
        str(_kimi_config(project)),
        "--project",
        str(project),
        "--manifest",
        str(MANIFEST),
        "--json",
        *extra,
    ]


def _plan_only(h: Harness, project: Path) -> str:
    res = h.run(_setup_args(project, "--plan-only", "--project-id", "c0a1f3b5d7e9f103"))
    assert res.returncode == 0, res.stdout + res.stderr
    return json.loads(res.stdout)["digest"]


def install_alone_no_side_effects(h: Harness) -> None:
    problems: list[str] = []
    res = h.run([sys.executable, str(KIMI_WRAPPER / "build.py")])
    if res.returncode != 0:
        h.record("install_alone_no_side_effects", "fail", res.stderr[-400:])
        return
    dist = KIMI_WRAPPER / "dist" / "appsecgate"
    managed = h.tmp / "managed" / "appsecgate"  # what /plugins install copies
    shutil.copytree(dist, managed)
    before = {p: p.read_bytes() for p in h.project.rglob("*") if p.is_file()}
    manifest = json.loads((managed / "kimi.plugin.json").read_text(encoding="utf-8"))
    if manifest.get("mcpServers"):
        problems.append("plugin manifest declares mcpServers (hardcoded binding risk)")
    if manifest.get("sessionStart", {}).get("skill") != "appsecgate":
        problems.append("sessionStart.skill must load the appsecgate guidance skill")
    if not (managed / "skills" / "appsecgate" / "SKILL.md").is_file():
        problems.append("appsecgate skill missing from assembled plugin")
    if not (managed / "skills" / "appsecgate-setup" / "SKILL.md").is_file():
        problems.append("appsecgate-setup skill missing from assembled plugin")
    for hook in manifest.get("hooks", []):
        if hook.get("event") != "PostToolUse":
            problems.append(f"unexpected hook event {hook.get('event')!r}")
        if not (managed / hook["command"].split()[-1]).is_file():
            problems.append(f"hook script missing: {hook['command']}")
    if (h.project / ".appsecgate").exists():
        problems.append("install created pack state — setup must not run at install")
    after = {p: p.read_bytes() for p in h.project.rglob("*") if p.is_file()}
    if before != after:
        problems.append("project files changed by plugin install simulation")
    h.check("install_alone_no_side_effects", problems,
            "assemble+copy only; no setup executed, project untouched")


def explicit_confirmation(h: Harness) -> None:
    problems: list[str] = []
    cfg = _kimi_config(h.project)
    digest = _plan_only(h, h.project)
    if cfg.exists():
        problems.append("--plan-only wrote the config")

    res = h.run(_setup_args(h.project, "--approve-plan", "0" * 64))
    if res.returncode != 2 or "refused" not in res.stdout:
        problems.append(f"unknown digest not refused: rc={res.returncode}")

    res = h.run(_setup_args(h.project), stdin="no\n")
    prompt = "Type 'yes' to confirm: "
    decline = json.loads(res.stdout[res.stdout.rindex(prompt) + len(prompt):])
    if decline["applied"] or cfg.exists():
        problems.append("interactive decline still applied the plan")

    # A tampered pending plan (expired epoch) must be refused: the stored
    # payload no longer matches the requested one-time digest.
    plans = list(_plans_dir(h, h.project).glob("*.json"))
    payload = json.loads(plans[0].read_text(encoding="utf-8"))
    payload["expires_at"] = 0
    plans[0].write_text(json.dumps(payload), encoding="utf-8")
    res = h.run(_setup_args(h.project, "--approve-plan", digest))
    if res.returncode != 2:
        problems.append(f"tampered/expired plan not refused: rc={res.returncode}")

    digest = _plan_only(h, h.project)
    res = h.run(_setup_args(h.project, "--approve-plan", digest))
    out = json.loads(res.stdout)
    if not out.get("applied") or out.get("rolled_back"):
        problems.append(f"approved plan not applied: {out.get('messages')}")
    if not cfg.exists():
        problems.append("config missing after approved apply")
    res = h.run(_setup_args(h.project, "--approve-plan", digest))
    if res.returncode != 2:
        problems.append("one-time digest replay was not refused")
    h.check("explicit_confirmation", problems,
            "plan-only clean; unknown/tampered/replayed digests refused; decline applies nothing")


def preserve_settings(h: Harness) -> None:
    problems: list[str] = []
    cfg = _kimi_config(h.project)
    cfg.parent.mkdir(parents=True, exist_ok=True)
    cfg.write_text(
        json.dumps(
            {
                "mcpServers": {"other": {"command": "python3", "args": ["other.py"]}},
                "theme": "dark",
                "nested": {"keep": [1, 2, 3]},
            }
        ),
        encoding="utf-8",
    )
    digest = _plan_only(h, h.project)
    res = h.run(_setup_args(h.project, "--approve-plan", digest))
    if not json.loads(res.stdout).get("applied"):
        problems.append(f"apply failed: {res.stdout[-300:]}")
    else:
        data = json.loads(cfg.read_text(encoding="utf-8"))
        if data.get("theme") != "dark" or data.get("nested") != {"keep": [1, 2, 3]}:
            problems.append("unrelated settings not preserved")
        servers = data.get("mcpServers", {})
        if servers.get("other") != {"command": "python3", "args": ["other.py"]}:
            problems.append("pre-existing MCP server not preserved")
        if "appsecgate" not in servers:
            problems.append("appsecgate entry missing")
    h.check("preserve_settings", problems)


def doctor_categories(h: Harness) -> None:
    problems: list[str] = []
    if not _kimi_config(h.project).exists():
        digest = _plan_only(h, h.project)
        h.run(_setup_args(h.project, "--approve-plan", digest))
    env_extra = {"FAKE_MCP_MODE": "ok"}
    res = h.run([sys.executable, str(DOCTOR), "--client", "generic", "--config",
                 str(_kimi_config(h.project)), "--project", str(h.project),
                 "--manifest", str(MANIFEST)], env_extra=env_extra)
    report = json.loads(res.stdout)
    if not report.get("ready"):
        problems.append(f"doctor not ready in ok mode: "
                        f"{[c for c in report['checks'] if not c['ok']]}")
    order = [c["name"] for c in report["checks"]]
    if "scan_diff" in order and "check_gate_after_scan" in order and (
        order.index("check_gate_after_scan") < order.index("scan_diff")
    ):
        problems.append("gate ran before scan")

    res = h.run([sys.executable, str(DOCTOR), "--client", "generic", "--config",
                 str(_kimi_config(h.project)), "--project", str(h.project),
                 "--manifest", str(MANIFEST)], env_extra={"FAKE_MCP_MODE": "scan_error"})
    report = json.loads(res.stdout)
    if report.get("ready"):
        problems.append("scanner failure must make doctor not_ready")
    elif res.returncode != 3:
        problems.append(f"doctor exit code {res.returncode}, expected 3")

    res = h.run([sys.executable, str(DOCTOR), "--client", "generic", "--config",
                 str(_kimi_config(h.project)), "--project", str(h.project),
                 "--manifest", str(MANIFEST)], env_extra={"FAKE_MCP_MODE": "no_versions"})
    if json.loads(res.stdout).get("ready"):
        problems.append("missing server metadata must make doctor not_ready")
    h.check("doctor_categories", problems, "ready / scanner failure / missing metadata")


def kimi_client_doctor(h: Harness) -> None:
    """Kimi-specific doctor through the Python API with a client version."""
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from pack.doctor import run_doctor  # noqa: PLC0415

    cfg = _kimi_config(h.project)
    if not cfg.exists():
        digest = _plan_only(h, h.project)
        h.run(_setup_args(h.project, "--approve-plan", digest))
    old = dict(os.environ)
    os.environ.update(h.env)
    try:
        report = run_doctor(
            client_name="kimi",
            project_root=h.project,
            manifest_path=MANIFEST,
            client_version="1.5.0",
        )
    finally:
        os.environ.clear()
        os.environ.update(old)
    problems = [] if report.ready else [
        f"kimi doctor not ready: {[c.name for c in report.checks if not c.ok]}"
    ]
    h.check("kimi_client_doctor", problems, "client=kimi with client_version 1.5.0 ready")


def kimi_cli_apply_gap(h: Harness) -> None:
    """Documents a core gap, not a pass: the setup/doctor CLIs never pass a
    client version, so with --client kimi the manifest range makes the
    post-apply doctor not_ready and setup rolls back. Recorded for the
    orchestrator (KIMI-CLI-1); the harness works around it with
    --client generic --config for CLI-level applies."""
    project = h.tmp / "kimi-cli-project"
    project.mkdir()
    args = [sys.executable, str(SETUP), "--client", "kimi", "--project", str(project),
            "--manifest", str(MANIFEST), "--json", "--plan-only", "--project-id", "6a6b6c6d6e6f7001"]
    res = h.run(args)
    digest = json.loads(res.stdout)["digest"]
    res = h.run([sys.executable, str(SETUP), "--client", "kimi", "--project", str(project),
                 "--manifest", str(MANIFEST), "--json", "--approve-plan", digest])
    out = json.loads(res.stdout)
    gaps = []
    if out.get("applied") and not out.get("rolled_back"):
        pass  # core fixed
    else:
        gaps.append("KIMI-CLI-1: CLI doctor has no --client-version; kimi applies roll back")
    # KIMI-CLI-2: a malformed pending plan crashes with a ValueError
    # traceback (rc=1) instead of a clean refusal (rc=2).
    res = h.run(args)  # fresh pending plan (args still hold --plan-only)
    digest = json.loads(res.stdout)["digest"]
    plan_file = _plans_dir(h, project) / f"{digest}.json"
    payload = json.loads(plan_file.read_text(encoding="utf-8"))
    payload["expires_at"] = "not-an-epoch"
    plan_file.write_text(json.dumps(payload), encoding="utf-8")
    res = h.run([sys.executable, str(SETUP), "--client", "kimi", "--project", str(project),
                 "--manifest", str(MANIFEST), "--json", "--approve-plan", digest])
    if res.returncode == 1 and "ValueError" in res.stderr:
        gaps.append("KIMI-CLI-2: malformed pending plan -> traceback instead of refusal")
    if gaps:
        h.record("kimi_cli_apply_gap", "known_gap", "; ".join(gaps))
    else:
        h.record("kimi_cli_apply_gap", "pass", "core gaps fixed")


def idempotence_and_rollback(h: Harness) -> None:
    problems: list[str] = []
    cfg = _kimi_config(h.project)
    if not cfg.exists():
        digest = _plan_only(h, h.project)
        h.run(_setup_args(h.project, "--approve-plan", digest))
    digest = _plan_only(h, h.project)  # second run over an existing entry
    res = h.run(_setup_args(h.project, "--approve-plan", digest))
    if not json.loads(res.stdout).get("applied"):
        problems.append(f"second apply not idempotent: {res.stdout[-300:]}")
    else:
        servers = json.loads(cfg.read_text(encoding="utf-8")).get("mcpServers", {})
        entries = [k for k in servers if k == "appsecgate"]
        if len(entries) != 1:
            problems.append(f"duplicate appsecgate entries after re-apply: {list(servers)}")

    # Rollback: post-apply doctor fails (scanner error) -> original bytes back.
    project2 = h.tmp / "rollback-project"
    project2.mkdir()
    cfg2 = _kimi_config(project2)
    cfg2.parent.mkdir(parents=True)
    original = json.dumps({"mcpServers": {"other": {"command": "x"}}, "keep": True})
    cfg2.write_text(original, encoding="utf-8")
    args2 = [sys.executable, str(SETUP), "--client", "generic", "--config", str(cfg2),
             "--project", str(project2), "--manifest", str(MANIFEST), "--json"]
    res = h.run([*args2, "--plan-only", "--project-id", "1b2c3d4e5f6a7b8c"])
    digest2 = json.loads(res.stdout)["digest"]
    res = h.run([*args2, "--approve-plan", digest2],
                env_extra={"FAKE_MCP_MODE": "scan_error"})
    out = json.loads(res.stdout)
    if out.get("applied") or not out.get("rolled_back"):
        problems.append(f"doctor failure did not roll back: {out.get('messages')}")
    if cfg2.read_text(encoding="utf-8") != original:
        problems.append("config not restored to original bytes after rollback")
    if json.loads(cfg2.read_text(encoding="utf-8"))["mcpServers"].get("other") is None:
        problems.append("pre-existing server lost during rollback")
    h.check("idempotence_and_rollback", problems)


SCENARIOS = (
    install_alone_no_side_effects,
    explicit_confirmation,
    preserve_settings,
    doctor_categories,
    kimi_client_doctor,
    kimi_cli_apply_gap,
    idempotence_and_rollback,
)
