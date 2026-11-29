"""Deterministic doctor: machine-readable ready/not_ready report.

Checks are grouped into categories: setup, project, environment,
compatibility, scanner. A JSON config file alone is not a completed setup —
the scanner category runs real MCP calls (get_config, scan_diff, then
check_gate(scope="diff")) through the configured server command.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from . import PACK_VERSION, state
from .clients import CLIENTS, find_entries, resolve_config_path
from .jsonio import JsonIoError, read_json
from .manifest import CompatibilityManifest, ManifestError, check_compatibility
from .mcpclient import McpError, run_mcp_session


@dataclass
class Check:
    category: str
    name: str
    ok: bool
    reason: str = ""
    next_action: str = ""


@dataclass
class DoctorReport:
    checks: list[Check] = field(default_factory=list)

    @property
    def ready(self) -> bool:
        return all(c.ok for c in self.checks)

    def add(self, category: str, name: str, ok: bool, reason: str = "", next_action: str = ""):
        self.checks.append(Check(category, name, ok, reason, next_action))

    def to_dict(self) -> dict:
        return {
            "ready": self.ready,
            "checks": [
                {
                    "category": c.category,
                    "name": c.name,
                    "ok": c.ok,
                    "reason": c.reason,
                    "next_action": c.next_action,
                }
                for c in self.checks
            ],
        }


def _docker_available() -> bool:
    return shutil.which("docker") is not None


def _local_image_digest(repo: str) -> str | None:
    """Digest of the locally pulled image, or None. Never pulls anything."""
    try:
        out = subprocess.run(
            ["docker", "inspect", "--format", "{{index .RepoDigests 0}}", repo],
            capture_output=True,
            text=True,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if out.returncode != 0 or not out.stdout.strip():
        return None
    value = out.stdout.strip()
    return value.split("@", 1)[1] if "@" in value else None


def run_doctor(
    *,
    client_name: str,
    project_root: Path,
    manifest_path: Path,
    config_override: str | None = None,
    client_version: str | None = None,
    mcp_runner=None,
    docker_checker=None,
    digest_probe=None,
) -> DoctorReport:
    """All injectable seams are for tests; production uses docker + real MCP."""
    report = DoctorReport()
    root = Path(project_root).resolve()
    docker_ok = docker_checker() if docker_checker else _docker_available()
    manifest: CompatibilityManifest | None = None

    # --- setup category -------------------------------------------------
    if client_name not in CLIENTS:
        report.add("setup", "client_known", False, f"unknown client {client_name!r}")
        return report
    try:
        cfg_path = resolve_config_path(CLIENTS[client_name], root, config_override)
        config = read_json(cfg_path)
        report.add("setup", "config_parseable", True)
    except (JsonIoError, Exception) as exc:
        report.add("setup", "config_parseable", False, str(exc),
                   "re-run setup; the config must be valid JSON")
        return report
    entries = find_entries(config)
    if len(entries) == 0:
        report.add("setup", "server_entry", False, "no AppSecGate entry in config",
                   "run setup --approve-plan or interactive setup")
        return report
    if len(entries) > 1:
        report.add("setup", "server_entry", False, "duplicate AppSecGate entries",
                   "consolidate to exactly one entry")
        return report
    entry = next(iter(entries.values()))
    report.add("setup", "server_entry", True)
    from .clients import entry_hardening_problems

    hardening = entry_hardening_problems(entry)
    report.add("setup", "hardened_profile", not hardening, "; ".join(hardening),
               "re-run setup to regenerate the entry" if hardening else "")
    if hardening:
        return report

    # --- project category -----------------------------------------------
    from .clients import entry_project_root

    mounted = entry_project_root(entry)
    if mounted is None or Path(mounted) != root:
        report.add("project", "project_binding", False,
                   f"entry mounted at {mounted!r}, expected {root}")
        return report
    report.add("project", "project_binding", True)
    args = [str(a) for a in entry.get("args", [])]
    mount_arg = f"{root}:/project:ro"
    if mount_arg not in args:
        report.add("project", "read_only_mount", False, "project mount is not read-only")
    else:
        report.add("project", "read_only_mount", True)
    st = state.state_dir(root)
    # Server state is mounted at /data and written by the server; it must lie
    # outside the scanned project tree or every scan_diff self-invalidates.
    state_ok = not state.is_project_scoped(root, st)
    report.add("project", "state_isolated", state_ok,
               "" if state_ok else f"state dir {st} is inside the project; "
                                   "server state writes would invalidate scan freshness")

    # --- environment category -------------------------------------------
    report.add("environment", "docker_available", docker_ok,
               "" if docker_ok else "docker binary not found in PATH",
               "" if docker_ok else "install Docker or fix PATH")
    cache_src = next(
        (a[: -len(":/home/appsecgate/.cache/trivy")] for a in args
         if a.endswith(":/home/appsecgate/.cache/trivy")),
        None,
    )
    cache_ok = (
        cache_src is not None
        and Path(cache_src).is_dir()
        and os.access(cache_src, os.W_OK)
    )
    report.add("environment", "trivy_cache_writable", cache_ok,
               "" if cache_ok else f"Trivy cache dir {cache_src!r} missing or not writable",
               "" if cache_ok else "re-run setup; it pre-creates the cache dir")

    # --- compatibility category ------------------------------------------
    try:
        manifest = CompatibilityManifest.load(manifest_path)
        report.add("compatibility", "manifest_valid", True)
    except ManifestError as exc:
        report.add("compatibility", "manifest_valid", False, str(exc))
        return report
    local_digest = None
    if docker_ok:
        probe = digest_probe or _local_image_digest
        local_digest = probe(f"moondoom/appsecgate-mcp@{manifest.image_digest}")
    if local_digest is None and docker_ok:
        report.add("environment", "image_present", False,
                   f"image moondoom/appsecgate-mcp not pulled",
                   f"docker pull moondoom/appsecgate-mcp@{manifest.image_digest}")
    else:
        report.add("environment", "image_present", True)

    # --- scanner category: real MCP execution path -----------------------
    server_version = contract_version = None
    mcp_ok = False
    scan_ok = gate_ok = False
    runner = mcp_runner or run_mcp_session
    if docker_ok and local_digest is not None:
        command = [entry.get("command", "docker"), *args]
        env = {**os.environ, **{str(k): str(v) for k, v in entry.get("env", {}).items()}}
        try:
            session = runner(command, env=env, timeout=120.0)
        except McpError as exc:
            report.add("scanner", "mcp_session", False, str(exc))
            _finish(report, manifest, None, None, local_digest, client_name, client_version,
                    mcp_ok, scan_ok, gate_ok)
            return report
        mcp_ok = not session.errors and len(session.tools) > 0
        get_cfg = _extract_content(session.calls.get("get_config", {}))
        if isinstance(get_cfg, dict):
            server_version = get_cfg.get("server_version")
            contract_version = get_cfg.get("mcp_contract_version")
        scan_payload = _extract_content(session.calls.get("scan_diff", {}))
        scan_ok = (
            isinstance(scan_payload, dict)
            and "error" not in scan_payload
            and not any("scan_diff" in e for e in session.errors)
        )
        gate_payload = _extract_content(session.calls.get("check_gate", {}))
        # Freshness semantics, not call success: a gate that answered but is
        # incomplete (no_scan / stale_scan / incomplete_scan) is not evidence
        # of a fresh, completable scan (ADR-0022 §13, AP-0). should_fail is
        # warn-only locally and does NOT make doctor not_ready.
        gate_incomplete = (
            gate_payload.get("incomplete") if isinstance(gate_payload, dict) else None
        )
        gate_ok = (
            "check_gate" in session.calls
            and not any("check_gate" in e for e in session.errors)
            and isinstance(gate_payload, dict)
            and gate_payload.get("can_complete") is True
        )
        report.add("scanner", "mcp_session", mcp_ok,
                   "" if mcp_ok else "; ".join(session.errors) or "no tools exposed")
        report.add("scanner", "get_config", isinstance(get_cfg, dict),
                   "" if isinstance(get_cfg, dict) else "get_config did not return an object")
        report.add("scanner", "scan_diff", scan_ok,
                   "" if scan_ok else (
                       "scan_diff did not complete; gate skipped"
                       if scan_payload is None
                       else f"scan_diff returned error: {scan_payload.get('error', 'no payload')}"
                   ))
        report.add("scanner", "check_gate_after_scan", gate_ok,
                   "" if gate_ok else (
                       f"gate incomplete ({gate_incomplete.get('type', '?')}): "
                       f"{gate_incomplete.get('reason', 'scan not fresh')}"
                       if isinstance(gate_incomplete, dict)
                       else "check_gate(scope='diff') failed, missing payload, "
                            "or ran without a completable scan"
                   ))
    else:
        report.add("scanner", "mcp_session", False,
                   "skipped: docker or pinned image unavailable")

    _finish(report, manifest, server_version, contract_version, local_digest,
            client_name, client_version, mcp_ok, scan_ok, gate_ok)
    return report


def _extract_content(call_result: dict) -> dict | None:
    """Pull the JSON payload out of a MCP tools/call result."""
    content = call_result.get("content", [])
    for item in content:
        if item.get("type") == "text":
            import json

            try:
                data = json.loads(item.get("text", ""))
            except json.JSONDecodeError:
                continue
            return data if isinstance(data, dict) else None
    return None


def _finish(report, manifest, server_version, contract_version, local_digest,
            client_name, client_version, mcp_ok, scan_ok, gate_ok) -> None:
    problems = check_compatibility(
        manifest,
        pack_version=PACK_VERSION,
        server_version=server_version if mcp_ok else None,
        contract_version=contract_version if mcp_ok else None,
        local_image_digest=local_digest,
        client=client_name,
        client_version=client_version,
    )
    report.add("compatibility", "versions_and_digest", not problems, "; ".join(problems))
