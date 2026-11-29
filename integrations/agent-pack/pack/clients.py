"""Client configuration adapters: generic JSON ``mcpServers`` files.

Setup edits only the AppSecGate server entry; every other key is preserved
byte-identical in parsed form. Identity is enforced through the env
``APPSECGATE_PROJECT_ID`` we generate — a mismatch is refused with a
migration plan, never silently replaced or duplicated (ADR-0022 §5.6/5.7).
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from pathlib import Path

SERVER_NAME = "appsecgate"
IMAGE_REPO = "moondoom/appsecgate-mcp"


class SetupRefused(Exception):
    """Refusal with a user-facing reason and a migration/consolidation plan."""

    def __init__(self, reason: str, migration_plan: list[str] | None = None):
        super().__init__(reason)
        self.reason = reason
        self.migration_plan = migration_plan or []


@dataclass(frozen=True)
class ClientSpec:
    name: str
    # Project-scoped config first; global listed for duplicate detection.
    project_config: str | None
    global_config: str | None
    supports_hooks: bool = False


def _home() -> Path:
    return Path(os.environ.get("HOME") or os.path.expanduser("~"))


CLIENTS: dict[str, ClientSpec] = {
    "generic": ClientSpec("generic", ".mcp.json", None),
    "kimi": ClientSpec("kimi", ".kimi-code/mcp.json", None, supports_hooks=True),
    "pi": ClientSpec("pi", ".pi/mcp.json", None, supports_hooks=True),
    "claude-code": ClientSpec("claude-code", ".mcp.json", ".claude.json"),
}


def resolve_config_path(client: ClientSpec, project_root: Path, explicit: str | None) -> Path:
    if explicit:
        return Path(explicit).expanduser().resolve()
    if client.project_config is None:
        raise SetupRefused(f"client {client.name} has no project config path; pass --config")
    return (Path(project_root).resolve() / client.project_config).resolve()


def global_config_path(client: ClientSpec) -> Path | None:
    if client.global_config is None:
        return None
    p = client.global_config
    return (_home() / p.lstrip("/")).resolve() if not p.startswith("/") else Path(p)


def default_trivy_cache_dir() -> Path:
    """Shared per-user Trivy DB cache (a cache, not project state). Seeded
    once from the image; must be writable by container uid 1000."""
    override = os.environ.get("APPSECGATE_TRIVY_CACHE_DIR")
    if override:
        return Path(override).expanduser().resolve()
    return (_home() / ".cache" / "appsecgate" / "trivy").resolve()


def build_server_entry(
    project_root: Path,
    project_id: str,
    project_alias: str,
    image_digest: str,
    state_dir: Path,
    trivy_cache_dir: Path | None = None,
) -> dict:
    """One project-scoped read-only MCP entry with the canonical hardened
    container profile (matches the image USER 1000:1000 and the compose
    profile): read-only rootfs, tmpfs /tmp 100M, cap-drop ALL,
    no-new-privileges, network none, project mounted :ro at /project, state at
    /data via APPSECGATE_MCP_HOME. ``--project /project`` is passed explicitly
    so the server does not fall back to the image WORKDIR."""
    root = str(Path(project_root).resolve())
    cache = trivy_cache_dir if trivy_cache_dir is not None else default_trivy_cache_dir()
    return {
        "command": "docker",
        "args": [
            "run",
            "-i",
            "--rm",
            "--network",
            "none",
            "--user",
            "1000:1000",
            "--read-only",
            "--tmpfs",
            "/tmp:size=100M,mode=1777",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "-v",
            f"{root}:/project:ro",
            "-v",
            f"{Path(state_dir).resolve()}:/data",
            "-v",
            f"{Path(cache).resolve()}:/home/appsecgate/.cache/trivy",
            "-e",
            "APPSECGATE_MCP_HOME=/data",
            "-e",
            "APPSECGATE_PROJECT_ID",
            "-e",
            "APPSECGATE_PROJECT_ALIAS",
            f"{IMAGE_REPO}@{image_digest}",
            "serve",
            "--transport",
            "stdio",
            "--project",
            "/project",
        ],
        "env": {
            "APPSECGATE_MCP_HOME": "/data",
            "APPSECGATE_PROJECT_ID": project_id,
            "APPSECGATE_PROJECT_ALIAS": project_alias,
        },
    }


REQUIRED_SECURITY_ARGS: tuple[tuple[str, ...], ...] = (
    ("--network", "none"),
    ("--read-only",),
    ("--cap-drop", "ALL"),
    ("--security-opt", "no-new-privileges"),
    ("--tmpfs", "/tmp:size=100M,mode=1777"),
    ("--user", "1000:1000"),
)


def entry_hardening_problems(entry: dict) -> list[str]:
    """Missing hardening/project args in a configured entry (doctor regression)."""
    args = [str(a) for a in entry.get("args", [])]
    problems: list[str] = []
    for required in REQUIRED_SECURITY_ARGS:
        if not _args_contain(args, required):
            problems.append("missing " + " ".join(required))
    if not _args_contain(args, ("--project", "/project")):
        problems.append("missing --project /project (server would scan the image WORKDIR)")
    env = entry.get("env", {})
    if not isinstance(env, dict) or env.get("APPSECGATE_MCP_HOME") != "/data":
        problems.append("missing env APPSECGATE_MCP_HOME=/data")
    if not any(a.endswith(":/home/appsecgate/.cache/trivy") for a in args):
        problems.append(
            "missing Trivy cache mount (read-only rootfs makes the default "
            "~/.cache/trivy unwritable and the server exits at startup)"
        )
    return problems


def _args_contain(args: list[str], tokens: tuple[str, ...]) -> bool:
    for i in range(len(args) - len(tokens) + 1):
        if tuple(args[i : i + len(tokens)]) == tokens:
            return True
    return False


def find_entries(config: dict) -> dict[str, dict]:
    servers = config.get("mcpServers", {})
    if not isinstance(servers, dict):
        raise SetupRefused("config field 'mcpServers' is not an object")
    return {name: srv for name, srv in servers.items() if _is_appsecgate(name, srv)}


def _is_appsecgate(name: str, srv: object) -> bool:
    if name == SERVER_NAME:
        return True
    if isinstance(srv, dict):
        joined = " ".join(str(a) for a in srv.get("args", []))
        return IMAGE_REPO in joined or IMAGE_REPO in str(srv.get("command", ""))
    return False


def entry_project_id(entry: dict) -> str | None:
    env = entry.get("env", {})
    if isinstance(env, dict) and env.get("APPSECGATE_PROJECT_ID"):
        return str(env["APPSECGATE_PROJECT_ID"])
    return None


def entry_project_root(entry: dict) -> str | None:
    args = entry.get("args", [])
    for i, arg in enumerate(args):
        if arg == "-v" and i + 1 < len(args) and str(args[i + 1]).endswith(":/project:ro"):
            return str(args[i + 1])[: -len(":/project:ro")]
    return None


def check_existing(configs: dict[Path, dict], project_id: str) -> None:
    """Refuse duplicates and identity mismatches across all effective configs."""
    found: list[tuple[Path, str, dict]] = []
    for path, cfg in configs.items():
        for name, entry in find_entries(cfg).items():
            found.append((path, name, entry))
    if not found:
        return
    for path, name, entry in found:
        pid = entry_project_id(entry)
        if pid is not None and pid != project_id:
            raise SetupRefused(
                f"existing AppSecGate entry '{name}' in {path} is bound to a different "
                f"project_id ({pid} != {project_id}); refusing to overwrite",
                migration_plan=[
                    f"inspect the existing entry in {path}",
                    "remove or re-target it explicitly, then re-run setup",
                    "setup never replaces a foreign project binding silently",
                ],
            )
    distinct = {(str(p), n) for p, n, _ in found}
    if len(distinct) > 1:
        locations = ", ".join(f"{n} in {p}" for p, n, _ in found)
        raise SetupRefused(
            f"multiple AppSecGate entries found ({locations}); ambiguous duplicates are refused",
            migration_plan=[
                "keep exactly one effective entry per client session",
                "remove the other entries (including shadowed global ones), then re-run setup",
            ],
        )


def apply_entry(config: dict, entry: dict) -> dict:
    """Return a new config with only the appsecgate entry set; all else preserved."""
    out = dict(config)
    servers = dict(out.get("mcpServers", {}))
    servers[SERVER_NAME] = entry
    out["mcpServers"] = servers
    return out


def platform_defaults() -> str:
    return {"linux": "linux", "darwin": "macos", "win32": "windows"}.get(sys.platform, "unknown")
