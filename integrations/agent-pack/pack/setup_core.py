"""Deterministic setup: build plan, apply with confirmation, rollback.

Trust boundary: nothing here executes without an explicit confirmation token
(interactive ``yes`` or a one-time approved plan digest). Backups cover only
the files the transaction touches; rollback restores exactly those files and
never uninstalls pre-existing plugins or deletes scanner state (ADR-0022 §5.8).
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from . import PACK_VERSION, state
from .clients import (
    CLIENTS,
    ClientSpec,
    SetupRefused,
    apply_entry,
    build_server_entry,
    check_existing,
    resolve_config_path,
)
from .jsonio import BackupSet, read_json, atomic_write_json
from .plan import ApprovalError, Plan, verify_pending


@dataclass
class SetupResult:
    applied: bool
    digest: str
    doctor_ready: bool | None = None
    rolled_back: bool = False
    rollback_failures: list[str] = field(default_factory=list)
    messages: list[str] = field(default_factory=list)


def build_plan(
    *,
    client_name: str,
    project_root: Path,
    project_id: str,
    project_alias: str,
    image_digest: str,
    config_override: str | None = None,
    include_global_check: bool = True,
    hooks: list[dict] | None = None,
) -> Plan:
    if client_name not in CLIENTS:
        raise SetupRefused(f"unknown client {client_name!r}; known: {sorted(CLIENTS)}")
    client: ClientSpec = CLIENTS[client_name]
    root = Path(project_root).resolve()
    if not root.is_dir():
        raise SetupRefused(f"project root {root} does not exist")
    cfg_path = resolve_config_path(client, root, config_override)
    st = state.state_dir(root)
    configs: dict[Path, dict] = {cfg_path: read_json(cfg_path)}
    if include_global_check:
        from .clients import global_config_path

        gpath = global_config_path(client)
        if gpath is not None and gpath != cfg_path and gpath.exists():
            configs[gpath] = read_json(gpath)
    check_existing(configs, project_id)
    from .clients import default_trivy_cache_dir

    entry = build_server_entry(
        root, project_id, project_alias, image_digest, st, default_trivy_cache_dir()
    )
    return Plan.build(
        client=client_name,
        config_path=cfg_path,
        project_root=root,
        project_id=project_id,
        project_alias=project_alias,
        image_digest=image_digest,
        pack_version=PACK_VERSION,
        state_dir=st,
        entry=entry,
        hooks=hooks,
    )


def save_plan_only(plan: Plan) -> Path:
    st = Path(plan.state_dir)
    return state.write_pending_plan(st, plan.digest(), plan.payload())


def load_approved_plan(digest: str, project_root: Path) -> Plan:
    st = state.state_dir(project_root)
    payload = state.read_pending_plan(st, digest)
    if payload is None:
        raise ApprovalError(f"no pending plan with digest {digest} (missing, consumed, or replayed)")
    plan = verify_pending(payload, digest)
    if Path(plan.project_root) != Path(project_root).resolve():
        raise ApprovalError("plan belongs to a different project root; refusing")
    return plan


def apply_plan(
    plan: Plan,
    *,
    confirm: Callable[[str], bool] | None = None,
    doctor_fn: Callable[[], dict] | None = None,
    require_confirmation: bool = True,
) -> SetupResult:
    """Apply the plan. ``confirm`` is called with the rendered plan and must
    return True; absence of a prompt is not consent."""
    from .plan import render_plan

    result = SetupResult(applied=False, digest=plan.digest())
    if require_confirmation:
        if confirm is None or not confirm(render_plan(plan)):
            result.messages.append("not confirmed; nothing changed")
            return result
    backups = BackupSet(backup_dir=state.backups_dir(Path(plan.state_dir)) / plan.digest())
    try:
        # Pre-create the state dir owned by the invoking user before any docker
        # run can see it — otherwise docker creates the mount source as root.
        st = Path(plan.state_dir)
        st.mkdir(parents=True, exist_ok=True)
        from .clients import default_trivy_cache_dir

        cache = default_trivy_cache_dir()
        try:
            cache.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise SetupRefused(
                f"cannot create Trivy cache dir {cache}: {exc}",
                migration_plan=[
                    "fix permissions on the parent directory, or set "
                    "APPSECGATE_TRIVY_CACHE_DIR to a writable location",
                ],
            ) from exc
        try:
            st.chmod(0o700)
            cache.chmod(0o700)
        except OSError:
            pass
        import os

        if hasattr(os, "getuid") and os.getuid() != 1000:
            result.messages.append(
                f"state dir {st} is owned by uid {os.getuid()}; the container "
                "runs as 1000:1000 — fix ownership if doctor reports write errors"
            )
        for op in plan.ops:
            if op["type"] != "json_mcp_server_set":
                raise SetupRefused(f"unknown op type {op['type']!r}")
            path = Path(op["path"])
            cfg = read_json(path)
            # Re-check identity at apply time: config may have changed since planning.
            check_existing({path: cfg}, plan.project_id)
            backups.capture(path)
            atomic_write_json(path, apply_entry(cfg, op["entry"]))
    except Exception as exc:
        result.rollback_failures = backups.restore()
        result.rolled_back = True
        result.messages.append(f"apply failed: {exc}")
        return result
    result.applied = True
    # One-time approval consumed only after a successful apply.
    st = Path(plan.state_dir)
    state.consume_pending_plan(st, plan.digest())
    if doctor_fn is not None:
        report = doctor_fn()
        result.doctor_ready = bool(report.get("ready"))
        if not result.doctor_ready:
            result.rollback_failures = backups.restore()
            result.rolled_back = True
            result.applied = False
            result.messages.append(
                "post-apply doctor not_ready; restored touched files from backups"
                + (
                    ""
                    if not result.rollback_failures
                    else f"; rollback failures: {result.rollback_failures}"
                )
            )
    return result


def expiry_note(plan: Plan) -> str:
    remaining = plan.expires_at - int(time.time())
    return f"plan valid for {max(0, remaining)}s"
