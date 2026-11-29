"""Shared CLI for the Agent Pack ``setup`` and ``doctor`` executables.

The installation skill executes nothing; these entrypoints run only when the
user (or an approving operator) explicitly invokes them.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import PACK_VERSION
from .clients import CLIENTS, SetupRefused
from .doctor import run_doctor
from .plan import ApprovalError, render_plan
from .setup_core import apply_plan, build_plan, load_approved_plan, save_plan_only


def _default_manifest() -> Path:
    return Path(__file__).resolve().parent.parent / "manifest" / "compatibility.json"


def _add_common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--client", default="generic", choices=sorted(CLIENTS))
    p.add_argument("--project", default=".", help="project root (host path)")
    p.add_argument("--project-id", default=None)
    p.add_argument("--project-alias", default=None)
    p.add_argument("--config", default=None, help="explicit client config path")
    p.add_argument("--client-version", default=None,
                   help="installed client version; used for compatibility checks "
                        "against the manifest client_version_range")
    p.add_argument("--manifest", default=str(_default_manifest()))


def _resolve_identity(args) -> tuple[str, str]:
    import os

    from .identity import derive_project_identity

    pid = args.project_id or os.environ.get("APPSECGATE_PROJECT_ID")
    alias = args.project_alias or os.environ.get("APPSECGATE_PROJECT_ALIAS")
    try:
        return derive_project_identity(
            Path(args.project), explicit_id=pid, explicit_alias=alias
        )
    except ValueError as exc:
        raise SetupRefused(str(exc), migration_plan=[
            "drop --project-id/APPSECGATE_PROJECT_ID and let setup derive the "
            "canonical 16-hex id, or pass a value matching [0-9a-f]{16}",
        ]) from exc


def setup_main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="setup")
    _add_common(p)
    p.add_argument("--image-digest", default=None,
                   help="pinned sha256 digest; default from the compatibility manifest")
    p.add_argument("--plan-only", action="store_true",
                   help="store a pending plan and print its digest; no changes")
    p.add_argument("--approve-plan", default=None,
                   help="apply exactly the pending plan with this digest (one-time)")
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)
    root = Path(args.project).resolve()
    try:
        pid, alias = _resolve_identity(args)
        if args.approve_plan:
            plan = load_approved_plan(args.approve_plan, root)
        else:
            image_digest = args.image_digest or _pinned_digest(args.manifest)
            plan = build_plan(
                client_name=args.client,
                project_root=root,
                project_id=pid,
                project_alias=alias,
                image_digest=image_digest,
                config_override=args.config,
            )
    except (SetupRefused, ApprovalError) as exc:
        return _fail(args, 2, str(exc), getattr(exc, "migration_plan", []))

    if args.plan_only and not args.approve_plan:
        path = save_plan_only(plan)
        out = {"plan_only": True, "digest": plan.digest(), "stored": str(path),
               "expires_at": plan.expires_at, "plan": render_plan(plan)}
        return _emit(args, 0, out)

    def doctor_fn() -> dict:
        return run_doctor(
            client_name=plan.client,
            project_root=root,
            manifest_path=Path(args.manifest),
            config_override=args.config,
            client_version=args.client_version,
        ).to_dict()

    def confirm(text: str) -> bool:
        if args.approve_plan:
            return True  # approval already given via the one-time digest
        print(text)
        answer = input("Apply this plan? Type 'yes' to confirm: ").strip().lower()
        return answer == "yes"

    result = apply_plan(plan, confirm=confirm, doctor_fn=doctor_fn)
    out = {
        "applied": result.applied,
        "digest": result.digest,
        "doctor_ready": result.doctor_ready,
        "rolled_back": result.rolled_back,
        "rollback_failures": result.rollback_failures,
        "messages": result.messages,
    }
    return _emit(args, 0 if result.applied else 1, out)


def _pinned_digest(manifest_path: str) -> str:
    from .manifest import CompatibilityManifest

    return CompatibilityManifest.load(Path(manifest_path)).image_digest


def doctor_main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="doctor")
    _add_common(p)
    p.add_argument("--json", action="store_true", default=True)
    args = p.parse_args(argv)
    report = run_doctor(
        client_name=args.client,
        project_root=Path(args.project).resolve(),
        manifest_path=Path(args.manifest),
        config_override=args.config,
        client_version=args.client_version,
    )
    return _emit(args, 0 if report.ready else 3, report.to_dict())


def _emit(args, code: int, payload: dict) -> int:
    payload["pack_version"] = PACK_VERSION
    if getattr(args, "json", False):
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        for key, value in payload.items():
            print(f"{key}: {value}")
    return code


def _fail(args, code: int, reason: str, migration_plan: list[str]) -> int:
    return _emit(args, code, {"refused": True, "reason": reason,
                              "migration_plan": migration_plan})
