"""Project-scoped setup plan with system-computed digest and expiry.

The digest is computed by the system over the canonical plan payload — the
model never produces it (ADR rule: deterministic values are computed, never
asked). ``--plan-only`` stores the plan in the project-local state dir;
``--approve-plan <digest>`` applies that exact, unexpired, one-time plan.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import PLAN_VERSION

DEFAULT_TTL_SECONDS = 900  # system-computed expiry; not a model input


def _canonical(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


@dataclass
class Plan:
    client: str
    config_path: str
    project_root: str
    project_id: str
    project_alias: str
    image_digest: str
    pack_version: str
    state_dir: str
    created_at: int
    expires_at: int
    ops: list[dict] = field(default_factory=list)
    hooks: list[dict] = field(default_factory=list)

    def payload(self) -> dict:
        return {
            "plan_version": PLAN_VERSION,
            "client": self.client,
            "config_path": self.config_path,
            "project_root": self.project_root,
            "project_id": self.project_id,
            "project_alias": self.project_alias,
            "image_digest": self.image_digest,
            "pack_version": self.pack_version,
            "state_dir": self.state_dir,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "ops": self.ops,
            "hooks": self.hooks,
        }

    def digest(self) -> str:
        return hashlib.sha256(_canonical(self.payload())).hexdigest()

    def is_expired(self, now: int | None = None) -> bool:
        return (now if now is not None else int(time.time())) >= self.expires_at

    @classmethod
    def build(
        cls,
        *,
        client: str,
        config_path: Path,
        project_root: Path,
        project_id: str,
        project_alias: str,
        image_digest: str,
        pack_version: str,
        state_dir: Path,
        entry: dict,
        hooks: list[dict] | None = None,
        now: int | None = None,
        ttl: int = DEFAULT_TTL_SECONDS,
    ) -> "Plan":
        created = now if now is not None else int(time.time())
        return cls(
            client=client,
            config_path=str(config_path),
            project_root=str(Path(project_root).resolve()),
            project_id=project_id,
            project_alias=project_alias,
            image_digest=image_digest,
            pack_version=pack_version,
            state_dir=str(Path(state_dir).resolve()),
            created_at=created,
            expires_at=created + ttl,
            ops=[{"type": "json_mcp_server_set", "path": str(config_path), "entry": entry}],
            hooks=hooks or [],
        )

    @classmethod
    def from_payload(cls, payload: dict) -> "Plan":
        return cls(
            client=payload["client"],
            config_path=payload["config_path"],
            project_root=payload["project_root"],
            project_id=payload["project_id"],
            project_alias=payload["project_alias"],
            image_digest=payload["image_digest"],
            pack_version=payload["pack_version"],
            state_dir=payload["state_dir"],
            created_at=int(payload["created_at"]),
            expires_at=int(payload["expires_at"]),
            ops=list(payload.get("ops", [])),
            hooks=list(payload.get("hooks", [])),
        )


class ApprovalError(Exception):
    pass


def verify_pending(payload: dict, digest: str, now: int | None = None) -> Plan:
    """Recompute the digest from the stored payload and enforce expiry/identity."""
    try:
        plan = Plan.from_payload(payload)
    except (KeyError, TypeError, ValueError) as exc:
        raise ApprovalError(
            f"pending plan payload is malformed ({exc}); "
            "re-run setup --plan-only to generate a fresh plan"
        ) from exc
    actual = plan.digest()
    if actual != digest:
        raise ApprovalError(f"plan digest mismatch: stored {actual}, requested {digest}")
    if plan.is_expired(now):
        raise ApprovalError(f"plan {digest} expired at {plan.expires_at}")
    return plan


def render_plan(plan: Plan) -> str:
    lines = [
        f"AppSecGate setup plan (digest {plan.digest()})",
        f"  client:        {plan.client}",
        f"  config:        {plan.config_path}",
        f"  project root:  {plan.project_root} (mounted read-only)",
        f"  project id:    {plan.project_id}",
        f"  state dir:     {plan.state_dir} (project-isolated)",
        f"  image:         moondoom/appsecgate-mcp@{plan.image_digest}",
        f"  pack version:  {plan.pack_version}",
        f"  expires:       {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(plan.expires_at))}",
    ]
    if plan.hooks:
        lines.append(f"  hooks:         {len(plan.hooks)} hook(s) will be enabled")
    return "\n".join(lines)
