"""Release compatibility manifest (ADR-0022 §9).

Pinned values, never floating tags. Missing, unknown, or out-of-range values
make doctor ``not_ready`` — this module reports them as explicit problems.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from . import MANIFEST_VERSION, PACK_VERSION
from .versions import VersionError, in_range, parse_version

_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_CHECKSUM_RE = re.compile(r"^[0-9a-f]{64}$")
_REQUIRED = (
    "manifest_version",
    "pack_version",
    "mcp_contract_version",
    "server_version_range",
    "image_digest",
    "client_version_range",
)


class ManifestError(ValueError):
    pass


@dataclass
class CompatibilityManifest:
    pack_version: str
    mcp_contract_version: str
    server_version_range: str
    image_digest: str
    client_version_range: dict[str, str | None]
    checksums: dict[str, str] = field(default_factory=dict)
    manifest_version: int = MANIFEST_VERSION

    @classmethod
    def from_dict(cls, data: dict) -> "CompatibilityManifest":
        problems = validate_manifest_dict(data)
        if problems:
            raise ManifestError("; ".join(problems))
        return cls(
            pack_version=data["pack_version"],
            mcp_contract_version=data["mcp_contract_version"],
            server_version_range=data["server_version_range"],
            image_digest=data["image_digest"],
            client_version_range=dict(data["client_version_range"]),
            checksums=dict(data.get("checksums", {})),
            manifest_version=int(data.get("manifest_version", MANIFEST_VERSION)),
        )

    @classmethod
    def load(cls, path: Path) -> "CompatibilityManifest":
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ManifestError(f"cannot load manifest {path}: {exc}") from exc
        if not isinstance(data, dict):
            raise ManifestError(f"{path}: manifest must be a JSON object")
        return cls.from_dict(data)


def validate_manifest_dict(data: dict) -> list[str]:
    problems: list[str] = []
    for key in _REQUIRED:
        if key not in data:
            problems.append(f"missing field: {key}")
    if problems:
        return problems
    for key in ("pack_version", "mcp_contract_version"):
        try:
            parse_version(str(data[key]))
        except VersionError as exc:
            problems.append(str(exc))
    try:
        _validate_range(str(data["server_version_range"]))
    except VersionError as exc:
        problems.append(f"server_version_range: {exc}")
    if not _DIGEST_RE.match(str(data["image_digest"])):
        problems.append("image_digest: must be a pinned sha256:<64 hex> digest, not a tag")
    cvr = data["client_version_range"]
    if not isinstance(cvr, dict):
        problems.append("client_version_range: must be an object")
    else:
        for client, rng in cvr.items():
            if rng is None:
                continue  # MCP baseline client
            try:
                _validate_range(str(rng))
            except VersionError as exc:
                problems.append(f"client_version_range[{client}]: {exc}")
    checksums = data.get("checksums", {})
    if not isinstance(checksums, dict):
        problems.append("checksums: must be an object")
    else:
        for name, digest in checksums.items():
            if not _CHECKSUM_RE.match(str(digest)):
                problems.append(f"checksums[{name}]: must be 64 lowercase hex chars")
    return problems


def _validate_range(range_spec: str) -> None:
    clauses = [c.strip() for c in range_spec.split(",") if c.strip()]
    if not clauses:
        raise VersionError("empty range")
    from .versions import _CLAUSE_RE

    for clause in clauses:
        m = _CLAUSE_RE.match(clause)
        if not m:
            raise VersionError(f"invalid clause: {clause!r}")
        parse_version(m.group(2))


def check_compatibility(
    manifest: CompatibilityManifest,
    *,
    pack_version: str = PACK_VERSION,
    server_version: str | None,
    contract_version: str | None,
    local_image_digest: str | None,
    client: str | None = None,
    client_version: str | None = None,
) -> list[str]:
    """Return compatibility problems; empty list means compatible."""
    problems: list[str] = []
    if pack_version != manifest.pack_version:
        problems.append(
            f"pack_version mismatch: running {pack_version}, manifest requires {manifest.pack_version}"
        )
    if server_version is None:
        problems.append("server_version missing from get_config (server too old?)")
    else:
        try:
            if not in_range(server_version, manifest.server_version_range):
                problems.append(
                    f"server_version {server_version} outside {manifest.server_version_range}"
                )
        except VersionError as exc:
            problems.append(f"server_version_range: {exc}")
    if contract_version is None:
        problems.append("mcp_contract_version missing from get_config (server too old?)")
    elif contract_version != manifest.mcp_contract_version:
        problems.append(
            f"mcp_contract_version mismatch: server {contract_version}, "
            f"manifest requires {manifest.mcp_contract_version}"
        )
    if local_image_digest is None:
        problems.append("local image digest unknown (image not pulled or docker unavailable)")
    elif local_image_digest != manifest.image_digest:
        problems.append(
            f"image digest mismatch: local {local_image_digest}, pinned {manifest.image_digest}"
        )
    if client is not None and client in manifest.client_version_range:
        rng = manifest.client_version_range[client]
        if rng is not None:  # Full Agent Pack clients are version-bounded
            if client_version is None:
                problems.append(f"client_version for {client} unknown")
            else:
                try:
                    if not in_range(client_version, rng):
                        problems.append(f"client {client} {client_version} outside {rng}")
                except VersionError as exc:
                    problems.append(f"client_version_range[{client}]: {exc}")
    return problems


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_checksum(manifest: CompatibilityManifest, name: str, path: Path) -> bool:
    expected = manifest.checksums.get(name)
    if expected is None:
        return False
    try:
        return sha256_file(path) == expected
    except OSError:
        return False
